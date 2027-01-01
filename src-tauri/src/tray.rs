//! Zero-dependency native Win32 system tray icon using `Shell_NotifyIconW` and
//! `CreatePopupMenu`/`TrackPopupMenuEx`.
//!
//! Runs on a dedicated lightweight Win32 message-loop thread with a normal hidden overlapped
//! window (NOT `HWND_MESSAGE`) so `SetForegroundWindow`, `TrackPopupMenuEx`, and the
//! `TaskbarCreated` broadcast work reliably on Windows 10/11.
//!
//! Memory-safety invariants:
//! - Window user data stores a boxed `Rc<RefCell<TrayContext>>` clone so `CreateWindowExW`
//!   failure before or after `WM_NCCREATE` can never double-free or leak the context.
//! - `TrackPopupMenuEx` runs with zero active `RefCell` borrows to prevent reentrancy UB.
//! - `CMD_EXIT` clones `app`/`state` out before dropping the borrow and posts `WM_TRAY_QUIT`
//!   asynchronously instead of calling synchronous `DestroyWindow` while borrowing.
//! - The entire window procedure body is wrapped in `catch_unwind` to avoid panicking over FFI.

use std::cell::RefCell;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::UI::Shell::{
    ExtractIconExW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BringWindowToTop, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetWindowLongPtrW,
    IsIconic, IsWindowVisible, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    TrackPopupMenuEx, TranslateMessage, CREATESTRUCTW, CW_USEDEFAULT, GWLP_USERDATA, HICON,
    HWND_NOTOPMOST, HWND_TOPMOST, IDI_APPLICATION, IMAGE_ICON, LR_SHARED, MF_SEPARATOR, MF_STRING,
    MSG, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_RESTORE, SW_SHOW, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_APP, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NCCREATE, WM_NCDESTROY,
    WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPED,
};

use crate::memory_worker::{
    MemoryCleanedEventPayload, MEMORY_CLEANED_EVENT_NAME, MEMORY_PERMISSION_REQUIRED_EVENT_NAME,
};
use crate::state::AppState;

const TRAY_ICON_ID: u32 = 1;
const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_QUIT: u32 = WM_APP + 2;

const CMD_OPEN: usize = 1001;
const CMD_CLEAN_MEMORY: usize = 1002;
const CMD_EXIT: usize = 1003;

pub(crate) const TRAY_WND_CLASS_NAME: &str = "RCleanerTrayHostWindow";
const MSGFLT_ALLOW: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
}

#[link(name = "user32")]
extern "system" {
    fn ChangeWindowMessageFilterEx(
        hwnd: *mut c_void,
        message: u32,
        action: u32,
        p_change_filter_struct: *mut c_void,
    ) -> i32;
}

struct TrayContext {
    app: AppHandle,
    state: AppState,
    nid: NOTIFYICONDATAW,
    icon_added: bool,
    icon_added_flag: Arc<AtomicBool>,
    owns_icon: bool,
    taskbar_created_msg: u32,
    wake_instance_msg: u32,
}

struct TrayCreateParams {
    ctx: Rc<RefCell<TrayContext>>,
}

struct InFlightResetGuard(Arc<AtomicBool>);

impl Drop for InFlightResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct HwndClearGuard(Arc<AtomicIsize>, Arc<AtomicBool>);

impl Drop for HwndClearGuard {
    fn drop(&mut self) {
        self.1.store(false, Ordering::Release);
        self.0.store(0, Ordering::SeqCst);
    }
}

/// Brings the main Tauri window to the foreground using a transient TOPMOST/NOTOPMOST pulse
/// so cross-integrity or scheduled-task launches are not trapped behind Explorer.
pub(crate) fn bring_main_window_to_front(win: &tauri::WebviewWindow) {
    if let Ok(raw) = win.hwnd() {
        let hwnd = HWND(raw.0);
        if !hwnd.is_invalid() {
            let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW;
            let is_visible = unsafe { IsWindowVisible(hwnd).as_bool() };
            if !is_visible {
                unsafe {
                    let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, flags);
                    let _ = SetWindowPos(hwnd, Some(HWND_NOTOPMOST), 0, 0, 0, 0, flags);
                    let _ = BringWindowToTop(hwnd);
                    let _ = SetForegroundWindow(hwnd);
                }
                let _ = win.show();
                let _ = win.set_focus();
                return;
            }
            unsafe {
                if IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                } else {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                }
            }
            let _ = win.show();
            unsafe {
                let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, flags);
                let _ = SetWindowPos(hwnd, Some(HWND_NOTOPMOST), 0, 0, 0, 0, flags);
                let _ = BringWindowToTop(hwnd);
                let _ = SetForegroundWindow(hwnd);
            }
            let _ = win.set_focus();
            return;
        }
    }
    let _ = win.unminimize();
    let _ = win.show();
    let _ = win.set_focus();
}

fn dispatch_show_main_window(app: &AppHandle) {
    let app_c = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = app_c.get_webview_window("main") {
            bring_main_window_to_front(&win);
        }
    });
}

fn spawn_tray_memory_clean(app: AppHandle, state: AppState) {
    thread::spawn(move || {
        if state
            .memory_clean_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _guard = InFlightResetGuard(Arc::clone(&state.memory_clean_in_flight));

        let options = state.get_memory_settings().options;
        if !options.any_selected() {
            return;
        }
        match state.memory.clean_memory(&options) {
            Ok(report) => {
                let _ = app.emit(
                    MEMORY_CLEANED_EVENT_NAME,
                    MemoryCleanedEventPayload {
                        trigger: "tray".to_string(),
                        report,
                    },
                );
            }
            Err(err) if err.is_permission_denied() => {
                dispatch_show_main_window(&app);
                let _ = app.emit(
                    MEMORY_PERMISSION_REQUIRED_EVENT_NAME,
                    serde_json::json!({ "trigger": "tray" }),
                );
            }
            Err(_) => {
                // Silent on transient errors to avoid nagging popups from tray menu.
            }
        }
    });
}

impl TrayContext {
    fn add_icon(&mut self) {
        if self.icon_added {
            // Re-register cleanly after Explorer restart (`TaskbarCreated`).
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &self.nid);
            }
            self.icon_added = false;
            self.icon_added_flag.store(false, Ordering::Release);
        }
        // SAFETY: `self.nid` is initialized with valid cbSize, hwnd, flags, icon, and tooltip.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &self.nid) }.as_bool() {
            self.icon_added = true;
            self.icon_added_flag.store(true, Ordering::Release);
        } else {
            self.icon_added = false;
            self.icon_added_flag.store(false, Ordering::Release);
        }
    }

    fn delete_icon(&mut self) {
        if self.icon_added {
            // SAFETY: deletes the tray icon owned by `self.nid.hWnd`.
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &self.nid);
            }
            self.icon_added = false;
            self.icon_added_flag.store(false, Ordering::Release);
        }
    }
}

impl Drop for TrayContext {
    fn drop(&mut self) {
        self.delete_icon();
        if self.owns_icon && !self.nid.hIcon.is_invalid() {
            unsafe {
                let _ = DestroyIcon(self.nid.hIcon);
            }
        }
    }
}

fn show_tray_context_menu(hwnd: HWND, ctx_rc: &Rc<RefCell<TrayContext>>) {
    // Snapshot state and drop the RefCell borrow BEFORE entering TrackPopupMenuEx's nested loop.
    let (app, state) = match ctx_rc.try_borrow() {
        Ok(ctx) => (ctx.app.clone(), ctx.state.clone()),
        Err(_) => return,
    };

    let mem_load = state
        .memory
        .query_snapshot()
        .map(|s| s.memory_load_percent)
        .unwrap_or(0);

    let Ok(hmenu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };

    let open_label: Vec<u16> = "打开 RCleaner\0".encode_utf16().collect();
    let clean_label: Vec<u16> = format!("立即清理内存（当前占用 {mem_load}%）\0")
        .encode_utf16()
        .collect();
    let exit_label: Vec<u16> = "退出程序\0".encode_utf16().collect();

    unsafe {
        let _ = AppendMenuW(hmenu, MF_STRING, CMD_OPEN, PCWSTR(open_label.as_ptr()));
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            CMD_CLEAN_MEMORY,
            PCWSTR(clean_label.as_ptr()),
        );
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(hmenu, MF_STRING, CMD_EXIT, PCWSTR(exit_label.as_ptr()));

        // Win32 requirement: foreground the hidden host window before TrackPopupMenuEx so
        // clicking outside properly dismisses the menu.
        let _ = SetForegroundWindow(hwnd);
    }

    let mut pt = POINT::default();
    let _ = unsafe { GetCursorPos(&mut pt) };
    let cmd = unsafe {
        TrackPopupMenuEx(
            hmenu,
            (TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON).0,
            pt.x,
            pt.y,
            hwnd,
            None,
        )
    };
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(hmenu);
    }

    match cmd.0 as usize {
        CMD_OPEN => {
            dispatch_show_main_window(&app);
        }
        CMD_CLEAN_MEMORY => {
            spawn_tray_memory_clean(app, state);
        }
        CMD_EXIT => {
            // Brief borrow strictly to delete the icon and flag shutdown; destroy asynchronously.
            if let Ok(mut ctx) = ctx_rc.try_borrow_mut() {
                ctx.delete_icon();
            }
            state.force_exit_requested.store(true, Ordering::SeqCst);
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_TRAY_QUIT, WPARAM(0), LPARAM(0));
            }
            thread::spawn(move || {
                state.stop_tray();
                state.stop_memory_worker();
                state.cancel_all_tasks();
                crate::single_instance::release_for_handoff();
                app.exit(0);
            });
        }
        _ => {}
    }
}

fn load_tray_icon() -> (HICON, bool) {
    if let Ok(exe) = std::env::current_exe() {
        let exe_w: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut hsmall = HICON::default();
        let mut hlarge = HICON::default();
        let count = unsafe {
            ExtractIconExW(
                PCWSTR(exe_w.as_ptr()),
                0,
                Some(&mut hlarge),
                Some(&mut hsmall),
                1,
            )
        };
        if count > 0 && count != u32::MAX {
            if !hsmall.is_invalid() {
                if !hlarge.is_invalid() {
                    unsafe {
                        let _ = DestroyIcon(hlarge);
                    }
                }
                return (hsmall, true);
            }
            if !hlarge.is_invalid() {
                return (hlarge, true);
            }
        }
    }

    // System standard icon ID 32512 (IDI_APPLICATION) requires HINSTANCE = None.
    if let Ok(handle) = unsafe {
        LoadImageW(
            None,
            PCWSTR(32512usize as *const u16),
            IMAGE_ICON,
            16,
            16,
            LR_SHARED,
        )
    } {
        if !handle.is_invalid() {
            return (HICON(handle.0), false);
        }
    }

    let fallback = unsafe { LoadIconW(None, IDI_APPLICATION) }.unwrap_or_default();
    (fallback, false)
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if msg == WM_NCCREATE {
            let cs = lparam.0 as *const CREATESTRUCTW;
            if !cs.is_null() {
                let params = (*cs).lpCreateParams as *const TrayCreateParams;
                if !params.is_null() {
                    let rc_clone = Rc::clone(&(*params).ctx);
                    let boxed = Box::into_raw(Box::new(rc_clone));
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, boxed as isize);
                }
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }

        if msg == WM_NCDESTROY {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Rc<RefCell<TrayContext>>;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if !ptr.is_null() {
                drop(Box::from_raw(ptr));
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }

        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Rc<RefCell<TrayContext>>;
        if !ptr.is_null() {
            // Keep a local Rc clone alive for the entire message dispatch (even across reentrancy).
            let ctx_rc = Rc::clone(&*ptr);

            let (taskbar_msg, wake_msg) = ctx_rc
                .try_borrow()
                .map(|c| (c.taskbar_created_msg, c.wake_instance_msg))
                .unwrap_or((0, 0));
            if taskbar_msg != 0 && msg == taskbar_msg {
                if let Ok(mut ctx) = ctx_rc.try_borrow_mut() {
                    ctx.add_icon();
                }
                return LRESULT(0);
            }
            if wake_msg != 0 && msg == wake_msg {
                let app_opt = ctx_rc.try_borrow().ok().map(|c| c.app.clone());
                if let Some(app) = app_opt {
                    dispatch_show_main_window(&app);
                }
                return LRESULT(0);
            }

            match msg {
                WM_TRAY_CALLBACK => {
                    let mouse_msg = (lparam.0 & 0xFFFF) as u32;
                    match mouse_msg {
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                            let app_opt = ctx_rc.try_borrow().ok().map(|c| c.app.clone());
                            if let Some(app) = app_opt {
                                dispatch_show_main_window(&app);
                            }
                        }
                        WM_RBUTTONUP => {
                            show_tray_context_menu(hwnd, &ctx_rc);
                        }
                        _ => {}
                    }
                    return LRESULT(0);
                }
                WM_TRAY_QUIT => {
                    if let Ok(mut ctx) = ctx_rc.try_borrow_mut() {
                        ctx.delete_icon();
                    }
                    let _ = DestroyWindow(hwnd);
                    return LRESULT(0);
                }
                WM_DESTROY => {
                    if let Ok(mut ctx) = ctx_rc.try_borrow_mut() {
                        ctx.delete_icon();
                    }
                    PostQuitMessage(0);
                    return LRESULT(0);
                }
                _ => {}
            }
        } else if msg == WM_DESTROY {
            PostQuitMessage(0);
            return LRESULT(0);
        }

        DefWindowProcW(hwnd, msg, wparam, lparam)
    }));

    result.unwrap_or(LRESULT(0))
}

/// Process-scoped handle owning the native Win32 system tray thread.
pub struct TrayWorkerHandle {
    hwnd_raw: Arc<AtomicIsize>,
    icon_added: Arc<AtomicBool>,
    stop_requested: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl TrayWorkerHandle {
    /// Spawns the hidden overlapped tray window thread and registers the icon immediately.
    pub fn start(app: AppHandle, state: AppState) -> Self {
        let hwnd_raw = Arc::new(AtomicIsize::new(0));
        let icon_added = Arc::new(AtomicBool::new(false));
        let stop_requested = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel::<isize>(1);

        let hwnd_thread = Arc::clone(&hwnd_raw);
        let icon_added_thread = Arc::clone(&icon_added);
        let stop_thread = Arc::clone(&stop_requested);

        let join = thread::spawn(move || {
            let _hwnd_clear =
                HwndClearGuard(Arc::clone(&hwnd_thread), Arc::clone(&icon_added_thread));

            let class_w: Vec<u16> = TRAY_WND_CLASS_NAME
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let title_w: Vec<u16> = "RCleanerTrayHost\0".encode_utf16().collect();
            let taskbar_msg_w: Vec<u16> = "TaskbarCreated\0".encode_utf16().collect();

            let hinst = HINSTANCE(unsafe { GetModuleHandleW(std::ptr::null()) });
            let wc = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: hinst,
                lpszClassName: PCWSTR(class_w.as_ptr()),
                ..Default::default()
            };
            unsafe {
                let _ = RegisterClassW(&wc);
            }
            let taskbar_created_msg =
                unsafe { RegisterWindowMessageW(PCWSTR(taskbar_msg_w.as_ptr())) };
            let wake_instance_msg = crate::single_instance::wake_window_message_id();

            let (hicon, owns_icon) = load_tray_icon();
            let mut tip = [0u16; 128];
            for (dst, src) in tip.iter_mut().zip("RCleaner".encode_utf16()) {
                *dst = src;
            }
            let nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: HWND::default(),
                uID: TRAY_ICON_ID,
                uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                uCallbackMessage: WM_TRAY_CALLBACK,
                hIcon: hicon,
                szTip: tip,
                ..Default::default()
            };

            let ctx_rc = Rc::new(RefCell::new(TrayContext {
                app,
                state,
                nid,
                icon_added: false,
                icon_added_flag: icon_added_thread,
                owns_icon,
                taskbar_created_msg,
                wake_instance_msg,
            }));
            let create_params = TrayCreateParams {
                ctx: Rc::clone(&ctx_rc),
            };

            // Standard hidden overlapped window (NOT HWND_MESSAGE) so menus and broadcasts work.
            let hwnd = match unsafe {
                CreateWindowExW(
                    Default::default(),
                    PCWSTR(class_w.as_ptr()),
                    PCWSTR(title_w.as_ptr()),
                    WS_OVERLAPPED,
                    CW_USEDEFAULT,
                    CW_USEDEFAULT,
                    0,
                    0,
                    None,
                    None,
                    Some(hinst),
                    Some((&create_params as *const TrayCreateParams).cast()),
                )
            } {
                Ok(h) if !h.is_invalid() => h,
                _ => {
                    // `create_params` and `ctx_rc` drop cleanly with zero double-free risk.
                    let _ = tx.send(0);
                    return;
                }
            };

            // Allow TaskbarCreated through UIPI when running elevated after Explorer restarts.
            if taskbar_created_msg != 0 {
                unsafe {
                    let _ = ChangeWindowMessageFilterEx(
                        hwnd.0,
                        taskbar_created_msg,
                        MSGFLT_ALLOW,
                        std::ptr::null_mut(),
                    );
                }
            }
            // Allow cross-integrity wake messages from standard-privilege duplicate launches.
            if wake_instance_msg != 0 {
                unsafe {
                    let _ = ChangeWindowMessageFilterEx(
                        hwnd.0,
                        wake_instance_msg,
                        MSGFLT_ALLOW,
                        std::ptr::null_mut(),
                    );
                }
            }

            if let Ok(mut ctx) = ctx_rc.try_borrow_mut() {
                ctx.nid.hWnd = hwnd;
            }
            // Publish HWND with SeqCst BEFORE checking `stop_requested` to close startup timeout race.
            hwnd_thread.store(hwnd.0 as isize, Ordering::SeqCst);
            if stop_thread.load(Ordering::SeqCst) {
                hwnd_thread.store(0, Ordering::SeqCst);
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                let _ = tx.send(0);
                return;
            }

            if let Ok(mut ctx) = ctx_rc.try_borrow_mut() {
                ctx.add_icon();
            }
            let _ = tx.send(hwnd.0 as isize);

            let mut msg = MSG::default();
            loop {
                let res = unsafe { GetMessageW(&mut msg, None, 0, 0) };
                if res.0 <= 0 {
                    break;
                }
                unsafe {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });

        let _ = rx.recv_timeout(Duration::from_secs(3));
        Self {
            hwnd_raw,
            icon_added,
            stop_requested,
            join: Some(join),
        }
    }

    /// Returns `true` when the tray message-loop window is alive, icon registered, and not shutting down.
    pub fn is_alive(&self) -> bool {
        self.hwnd_raw.load(Ordering::Acquire) != 0
            && self.icon_added.load(Ordering::Acquire)
            && !self.stop_requested.load(Ordering::Acquire)
    }

    /// Removes the tray icon cleanly and joins the message-loop thread.
    pub fn stop(&mut self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        self.icon_added.store(false, Ordering::Release);
        let raw = self.hwnd_raw.swap(0, Ordering::SeqCst);
        if raw != 0 {
            let hwnd = HWND(raw as *mut c_void);
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_TRAY_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TrayWorkerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
