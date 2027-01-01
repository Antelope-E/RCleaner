//! Zero-dependency Win32 executable icon extraction (32x32 RGBA via `CreateDIBSection` +
//! `DrawIconEx` -> Stored DEFLATE PNG -> Base64 data URL), aligned PE `ProductName`/
//! `FileDescription` extraction, and friendly display-name beautification.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rcleaner_core::{
    extract_executable_from_command, extract_lnk_target_path, split_windows_command_line,
    InstalledApp, StartupItem,
};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};

const MAX_PNG_DIM: u32 = 4096;
const MAX_STORED_DEFLATE_BLOCK: usize = 65_535;

/// Lightweight STA COM guard used before shell API calls (`SHGetFileInfoW`, `ShellExecuteExW`).
pub(crate) struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    pub(crate) fn new() -> Self {
        // SAFETY: initializes COM on the current thread for apartment-threaded shell APIs.
        let hr = unsafe {
            CoInitializeEx(
                None,
                COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
            )
        };
        let should_uninit = hr == S_OK || hr == S_FALSE;
        Self { should_uninit }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: balanced with a succeeding `CoInitializeEx` on this exact thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Encodes an 8-bit RGBA pixel buffer into a valid PNG byte stream with zero external crates
/// (uses uncompressed Stored DEFLATE blocks inside a zlib wrapper with Adler-32 + IEEE CRC-32).
/// Returns an empty `Vec` on zero/oversized dimensions, arithmetic overflow, or mismatched length.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    if width == 0 || height == 0 || width > MAX_PNG_DIM || height > MAX_PNG_DIM {
        return Vec::new();
    }
    let Some(row_bytes) = (width as usize).checked_mul(4) else {
        return Vec::new();
    };
    let Some(row_with_filter) = row_bytes.checked_add(1) else {
        return Vec::new();
    };
    let Some(expected_rgba) = row_bytes.checked_mul(height as usize) else {
        return Vec::new();
    };
    let Some(raw_len) = row_with_filter.checked_mul(height as usize) else {
        return Vec::new();
    };
    if rgba.len() != expected_rgba {
        return Vec::new();
    }

    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..(height as usize) {
        raw.push(0); // filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    let num_blocks = raw.len().div_ceil(MAX_STORED_DEFLATE_BLOCK).max(1);
    let mut zlib = Vec::with_capacity(raw.len() + num_blocks * 5 + 8);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: fastest / check bits valid (0x7801 % 31 == 0)

    let mut offset = 0usize;
    while offset < raw.len() {
        let remaining = raw.len() - offset;
        let block_len = remaining.min(MAX_STORED_DEFLATE_BLOCK);
        let is_final = offset + block_len >= raw.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = block_len as u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + block_len]);
        offset += block_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(zlib.len() + 80);
    out.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    crc = crc32_update(crc, chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(crc ^ 0xFFFF_FFFF).to_be_bytes());
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Encodes raw bytes using standard padded Base64 with zero external crates.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Encodes an RGBA buffer into a `data:image/png;base64,...` URI (empty string if invalid).
pub fn encode_rgba_png_data_url(width: u32, height: u32, rgba: &[u8]) -> String {
    let png = encode_rgba_png(width, height, rgba);
    if png.is_empty() {
        return String::new();
    }
    format!("data:image/png;base64,{}", encode_base64(&png))
}

/// Returns `true` when `path` is a UNC network or device path that must not be probed for icons.
pub(crate) fn is_unc_network_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let up = rest.to_ascii_uppercase();
        return up.starts_with(r"UNC\");
    }
    s.starts_with(r"\\") || s.starts_with("//")
}

/// Extracts the 32x32 icon for an executable, DLL, or `.ico` file, honoring an optional icon index
/// or negative resource ID (including `-1`). Uses `user32!PrivateExtractIconsW` natively for both
/// zero-based indices and negative resource IDs at exact target pixel dimensions, falling back to
/// `SHGetFileInfoW`. Rasterizes via `CreateDIBSection` + `DrawIconEx` for HiDPI/1bpp/24bpp fidelity.
pub fn extract_icon_data_url_with_index(icon_path: &Path, index: Option<i32>) -> Option<String> {
    use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
    use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, HICON};

    struct IconGuard(HICON);
    impl Drop for IconGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: sole owner of an icon returned by `PrivateExtractIconsW` or `SHGetFileInfoW`.
                unsafe {
                    let _ = DestroyIcon(self.0);
                }
            }
        }
    }

    if index == Some(i32::MIN) || is_unc_network_path(icon_path) || !icon_path.is_file() {
        return None;
    }

    let _com = ComGuard::new();
    let wide: Vec<u16> = icon_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let ext_low = icon_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let prefer_extract = index.is_some() || ext_low == "dll" || ext_low == "ico";

    let mut extracted_guard: Option<IconGuard> = None;
    if prefer_extract {
        if let Some(hicon) = private_extract_single_icon(&wide, index.unwrap_or(0), 32) {
            extracted_guard = Some(IconGuard(hicon));
        }
    }

    let icon_guard = match extracted_guard {
        Some(g) => g,
        None => {
            let mut sfi = SHFILEINFOW::default();
            // SAFETY: `wide` is NUL-terminated and COM STA is initialized on this thread.
            let ok = unsafe {
                SHGetFileInfoW(
                    PCWSTR(wide.as_ptr()),
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    Some(&mut sfi),
                    std::mem::size_of::<SHFILEINFOW>() as u32,
                    SHGFI_ICON | SHGFI_LARGEICON,
                )
            };
            if ok == 0 || sfi.hIcon.is_invalid() {
                return None;
            }
            IconGuard(sfi.hIcon)
        }
    };

    rasterize_hicon_to_data_url(icon_guard.0)
}

fn private_extract_single_icon(
    wide: &[u16],
    icon_index_or_neg_id: i32,
    size_px: i32,
) -> Option<windows::Win32::UI::WindowsAndMessaging::HICON> {
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, HICON};

    #[link(name = "user32")]
    extern "system" {
        fn PrivateExtractIconsW(
            sz_file_name: *const u16,
            n_icon_index: i32,
            cx_icon: i32,
            cy_icon: i32,
            phicon: *mut HICON,
            piconid: *mut u32,
            n_icons: u32,
            flags: u32,
        ) -> u32;
    }

    if icon_index_or_neg_id == i32::MIN || size_px <= 0 {
        return None;
    }

    let mut hicon = HICON::default();
    let mut icon_id = 0u32;
    // SAFETY: `wide` is NUL-terminated; `PrivateExtractIconsW` natively supports both
    // non-negative zero-based indices and negative resource IDs (such as `-1`).
    let count = unsafe {
        PrivateExtractIconsW(
            wide.as_ptr(),
            icon_index_or_neg_id,
            size_px,
            size_px,
            &mut hicon,
            &mut icon_id,
            1,
            0,
        )
    };
    if count == 0 || count == u32::MAX || hicon.is_invalid() {
        if !hicon.is_invalid() {
            // SAFETY: clean up unexpected handle if count indicated failure.
            unsafe {
                let _ = DestroyIcon(hicon);
            }
        }
        return None;
    }
    Some(hicon)
}

fn rasterize_hicon_to_data_url(hicon: windows::Win32::UI::WindowsAndMessaging::HICON) -> Option<String> {
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HBRUSH, HDC,
        HGDIOBJ,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DrawIconEx, DI_NORMAL};

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = ReleaseDC(None, self.0);
                }
            }
        }
    }

    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DeleteDC(self.0);
                }
            }
        }
    }

    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DeleteObject(HGDIOBJ::from(self.0));
                }
            }
        }
    }

    struct SelectGuard {
        dc: HDC,
        old: HGDIOBJ,
    }
    impl Drop for SelectGuard {
        fn drop(&mut self) {
            if !self.dc.is_invalid() && !self.old.is_invalid() {
                unsafe {
                    let _ = SelectObject(self.dc, self.old);
                }
            }
        }
    }

    const SIZE: i32 = 32;
    const PIXEL_BYTES: usize = (SIZE * SIZE * 4) as usize;

    let screen_dc = unsafe { GetDC(None) };
    if screen_dc.is_invalid() {
        return None;
    }
    let screen_guard = ScreenDcGuard(screen_dc);

    let mem_dc = unsafe { CreateCompatibleDC(Some(screen_guard.0)) };
    if mem_dc.is_invalid() {
        return None;
    }
    let mem_guard = MemDcGuard(mem_dc);

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIZE,
            biHeight: -SIZE, // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let draw_with_fill = |fill_byte: u8| -> Option<Vec<u8>> {
        let mut bits_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: `bmi` is a valid 32x32 32bpp top-down DIB header.
        let hbm = unsafe {
            CreateDIBSection(
                Some(screen_guard.0),
                &bmi,
                DIB_RGB_COLORS,
                &mut bits_ptr,
                None,
                0,
            )
        }
        .ok()?;
        let bmp_guard = BitmapGuard(hbm);
        if bits_ptr.is_null() {
            return None;
        }
        // SAFETY: `bits_ptr` points to `PIXEL_BYTES` exclusively owned writable memory for `hbm`.
        let buf = unsafe { std::slice::from_raw_parts_mut(bits_ptr.cast::<u8>(), PIXEL_BYTES) };
        buf.fill(fill_byte);

        let old_obj = unsafe { SelectObject(mem_guard.0, HGDIOBJ::from(bmp_guard.0)) };
        if old_obj.is_invalid() {
            return None;
        }
        let sel_guard = SelectGuard {
            dc: mem_guard.0,
            old: old_obj,
        };

        // SAFETY: `mem_guard.0` has our 32x32 DIB selected and `hicon` is valid.
        let drew = unsafe {
            DrawIconEx(
                mem_guard.0,
                0,
                0,
                hicon,
                SIZE,
                SIZE,
                0,
                Some(HBRUSH::default()),
                DI_NORMAL,
            )
        };
        drop(sel_guard);
        if drew.is_err() {
            return None;
        }
        // SAFETY: re-read pixel bytes after `SelectObject` restored prior bitmap.
        let out = unsafe { std::slice::from_raw_parts(bits_ptr.cast::<u8>(), PIXEL_BYTES) }.to_vec();
        drop(bmp_guard);
        Some(out)
    };

    let bgra_black = draw_with_fill(0x00)?;
    let has_alpha = bgra_black.as_chunks::<4>().0.iter().any(|px| px[3] != 0);

    let mut rgba = Vec::with_capacity(PIXEL_BYTES);
    if has_alpha {
        for px in bgra_black.as_chunks::<4>().0 {
            rgba.push(px[2]);
            rgba.push(px[1]);
            rgba.push(px[0]);
            rgba.push(px[3]);
        }
    } else {
        // Legacy 1bpp/24bpp icons do not write the alpha channel in `DrawIconEx`.
        // Re-render over white background and derive crisp per-pixel alpha from contrast.
        let bgra_white = draw_with_fill(0xFF)?;
        for (bpx, wpx) in bgra_black
            .as_chunks::<4>()
            .0
            .iter()
            .zip(bgra_white.as_chunks::<4>().0.iter())
        {
            let diff_b = i16::from(wpx[0]) - i16::from(bpx[0]);
            let diff_g = i16::from(wpx[1]) - i16::from(bpx[1]);
            let diff_r = i16::from(wpx[2]) - i16::from(bpx[2]);
            let max_diff = diff_b.max(diff_g).max(diff_r).clamp(0, 255);
            let alpha = (255 - max_diff) as u8;
            rgba.push(bpx[2]);
            rgba.push(bpx[1]);
            rgba.push(bpx[0]);
            rgba.push(alpha);
        }
    }

    let url = encode_rgba_png_data_url(SIZE as u32, SIZE as u32, &rgba);
    if url.is_empty() {
        None
    } else {
        Some(url)
    }
}

fn slice_within_buf(buf_start: usize, buf_len: usize, ptr: *const c_void, byte_len: usize) -> bool {
    if ptr.is_null() {
        return false;
    }
    let addr = ptr as usize;
    let Some(buf_end) = buf_start.checked_add(buf_len) else {
        return false;
    };
    let Some(end) = addr.checked_add(byte_len) else {
        return false;
    };
    addr >= buf_start && end <= buf_end
}

/// Extracts `ProductName` or `FileDescription` from the PE version resource of an executable.
/// Uses an 8-byte-aligned `Vec<u64>` buffer, strict bounds validation, and `read_unaligned`.
pub fn extract_pe_display_name(exe_path: &Path) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };

    if !exe_path.is_file() {
        return None;
    }

    let wide: Vec<u16> = exe_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), Some(&mut handle)) };
    if size == 0 || (size as usize) > 16 * 1024 * 1024 {
        return None;
    }

    let words_len = (size as usize).div_ceil(std::mem::size_of::<u64>());
    let mut data: Vec<u64> = vec![0u64; words_len];
    let buf_bytes_len = data.len() * std::mem::size_of::<u64>();
    let buf_start = data.as_ptr() as usize;

    unsafe {
        GetFileVersionInfoW(
            PCWSTR(wide.as_ptr()),
            Some(0),
            size,
            data.as_mut_ptr().cast(),
        )
    }
    .ok()?;

    let mut langs: Vec<(u16, u16)> = Vec::new();
    let trans_key: Vec<u16> = "\\VarFileInfo\\Translation"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut trans_ptr: *mut c_void = std::ptr::null_mut();
    let mut trans_len = 0u32;
    if unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            PCWSTR(trans_key.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
    }
    .as_bool()
        && trans_len >= 4
        && slice_within_buf(buf_start, buf_bytes_len, trans_ptr, trans_len as usize)
    {
        let count = (trans_len as usize) / 4;
        let base = trans_ptr.cast::<u16>();
        for i in 0..count {
            // SAFETY: bounds checked above against `data`; `read_unaligned` avoids alignment UB.
            let lang = unsafe { std::ptr::read_unaligned(base.add(i * 2)) };
            let cp = unsafe { std::ptr::read_unaligned(base.add(i * 2 + 1)) };
            langs.push((lang, cp));
        }
    }

    for fallback in [
        (0x0804u16, 0x04B0u16),
        (0x0409u16, 0x04B0u16),
        (0x0000u16, 0x04B0u16),
        (0x0409u16, 0x04E4u16),
    ] {
        if !langs.contains(&fallback) {
            langs.push(fallback);
        }
    }

    for (lang, cp) in langs {
        for field in ["ProductName", "FileDescription"] {
            let sub = format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{field}");
            let sub_w: Vec<u16> = sub.encode_utf16().chain(std::iter::once(0)).collect();
            let mut val_ptr: *mut c_void = std::ptr::null_mut();
            let mut val_len = 0u32;
            let ok = unsafe {
                VerQueryValueW(
                    data.as_ptr().cast(),
                    PCWSTR(sub_w.as_ptr()),
                    &mut val_ptr,
                    &mut val_len,
                )
            };
            let Some(byte_len) = (val_len as usize).checked_mul(2) else {
                continue;
            };
            if ok.as_bool()
                && val_len > 1
                && slice_within_buf(buf_start, buf_bytes_len, val_ptr, byte_len)
            {
                let base = val_ptr.cast::<u16>();
                let mut units = Vec::with_capacity(val_len as usize);
                for idx in 0..(val_len as usize) {
                    // SAFETY: bounds checked above against `data`; `read_unaligned` avoids alignment UB.
                    let u = unsafe { std::ptr::read_unaligned(base.add(idx)) };
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                }
                let text = String::from_utf16_lossy(&units).trim().to_string();
                if is_usable_pe_name(&text) {
                    return Some(text);
                }
            }
        }
    }
    None
}

fn is_usable_pe_name(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() < 2 {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    !(low == "windows"
        || low == "microsoft® windows® operating system"
        || low == "microsoft windows operating system"
        || low == "application"
        || low == "setup"
        || low.contains("todo:"))
}

fn strip_name_affixes(name: &str) -> &str {
    let mut s = name.trim();
    let low = s.to_ascii_lowercase();
    for prefix in ["electron.app.", "com.squirrel."] {
        if low.starts_with(prefix) && s.len() > prefix.len() {
            s = s[prefix.len()..].trim();
            break;
        }
    }
    let low_after = s.to_ascii_lowercase();
    for suffix in [".lnk", ".bat", ".cmd", ".vbs", ".msc", ".exe"] {
        if low_after.ends_with(suffix) && s.len() > suffix.len() {
            s = s[..s.len() - suffix.len()].trim();
            break;
        }
    }
    s
}

fn is_pascal_service_or_task_name(name: &str) -> bool {
    if name.contains(' ') || name.len() < 8 {
        return false;
    }
    let has_upper_transition = name
        .as_bytes()
        .windows(2)
        .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
    if !has_upper_transition {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "elevationservice",
        "service",
        "updater",
        "helper",
        "daemon",
        "agent",
        "monitor",
        "broker",
        "task",
    ];
    let low = name.to_ascii_lowercase();
    SUFFIXES.iter().any(|sfx| low.ends_with(sfx) && low.len() > sfx.len())
}

fn split_pascal_case(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 8);
    for (i, &c) in chars.iter().enumerate() {
        if i > 0 {
            let prev = chars[i - 1];
            let next_is_lower = chars
                .get(i + 1)
                .map(|nc| nc.is_ascii_lowercase())
                .unwrap_or(false);
            if c.is_ascii_uppercase()
                && (prev.is_ascii_lowercase()
                    || (prev.is_ascii_uppercase() && next_is_lower))
            {
                out.push(' ');
            }
        }
        out.push(c);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Replaces ugly raw names (SID, GUID, path fragment, generic component/subfolder, `.exe`/`.lnk`/
/// `.bat`/`.cmd`/`.vbs`/`.msc`, `electron.app.`/`com.squirrel.` prefixes, spaceless PascalCase
/// internal service/task names, or random hashes) with PE `ProductName`/`FileDescription` or a
/// clean human-readable name.
pub fn beautify_optimizer_display_name(
    raw_name: &str,
    exe_path: Option<&Path>,
    pe_name: Option<&str>,
) -> String {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return "未知应用".to_string();
    }
    let stripped = strip_name_affixes(trimmed);
    let affix_changed = stripped != trimmed;
    let needs_pe = is_ugly_display_name(trimmed) || is_ugly_display_name(stripped);

    if needs_pe {
        if let Some(pe) = pe_name.map(str::trim).filter(|s| is_usable_pe_name(s)) {
            return pe.to_string();
        }
        if is_pascal_service_or_task_name(stripped) {
            let spaced = split_pascal_case(stripped);
            if !spaced.is_empty() {
                return spaced;
            }
        }
        if let Some(stem) = exe_path
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str())
            .map(prettify_file_stem)
            .filter(|s| !s.is_empty())
        {
            return stem;
        }
        if !stripped.is_empty() {
            return stripped.to_string();
        }
    }

    if affix_changed && !stripped.is_empty() {
        // For prefixes like `electron.app.<name>` or `SampleTool.lnk`, prefer the clean stripped label.
        return stripped.to_string();
    }
    trimmed.to_string()
}

fn is_ugly_display_name(name: &str) -> bool {
    if name.len() <= 2 {
        return true;
    }
    let low = name.to_ascii_lowercase();
    if low.starts_with("s-1-")
        || low.starts_with("electron.app.")
        || low.starts_with("com.squirrel.")
        || low.ends_with(".exe")
        || low.ends_with(".lnk")
        || low.ends_with(".bat")
        || low.ends_with(".cmd")
        || low.ends_with(".vbs")
        || low.ends_with(".msc")
        || name.contains('\\')
        || name.contains('/')
        || name.contains(':')
    {
        return true;
    }
    if is_guid_like(name) || is_pascal_service_or_task_name(name) {
        return true;
    }
    const GENERIC_NAMES: &[&str] = &[
        "bin",
        "app",
        "x64",
        "x86",
        "win64",
        "win32",
        "release",
        "debug",
        "current",
        "latest",
        "program",
        "common",
        "launcher",
        "update",
        "updater",
        "client",
        "service",
        "clicktorun",
        "installer",
        "cef",
        "runtime",
        "helper",
        "agent",
        "tray",
        "daemon",
        "monitor",
        "host",
        "background",
        "setup",
        "bootstrap",
        "browser",
        "core",
    ];
    if GENERIC_NAMES.contains(&low.as_str()) {
        return true;
    }
    // Single all-lowercase ASCII executable/token name (e.g. `onedrive`, `my_helper`).
    if name.len() >= 3
        && !name.contains(' ')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return true;
    }
    // Random hash/token without spaces mixing digits and letters.
    if name.len() >= 14 && !name.contains(' ') {
        let has_alpha = name.bytes().any(|b| b.is_ascii_alphabetic());
        let has_digit = name.bytes().any(|b| b.is_ascii_digit());
        if has_alpha && has_digit {
            return true;
        }
    }
    false
}

/// Expands `%VAR%` environment placeholders strictly for read-only icon path lookup.
fn expand_env_vars_readonly(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + rel_end;
                let var: String = chars[i + 1..end].iter().collect();
                if !var.is_empty() {
                    if let Ok(val) = std::env::var(&var) {
                        out.push_str(val.trim());
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Parses a Win32 `DisplayIcon` string, handling leading `@`, `"C:\App\foo.exe,0"` (comma inside
/// quotes), `"C:\App\foo.exe",0`, and unquoted `C:\App\foo.exe,-101`.
pub fn parse_display_icon_path(raw: &str) -> Option<(PathBuf, Option<i32>)> {
    let trimmed_raw = raw.trim();
    let trimmed = trimmed_raw.strip_prefix('@').unwrap_or(trimmed_raw).trim();
    if trimmed.is_empty() {
        return None;
    }

    let (candidate_str, trailing_after_quote) = if let Some(after_open) = trimmed.strip_prefix('"') {
        if let Some(close_idx) = after_open.find('"') {
            (&after_open[..close_idx], Some(after_open[close_idx + 1..].trim()))
        } else {
            (after_open, None)
        }
    } else {
        (trimmed, None)
    };

    let parse_index = |s: &str| -> Option<i32> {
        let t = s.trim();
        if t.is_empty() {
            return None;
        }
        t.parse::<i32>().ok()
    };

    let mut path_part = candidate_str.trim();
    let mut icon_index: Option<i32> = None;

    if let Some(after) = trailing_after_quote {
        if let Some(rest) = after.strip_prefix(',') {
            icon_index = parse_index(rest);
        }
    }

    if icon_index.is_none() {
        if let Some((head, tail)) = path_part.rsplit_once(',') {
            if let Some(idx) = parse_index(tail) {
                path_part = head.trim();
                icon_index = Some(idx);
            }
        }
    }

    let unquoted = path_part.trim_matches('"').trim();
    if unquoted.is_empty() {
        return None;
    }
    let expanded = expand_env_vars_readonly(unquoted);
    let pb = PathBuf::from(expanded);
    if pb.as_os_str().is_empty() {
        None
    } else {
        Some((pb, icon_index))
    }
}

fn strip_kernel_prefixes(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let low = trimmed.to_ascii_lowercase();
    if let Some(rest) = low.strip_prefix(r"\systemroot\") {
        let suffix = &trimmed[trimmed.len() - rest.len()..];
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        return format!(r"{}\{suffix}", sys_root.trim_end_matches('\\'));
    }
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        if !rest.to_ascii_uppercase().starts_with("UNC\\") {
            return rest.to_string();
        }
    }
    trimmed.to_string()
}

fn resolve_bare_filename_in_path(name: &str) -> Option<PathBuf> {
    if name.contains('\\') || name.contains('/') || name.is_empty() {
        return None;
    }
    let candidates = if name.contains('.') {
        vec![name.to_string()]
    } else {
        vec![format!("{name}.exe"), name.to_string()]
    };
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let mut search_dirs: Vec<PathBuf> = vec![
        PathBuf::from(&sys_root).join("System32"),
        PathBuf::from(&sys_root),
    ];
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(';') {
            let d = dir.trim().trim_matches('"').trim();
            if !d.is_empty() {
                let pb = PathBuf::from(d);
                if is_unc_network_path(&pb) {
                    continue;
                }
                search_dirs.push(pb);
            }
        }
    }
    for dir in search_dirs {
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn resolve_squirrel_target(update_exe: &Path, command: &str) -> Option<PathBuf> {
    let fname = update_exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    if fname != "update.exe" {
        return None;
    }
    let tokens = split_windows_command_line(command).map(|(p, args)| {
        let mut all = vec![p];
        all.extend(args);
        all
    })?;
    let mut target_exe: Option<String> = None;
    let mut iter = tokens.iter().skip(1);
    while let Some(tok) = iter.next() {
        let low = tok.to_ascii_lowercase();
        if low == "--processstart" {
            if let Some(val) = iter.next() {
                target_exe = Some(val.trim_matches('"').to_string());
                break;
            }
        } else if let Some(rest) = low.strip_prefix("--processstart=") {
            let offset = tok.len() - rest.len();
            target_exe = Some(tok[offset..].trim_matches('"').to_string());
            break;
        }
    }
    let target_name = target_exe?;
    let base_dir = update_exe.parent()?;
    let mut app_dirs: Vec<PathBuf> = std::fs::read_dir(base_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_ascii_lowercase().starts_with("app-"))
                    .unwrap_or(false)
        })
        .collect();
    app_dirs.sort_by(|a, b| b.cmp(a));
    for dir in app_dirs {
        let cand = dir.join(&target_name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    let direct = base_dir.join(&target_name);
    direct.is_file().then_some(direct)
}

/// Resolves the best executable/icon file path for a `StartupItem`, stripping kernel prefixes,
/// resolving bare filenames via `System32`/`PATH`, following Squirrel `--processStart`, and
/// resolving `.lnk` shortcuts via `rcleaner_core::extract_lnk_target_path`.
pub fn resolve_startup_icon_source(item: &StartupItem) -> Option<PathBuf> {
    let candidate = item.executable_path.clone().or_else(|| {
        item.command
            .as_deref()
            .and_then(extract_executable_from_command)
    })?;
    let raw_str = candidate.to_string_lossy();
    let cleaned = strip_kernel_prefixes(&expand_env_vars_readonly(&raw_str));
    let mut expanded = PathBuf::from(&cleaned);

    if !expanded.is_file() && !cleaned.contains('\\') && !cleaned.contains('/') {
        if let Some(found) = resolve_bare_filename_in_path(&cleaned) {
            expanded = found;
        }
    }

    if let Some(cmd) = item.command.as_deref() {
        if let Some(squirrel_exe) = resolve_squirrel_target(&expanded, cmd) {
            return Some(squirrel_exe);
        }
    }

    let is_lnk = expanded
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("lnk"))
        .unwrap_or(false);
    if is_lnk {
        if let Some(target) = extract_lnk_target_path(&expanded) {
            if target.is_file() {
                return Some(target);
            }
        }
    }

    if expanded.is_file() {
        Some(expanded)
    } else {
        None
    }
}

fn scan_dir_for_primary_exe(dir: &Path, target_low: &str, max_entries: usize) -> Option<PathBuf> {
    let mut first_exe: Option<PathBuf> = None;
    let rd = std::fs::read_dir(dir).ok()?;
    for entry in rd.flatten().take(max_entries) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let is_exe = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if !is_exe {
            continue;
        }
        let stem_low = p
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if stem_low.starts_with("unins")
            || stem_low.starts_with("uninstall")
            || stem_low.starts_with("setup")
            || stem_low.starts_with("update")
            || stem_low.starts_with("crash")
        {
            continue;
        }
        if !target_low.is_empty()
            && (target_low.contains(&stem_low) || stem_low.contains(target_low))
        {
            return Some(p);
        }
        if first_exe.is_none() {
            first_exe = Some(p);
        }
    }
    first_exe
}

/// Resolves the best icon source file and optional resource index for an installed application:
/// 1) `app.display_icon` already read by `rcleaner_core` (zero duplicate registry open);
/// 2) non-host executable from `uninstall_string` / `quiet_uninstall_string`;
/// 3) primary `.exe` inside `install_location` up to depth 2 (root + `bin/`, `app-*/`, `current/`).
///
/// Rejects UNC network paths to avoid SMB/NTLM credential probing.
pub fn resolve_installed_app_icon_source(app: &InstalledApp) -> Option<(PathBuf, Option<i32>)> {
    if let Some(raw_icon) = app.display_icon.as_deref() {
        if let Some((pb, idx)) = parse_display_icon_path(raw_icon) {
            if !is_unc_network_path(&pb) && idx != Some(i32::MIN) && pb.is_file() {
                return Some((pb, idx));
            }
        }
    }

    for uninst in [&app.uninstall_string, &app.quiet_uninstall_string]
        .into_iter()
        .flatten()
    {
        if let Some((prog, _)) = split_windows_command_line(uninst) {
            let pb = PathBuf::from(strip_kernel_prefixes(&expand_env_vars_readonly(&prog)));
            if is_unc_network_path(&pb) {
                continue;
            }
            let file_low = pb
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            const SKIP_HOSTS: &[&str] = &[
                "msiexec.exe",
                "rundll32.exe",
                "cmd.exe",
                "powershell.exe",
                "pwsh.exe",
                "wscript.exe",
                "cscript.exe",
            ];
            if !SKIP_HOSTS.contains(&file_low.as_str()) && pb.is_file() {
                return Some((pb, None));
            }
        }
    }

    if let Some(ref loc) = app.install_location {
        if !is_unc_network_path(loc) && loc.is_dir() {
            let target_low = app.display_name.trim().to_ascii_lowercase();
            if let Some(found) = scan_dir_for_primary_exe(loc, &target_low, 64) {
                return Some((found, None));
            }
            if let Ok(rd) = std::fs::read_dir(loc) {
                let mut subdirs: Vec<PathBuf> = rd
                    .flatten()
                    .take(64)
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                subdirs.sort_by(|a, b| {
                    let rank = |p: &Path| -> u8 {
                        let n = p
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_default();
                        if n == "current" {
                            0
                        } else if n == "bin" {
                            1
                        } else if n.starts_with("app-") {
                            2
                        } else {
                            3
                        }
                    };
                    rank(a).cmp(&rank(b)).then_with(|| b.cmp(a))
                });
                let mut fallback: Option<PathBuf> = None;
                for sub in subdirs.into_iter().take(16) {
                    if let Some(found) = scan_dir_for_primary_exe(&sub, &target_low, 64) {
                        let stem_low = found
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_default();
                        if !target_low.is_empty()
                            && (target_low.contains(&stem_low) || stem_low.contains(&target_low))
                        {
                            return Some((found, None));
                        }
                        if fallback.is_none() {
                            fallback = Some(found);
                        }
                    }
                }
                if let Some(f) = fallback {
                    return Some((f, None));
                }
            }
        }
    }

    None
}

fn is_guid_like(s: &str) -> bool {
    let inner = s
        .strip_prefix('{')
        .and_then(|v| v.strip_suffix('}'))
        .unwrap_or(s);
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let expected = [8usize, 4, 4, 4, 12];
    parts
        .iter()
        .zip(expected)
        .all(|(p, len)| p.len() == len && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn prettify_file_stem(stem: &str) -> String {
    let replaced = stem.replace(['_', '-'], " ");
    let collapsed = replaced.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() => {
            format!("{}{}", first.to_ascii_uppercase(), chars.as_str())
        }
        Some(_) => collapsed,
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_positive_index_and_negative_resource_id_and_rejects_missing_path() {
        let missing = Path::new(r"C:\RCleanerNonExistent\missing_icon_target.exe");
        assert!(extract_icon_data_url_with_index(missing, Some(0)).is_none());
        assert!(extract_icon_data_url_with_index(missing, Some(-1)).is_none());

        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let shell32 = PathBuf::from(&sys_root).join("System32").join("shell32.dll");
        if shell32.is_file() {
            let pos = extract_icon_data_url_with_index(&shell32, Some(0));
            assert!(
                pos.as_deref()
                    .is_some_and(|u| u.starts_with("data:image/png;base64,iVBORw0KGgo")),
                "expected valid PNG data URL for shell32.dll index 0"
            );
            let neg = extract_icon_data_url_with_index(&shell32, Some(-1));
            assert!(
                neg.as_deref()
                    .is_some_and(|u| u.starts_with("data:image/png;base64,iVBORw0KGgo")),
                "expected valid PNG data URL for shell32.dll resource ID -1"
            );
        }

        let explorer = PathBuf::from(&sys_root).join("explorer.exe");
        assert!(extract_icon_data_url_with_index(&explorer, Some(i32::MIN)).is_none());
        assert!(
            extract_icon_data_url_with_index(Path::new(r"\\server\share\app.exe"), Some(0))
                .is_none()
        );
    }
}
