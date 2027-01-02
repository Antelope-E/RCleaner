//! RCleaner desktop Tauri v2 host library registering all 90 IPC commands and shared state.

pub mod app_prefs;
pub mod browser_ops;
pub mod commands;
pub mod icon_util;
pub mod memory_worker;
pub mod privilege;
pub mod single_instance;
pub mod skip_uac;
pub mod state;
pub mod tray;
pub mod updater;

use std::sync::atomic::Ordering;

use app_prefs::CloseBehavior;
use state::AppState;
use tauri::{Emitter, Manager};

/// Event emitted when closing the main window needs user confirmation.
pub const CLOSE_CONFIRM_EVENT_NAME: &str = "rcleaner://close-confirm-needed";

fn show_native_message_box(title: &str, body: &str, is_error: bool) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            kind: u32,
        ) -> i32;
    }
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    const MB_ICONWARNING: u32 = 0x0000_0030;
    let flags = MB_OK | if is_error { MB_ICONERROR } else { MB_ICONWARNING };
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let body_w: Vec<u16> = body.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = MessageBoxW(std::ptr::null_mut(), body_w.as_ptr(), title_w.as_ptr(), flags);
    }
}

/// Builds and launches the RCleaner desktop application window.
pub fn run() {
    #[cfg(windows)]
    let app_state = AppState::new_production();

    #[cfg(not(windows))]
    compile_error!("RCleaner desktop targets Windows 10/11 only");

    let builder = tauri::Builder::default()
        .manage(app_state)
        .setup(|app| {
            let cli_args: Vec<String> = std::env::args_os()
                .skip(1)
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            if let Some(action) = privilege::parse_pending_action_from_args(cli_args.iter()) {
                if privilege::is_current_process_elevated() {
                    if let Ok(exe) = std::env::current_exe() {
                        let enable = action == privilege::PENDING_ACTION_ENABLE_SKIP_UAC;
                        if skip_uac::set_skip_uac_enabled(enable, &exe).is_err() {
                            show_native_message_box(
                                "RCleaner",
                                "未能更新自动管理员启动设置，请确认当前具备管理员权限",
                                false,
                            );
                        }
                    }
                }
            }
            let st = app.state::<AppState>();
            st.start_memory_worker(app.handle().clone());
            st.start_tray(app.handle().clone());
            if let Some(main_win) = app.get_webview_window("main") {
                crate::tray::bring_main_window_to_front(&main_win);
            }
            Ok(())
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                let st = window.state::<AppState>();
                if st.force_exit_requested.load(Ordering::SeqCst) {
                    st.stop_tray();
                    st.stop_memory_worker();
                    return;
                }
                let prefs = st.get_app_preferences();
                let mem = st.get_memory_settings();
                let has_active_memory_automation = mem.auto_clean_on_threshold
                    || mem.auto_clean_on_interval
                    || mem.hotkey_enabled;

                match prefs.close_behavior {
                    CloseBehavior::MinimizeToTray => {
                        if st.is_tray_alive() {
                            api.prevent_close();
                            let _ = window.hide();
                        } else {
                            st.stop_tray();
                            st.stop_memory_worker();
                            st.cancel_all_tasks();
                        }
                    }
                    CloseBehavior::Ask => {
                        api.prevent_close();
                        let _ = window.emit(
                            CLOSE_CONFIRM_EVENT_NAME,
                            serde_json::json!({
                                "has_active_memory_automation": has_active_memory_automation
                            }),
                        );
                    }
                    CloseBehavior::Exit => {
                        if !prefs.close_prompt_remembered && has_active_memory_automation {
                            api.prevent_close();
                            let _ = window.emit(
                                CLOSE_CONFIRM_EVENT_NAME,
                                serde_json::json!({
                                    "has_active_memory_automation": true
                                }),
                            );
                        } else {
                            st.stop_tray();
                            st.stop_memory_worker();
                            st.cancel_all_tasks();
                        }
                    }
                }
            }
            tauri::WindowEvent::Destroyed => {
                let st = window.state::<AppState>();
                st.stop_tray();
                st.stop_memory_worker();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            // Task, storage & privilege (4)
            commands::cancel_task,
            commands::get_app_paths,
            commands::get_privilege_status,
            commands::relaunch_as_admin,
            // Health check (2)
            commands::run_health_check,
            commands::execute_health_check_clean,
            // Cleaner & registry (6)
            commands::scan_custom_clean,
            commands::scan_system_and_ai,
            commands::scan_browser_caches,
            commands::execute_custom_clean,
            commands::scan_registry_orphans,
            commands::clean_registry_orphans_with_backup,
            // Browsers read-only inspection + safe graceful close (2)
            commands::inspect_browsers,
            commands::close_browser_processes,
            // Social & AI (3)
            commands::scan_social_data,
            commands::scan_ai_caches,
            commands::analyze_ai_model_space,
            // Startup & optimizer (12)
            commands::list_startup_items,
            commands::set_startup_item_enabled,
            commands::scan_optimizer_groups,
            commands::sample_processes_once,
            commands::list_optimizer_snapshots,
            commands::apply_scene_profile,
            commands::rollback_optimizer_snapshot,
            commands::list_optimizer_apps,
            commands::sleep_optimizer_app,
            commands::wake_optimizer_app,
            commands::wake_all_optimizer_apps,
            commands::set_optimizer_app_excluded,
            // Disk analyzer, health, ledger, tree drill-down & shell reveal (14)
            commands::list_local_drives,
            commands::analyze_disk,
            commands::get_disk_tree_children,
            commands::open_in_explorer,
            commands::pick_directory,
            commands::list_disk_snapshots,
            commands::save_disk_snapshot,
            commands::diff_disk_snapshots,
            commands::inspect_disks_health,
            commands::load_disk_health_ledger,
            commands::record_disk_health_snapshot,
            commands::set_disk_tbw_budget,
            commands::format_disk_health_text_report,
            commands::recycle_disk_top_files,
            // Duplicates, uninstaller, post-uninstall leftovers & WinGet (11)
            commands::find_duplicates,
            commands::clean_duplicates,
            commands::list_installed_apps,
            commands::preview_app_leftovers,
            commands::run_uninstall_app,
            commands::run_uninstall_and_wait,
            commands::remove_broken_uninstall_entry,
            commands::scan_post_uninstall_leftovers,
            commands::clean_post_uninstall_leftovers,
            commands::list_winget_upgrades,
            commands::run_winget_batch_upgrades,
            // Offline system slimming (15)
            commands::analyze_old_drivers,
            commands::backup_and_delete_old_driver,
            commands::list_driver_backups,
            commands::restore_backed_up_driver,
            commands::inspect_windows_search_db,
            commands::rebuild_windows_search_index,
            commands::list_this_pc_namespaces,
            commands::disable_this_pc_entries_with_backup,
            commands::inspect_hibernation_status,
            commands::set_hibernation_enabled,
            commands::get_cached_winsxs_analysis,
            commands::analyze_winsxs_component_store,
            commands::clean_winsxs_component_store,
            commands::inspect_legacy_windows_installations,
            commands::open_disk_cleanup,
            // Memory cleaner & on-demand skip-UAC (6)
            commands::get_memory_snapshot,
            commands::clean_memory_now,
            commands::get_memory_cleaner_settings,
            commands::save_memory_cleaner_settings,
            commands::get_skip_uac_status,
            commands::set_skip_uac_enabled,
            // Context menu, Explorer restart, backup management, prefs, close action & updater (13)
            commands::list_context_menu_items,
            commands::set_context_menu_classic_enabled,
            commands::set_context_menu_shell_new_enabled,
            commands::set_context_menu_clsid_blocked,
            commands::set_win11_classic_menu_enabled,
            commands::restart_explorer,
            commands::get_backup_storage_summary,
            commands::purge_backup_storage,
            commands::get_app_preferences,
            commands::save_app_preferences,
            commands::perform_window_close_action,
            commands::check_app_update,
            commands::open_external_url,
            // Recycle Bin (2)
            commands::inspect_recycle_bin,
            commands::empty_recycle_bin,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(_) => {
            show_native_message_box(
                "RCleaner 启动失败",
                "程序主窗口初始化失败，请重试或重新安装",
                true,
            );
            return;
        }
    };

    app.run(|app_handle, event| {
        if matches!(event, tauri::RunEvent::Exit) {
            let st = app_handle.state::<AppState>();
            st.stop_tray();
            st.stop_memory_worker();
            single_instance::release_for_handoff();
        }
    });
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use rcleaner_core::{
        analyze_disk_with_tree, AppPaths, CoreError, DeleteStrategy, DiskScanOptions,
        FileCleanOutcomeKind, FileDeleter, NoopProgressReporter, ProgressEvent, ProgressReporter,
        ProgressStage, RiskTier, ScheduledTaskSpec, StartupItem, StartupSourceKind, StorageMode,
    };

    use crate::browser_ops::{map_browser_name_to_exe, validate_browser_targets};
    use crate::commands::{
        build_startup_item_view, execute_selected_paths_core, is_path_within_root,
        validate_explorer_target_syntax, ExecutePathsRequest, REGISTERED_COMMAND_NAMES,
    };
    use crate::icon_util::{
        beautify_optimizer_display_name, encode_rgba_png, encode_rgba_png_data_url,
        parse_display_icon_path,
    };
    use crate::memory_worker::{
        parse_hotkey, MemoryCleanerSettings, ThresholdCooldownTracker, DEFAULT_HOTKEY,
        DEFAULT_INTERVAL_MINUTES, DEFAULT_THRESHOLD_PERCENT, MOD_CONTROL, MOD_SHIFT,
        THRESHOLD_BACKOFF_SECS, THRESHOLD_MIN_PERCENT,
    };
    use crate::privilege::{
        parse_pending_action_from_args, query_privilege_status, validate_pending_action,
        PENDING_ACTION_DISABLE_SKIP_UAC, PENDING_ACTION_ENABLE_SKIP_UAC,
    };
    use crate::skip_uac::{
        build_skip_uac_sddl, exe_paths_match, has_skip_uac_launch_arg,
    };
    use crate::state::{
        AppState, CacheInvalidationMask, TaskProgressPayload, ThrottledProgressReporter,
        MAX_DISK_TREE_SESSIONS,
    };

    #[test]
    fn app_state_task_registration_cancel_and_raii_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().to_path_buf(),
        ));
        assert_eq!(state.active_task_count(), 0);

        let (tok1, guard1) = state.register_task("task-alpha");
        let (tok_child, guard_child) = state.register_task("task-alpha:sub");
        assert_eq!(state.active_task_count(), 2);
        assert!(!tok1.is_cancelled());
        assert!(!tok_child.is_cancelled());
        // Prefix-based cancel hits parent and child tasks together.
        assert!(state.cancel_task("task-alpha"));
        assert!(tok1.is_cancelled());
        assert!(tok_child.is_cancelled());
        assert!(!state.cancel_task("non-existent"));
        drop(guard_child);

        let (tok2, guard2) = state.register_task("task-alpha");
        assert!(!tok2.is_cancelled());
        assert_eq!(state.active_task_count(), 1);
        drop(guard1);
        assert_eq!(state.active_task_count(), 1);
        assert!(!tok2.is_cancelled());

        drop(guard2);
        assert_eq!(state.active_task_count(), 0);
    }

    #[test]
    fn app_state_caches_health_files_startup_items_and_bounded_disk_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().to_path_buf(),
        ));

        let f1 = tmp.path().join("a.tmp");
        let f2 = tmp.path().join("b.tmp");
        let mut hmap = HashMap::new();
        hmap.insert("clean:r1".to_string(), vec![f1.clone(), f2.clone()]);
        hmap.insert("clean:r2".to_string(), vec![f2.clone()]);
        state.set_health_check_files(hmap);
        let resolved = state.get_health_check_files_for_items(&[
            "clean:r1".to_string(),
            "clean:r2".to_string(),
        ]);
        assert_eq!(resolved.len(), 2);

        let item = StartupItem {
            id: "run:test:1".to_string(),
            name: "SampleApp".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: None,
            executable_path: None,
            publisher: None,
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: "HKCU\\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        state.replace_startup_cache(std::slice::from_ref(&item));
        assert!(state.get_cached_startup_item("run:test:1").unwrap().enabled);
        let mut disabled = item.clone();
        disabled.enabled = false;
        state.upsert_startup_cache(disabled);
        assert!(!state.get_cached_startup_item("run:test:1").unwrap().enabled);

        let mut opts = DiskScanOptions::for_root(tmp.path().to_path_buf());
        opts.prefer_mft = false;
        let cancel = rcleaner_core::CancelToken::new();
        let mut ids = Vec::with_capacity(MAX_DISK_TREE_SESSIONS + 1);
        for _ in 0..=MAX_DISK_TREE_SESSIONS {
            let (_, tree) = analyze_disk_with_tree(&opts, &cancel, &NoopProgressReporter).unwrap();
            ids.push(state.insert_disk_tree_session(Arc::new(tree)));
        }
        assert_eq!(state.disk_tree_session_count(), MAX_DISK_TREE_SESSIONS);
        assert!(state.get_disk_tree_session(&ids[0]).is_none());
        for retained in &ids[1..] {
            assert!(state.get_disk_tree_session(retained).is_some());
        }
    }

    #[test]
    fn icon_util_beautifies_sids_guids_and_encodes_valid_png_header() {
        let exe = Path::new(r"C:\Apps\MySuite\my_tool.exe");
        assert_eq!(
            beautify_optimizer_display_name(
                "S-1-5-21-1234567890-987654321",
                Some(exe),
                Some("My Suite Studio")
            ),
            "My Suite Studio"
        );
        assert_eq!(
            beautify_optimizer_display_name(
                "{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}",
                Some(exe),
                None
            ),
            "My tool"
        );
        assert_eq!(
            beautify_optimizer_display_name("bin", Some(exe), Some("Friendly Name")),
            "Friendly Name"
        );
        assert_eq!(
            beautify_optimizer_display_name("ClickToRun", Some(exe), Some("Microsoft Office")),
            "Microsoft Office"
        );
        assert_eq!(
            beautify_optimizer_display_name("Installer", Some(exe), Some("Visual Studio Installer")),
            "Visual Studio Installer"
        );
        assert_eq!(
            beautify_optimizer_display_name("cef", Some(exe), Some("Chromium Component")),
            "Chromium Component"
        );
        assert_eq!(
            beautify_optimizer_display_name("onedrive", Some(exe), Some("Microsoft OneDrive")),
            "Microsoft OneDrive"
        );
        assert_eq!(
            beautify_optimizer_display_name("SampleTool.lnk", None, None),
            "SampleTool"
        );
        assert_eq!(
            beautify_optimizer_display_name("electron.app.示例工具", None, None),
            "示例工具"
        );
        assert_eq!(
            beautify_optimizer_display_name("AppShellElevationService", None, None),
            "App Shell Elevation Service"
        );
        assert_eq!(
            beautify_optimizer_display_name("SoftLandingCreativeManagementTask", None, None),
            "Soft Landing Creative Management Task"
        );
        assert_eq!(
            beautify_optimizer_display_name("Readable App", Some(exe), Some("Other")),
            "Readable App"
        );
        assert_eq!(
            parse_display_icon_path(r#""C:\App\foo.exe,0""#),
            Some((std::path::PathBuf::from(r"C:\App\foo.exe"), Some(0)))
        );
        assert_eq!(
            parse_display_icon_path(r#""C:\App\foo.exe",-101"#),
            Some((std::path::PathBuf::from(r"C:\App\foo.exe"), Some(-101)))
        );
        assert_eq!(
            parse_display_icon_path(r"C:\App\bar.exe,0"),
            Some((std::path::PathBuf::from(r"C:\App\bar.exe"), Some(0)))
        );
        assert_eq!(
            parse_display_icon_path(r#"@"C:\App\res.dll",-102"#),
            Some((std::path::PathBuf::from(r"C:\App\res.dll"), Some(-102)))
        );
        assert!(crate::icon_util::is_unc_network_path(Path::new(r"\\server\share\app.exe")));
        assert!(crate::icon_util::is_unc_network_path(Path::new(r"\\?\UNC\server\share\app.exe")));
        assert!(!crate::icon_util::is_unc_network_path(Path::new(r"\\?\C:\Apps\app.exe")));
        assert!(crate::icon_util::extract_icon_data_url_with_index(
            Path::new(r"C:\Windows\explorer.exe"),
            Some(i32::MIN)
        )
        .is_none());

        assert!(encode_rgba_png(0, 32, &[]).is_empty());
        assert!(encode_rgba_png(32, 0, &[]).is_empty());
        assert!(encode_rgba_png(2, 2, &[0u8; 4]).is_empty());
        assert!(encode_rgba_png_data_url(0, 4, &[]).is_empty());

        let rgba = vec![255u8; 2 * 2 * 4];
        let png = encode_rgba_png(2, 2, &rgba);
        assert_eq!(&png[0..8], &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        let url = encode_rgba_png_data_url(2, 2, &rgba);
        assert!(url.starts_with("data:image/png;base64,iVBORw0KGgo"));
    }

    #[test]
    fn explorer_and_driver_backup_path_guards_block_bypass() {
        assert!(validate_explorer_target_syntax(r"\\server\share\file.txt").is_err());
        assert!(validate_explorer_target_syntax("C:\\temp\\bad\nfile.txt").is_err());
        assert!(validate_explorer_target_syntax("C:\\temp\\bad\"file.txt").is_err());
        assert!(validate_explorer_target_syntax("relative/path.txt").is_err());
        assert!(validate_explorer_target_syntax(r"C:\Windows\explorer.exe").is_ok());

        let root = Path::new(r"C:\RCleaner");
        assert!(is_path_within_root(root, Path::new(r"C:\RCleaner\driver_backups")));
        assert!(!is_path_within_root(root, Path::new(r"C:\RCleaner_evil\drv")));
        assert!(!is_path_within_root(root, Path::new(r"C:\RCleaner\..\evil")));
    }

    #[test]
    fn progress_reporter_throttles_bursts_and_passes_stage_changes_and_completion() {
        let emitted: Arc<Mutex<Vec<TaskProgressPayload>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&emitted);
        let reporter = ThrottledProgressReporter::new(
            "t-1",
            Duration::from_millis(200),
            move |payload| {
                sink.lock().unwrap().push(payload);
            },
        );

        let make_evt = |stage, processed, total| ProgressEvent {
            stage,
            processed_items: processed,
            estimated_total_items: Some(total),
            scanned_bytes: processed * 100,
            current_path_summary: Some("sandbox".to_string()),
        };

        reporter.report(make_evt(ProgressStage::CleanerScan, 1, 10));
        reporter.report(make_evt(ProgressStage::CleanerScan, 2, 10));
        reporter.report(make_evt(ProgressStage::CleanerScan, 3, 10));
        reporter.report(make_evt(ProgressStage::SocialScan, 1, 5));
        reporter.report(make_evt(ProgressStage::SocialScan, 5, 5));

        let events = emitted.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].task_id, "t-1");
        assert_eq!(events[0].processed, 1);
        assert_eq!(events[1].stage, ProgressStage::SocialScan);
        assert_eq!(events[1].processed, 1);
        assert_eq!(events[2].processed, 5);
        assert_eq!(events[2].total_estimate, Some(5));
    }

    #[test]
    fn progress_reporter_forwards_winget_streaming_stages_without_dropping() {
        let emitted: Arc<Mutex<Vec<TaskProgressPayload>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&emitted);
        let reporter = ThrottledProgressReporter::new(
            "t-winget",
            Duration::from_millis(200),
            move |payload| {
                sink.lock().unwrap().push(payload);
            },
        );

        let messages = [
            "Acme.Demo · 正在准备软件源",
            "Acme.Demo · 正在下载 42.6 MB / 186 MB",
            "Acme.Demo · 正在校验安装包哈希",
            "Acme.Demo · 正在安装更新",
        ];
        for msg in messages {
            reporter.report(ProgressEvent {
                stage: ProgressStage::WinGetBatchUpgrade,
                processed_items: 0,
                estimated_total_items: Some(1),
                scanned_bytes: 0,
                current_path_summary: Some(msg.to_string()),
            });
        }

        let events = emitted.lock().unwrap();
        assert_eq!(events.len(), 4);
        for (evt, expected) in events.iter().zip(messages.iter()) {
            assert_eq!(evt.task_id, "t-winget");
            assert_eq!(evt.stage, ProgressStage::WinGetBatchUpgrade);
            assert_eq!(evt.current_path.as_deref(), Some(*expected));
        }
    }

    #[test]
    fn ipc_command_payload_and_core_error_serialization_contracts() {
        let err_json = serde_json::to_value(&CoreError::Cancelled).unwrap();
        assert_eq!(err_json["code"], "CANCELLED");
        assert!(err_json["message"].is_string());
        assert_eq!(err_json["retryable"], false);
        assert!(err_json.get("details").is_some());

        let perm_json = serde_json::to_value(&CoreError::Win32 {
            api: "ShellExecuteW",
            code: 5,
            message: "denied".to_string(),
        })
        .unwrap();
        assert_eq!(perm_json["code"], "PERMISSION_DENIED");

        let spec_json = serde_json::json!({
            "task_name": "NightlyClean",
            "description": "demo",
            "executable_path": "C:\\Tools\\RCleaner.exe",
            "arguments": "--dry-run",
            "working_directory": null,
            "run_level": "least_privilege",
            "trigger": { "kind": "daily", "hour": 3, "minute": 30 },
            "start_when_available": true,
            "allow_start_on_batteries": true
        });
        let spec: ScheduledTaskSpec = serde_json::from_value(spec_json).unwrap();
        let xml = rcleaner_core::build_task_xml(&spec).unwrap();
        assert!(xml.contains("NightlyClean"));
    }

    #[test]
    fn execute_clean_blocks_unconfirmed_caution_and_allows_confirmed_in_tempdir() {
        struct RecordingDeleter {
            deleted: Arc<Mutex<Vec<String>>>,
        }
        impl FileDeleter for RecordingDeleter {
            fn strategy(&self) -> DeleteStrategy {
                DeleteStrategy::Permanent
            }
            fn delete_file(&self, path: &std::path::Path) -> rcleaner_core::CoreResult<()> {
                self.deleted
                    .lock()
                    .unwrap()
                    .push(path.to_string_lossy().into_owned());
                fs::remove_file(path)?;
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let safe_file = tmp.path().join("safe.tmp");
        let caution_file = tmp.path().join("caution.bin");
        fs::write(&safe_file, b"aaa").unwrap();
        fs::write(&caution_file, b"bbb").unwrap();

        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().join("data"),
        ));
        state.record_scanned_tier(&safe_file, "rule.safe".to_string(), RiskTier::Safe);
        state.record_scanned_tier(&caution_file, "rule.caution".to_string(), RiskTier::Caution);

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let deleter = RecordingDeleter {
            deleted: Arc::clone(&recorded),
        };
        let cancel = rcleaner_core::CancelToken::new();

        let paths_both = [
            safe_file.to_string_lossy().into_owned(),
            caution_file.to_string_lossy().into_owned(),
        ];
        let r1 = execute_selected_paths_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &paths_both,
                strategy: DeleteStrategy::Permanent,
                allow_caution: false,
                default_rule_id: "test",
            },
            &deleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(r1.deleted_files, 1);
        assert_eq!(r1.skipped_protected_files, 1);
        assert!(!safe_file.exists());
        assert!(caution_file.exists());
        assert!(r1
            .outcomes
            .iter()
            .any(|o| o.kind == FileCleanOutcomeKind::SkippedProtected));

        // Unscanned arbitrary path must be blocked by the session allowlist.
        let unscanned_file = tmp.path().join("unscanned.txt");
        fs::write(&unscanned_file, b"keep").unwrap();
        let unscanned_arg = [unscanned_file.to_string_lossy().into_owned()];
        let err_unscanned = execute_selected_paths_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &unscanned_arg,
                strategy: DeleteStrategy::Permanent,
                allow_caution: true,
                default_rule_id: "test",
            },
            &deleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap_err();
        assert!(matches!(err_unscanned, CoreError::UnsafePath { .. }));
        assert!(unscanned_file.exists());

        let path_caution = [caution_file.to_string_lossy().into_owned()];
        let r2 = execute_selected_paths_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &path_caution,
                strategy: DeleteStrategy::Permanent,
                allow_caution: true,
                default_rule_id: "test",
            },
            &deleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(r2.deleted_files, 1);
        assert!(!caution_file.exists());
    }

    #[test]
    fn query_privilege_status_returns_valid_readonly_integrity_level() {
        let status = query_privilege_status().unwrap();
        assert!(matches!(
            status.integrity_level.as_str(),
            "system" | "high" | "medium" | "low" | "untrusted"
        ));
    }

    #[test]
    fn browser_close_whitelist_allows_only_four_browsers() {
        assert_eq!(map_browser_name_to_exe("Google Chrome"), Some("chrome.exe"));
        assert_eq!(map_browser_name_to_exe("msedge.exe"), Some("msedge.exe"));
        assert_eq!(map_browser_name_to_exe("Brave"), Some("brave.exe"));
        assert_eq!(map_browser_name_to_exe("Mozilla Firefox"), Some("firefox.exe"));
        assert_eq!(map_browser_name_to_exe("explorer.exe"), None);
        assert_eq!(map_browser_name_to_exe("svchost.exe"), None);
        assert_eq!(map_browser_name_to_exe("cmd.exe"), None);
        assert_eq!(map_browser_name_to_exe("1234"), None);

        let err = validate_browser_targets(&["explorer.exe".to_string()]).unwrap_err();
        assert!(matches!(err, CoreError::ProtectedTarget { .. }));
        let err2 = validate_browser_targets(&["svchost.exe".to_string()]).unwrap_err();
        assert!(matches!(err2, CoreError::ProtectedTarget { .. }));

        let ok = validate_browser_targets(&[
            "Google Chrome".to_string(),
            "chrome.exe".to_string(),
            "Microsoft Edge".to_string(),
        ])
        .unwrap();
        assert_eq!(ok.len(), 2);
    }

    #[test]
    fn skip_uac_path_compare_and_reentry_guard() {
        assert!(exe_paths_match(
            r#""C:\Apps\RCleaner\RCleaner-v0.6.0.exe""#,
            Path::new(r"\\?\c:\apps\rcleaner\rcleaner-v0.6.0.exe")
        ));
        assert!(!exe_paths_match(
            r"C:\Apps\Old\RCleaner.exe",
            Path::new(r"C:\Apps\New\RCleaner.exe")
        ));
        assert!(has_skip_uac_launch_arg([
            "RCleaner.exe",
            rcleaner_core::SKIP_UAC_LAUNCH_ARG
        ]));
        assert!(!has_skip_uac_launch_arg(["RCleaner.exe", "--other"]));
        assert_eq!(
            build_skip_uac_sddl("S-1-5-21-1000-2000-3000-1001"),
            "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;S-1-5-21-1000-2000-3000-1001)"
        );
        let exe_path = Path::new(r"C:\Apps\RCleaner\RCleaner-v1.0.0.exe");
        let valid_xml = format!(
            "<Task><Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions></Task>",
            exe_path.display(),
            rcleaner_core::SKIP_UAC_LAUNCH_ARG
        );
        assert!(crate::skip_uac::is_valid_skip_uac_task_xml(&valid_xml, exe_path));
        let missing_arg_xml = format!(
            "<Task><Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions><Exec><Command>{}</Command></Exec></Actions></Task>",
            exe_path.display()
        );
        assert!(!crate::skip_uac::is_valid_skip_uac_task_xml(&missing_arg_xml, exe_path));
        let low_level_xml = valid_xml.replace("HighestAvailable", "LeastPrivilege");
        assert!(!crate::skip_uac::is_valid_skip_uac_task_xml(&low_level_xml, exe_path));
        let spoofed_desc_xml = format!(
            "<Task><RegistrationInfo><Description>{} HighestAvailable &lt;RunLevel&gt;HighestAvailable&lt;/RunLevel&gt;</Description></RegistrationInfo><Principals><Principal><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Actions><Exec><Command>{}</Command></Exec></Actions></Task>",
            rcleaner_core::SKIP_UAC_LAUNCH_ARG,
            exe_path.display()
        );
        assert!(!crate::skip_uac::is_valid_skip_uac_task_xml(&spoofed_desc_xml, exe_path));
        let commented_arg_xml = format!(
            "<Task><Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions><Exec><Command>{}</Command><!-- <Arguments>{}</Arguments> --></Exec></Actions></Task>",
            exe_path.display(),
            rcleaner_core::SKIP_UAC_LAUNCH_ARG
        );
        assert!(!crate::skip_uac::is_valid_skip_uac_task_xml(&commented_arg_xml, exe_path));
    }

    #[test]
    fn memory_cleaner_settings_defaults_clamp_and_hotkey_parsing() {
        let defaults = MemoryCleanerSettings::default();
        assert!(!defaults.options.working_set);
        assert!(defaults.options.system_file_cache);
        assert!(!defaults.options.modified_page_list);
        assert!(defaults.options.standby_list);
        assert!(defaults.options.standby_list_low);
        assert!(defaults.options.modified_file_cache);
        assert!(defaults.options.registry_cache);
        assert!(defaults.options.combine_memory_lists);
        assert_eq!(defaults.threshold_percent, DEFAULT_THRESHOLD_PERCENT);
        assert_eq!(DEFAULT_THRESHOLD_PERCENT, 80);
        assert_eq!(THRESHOLD_MIN_PERCENT, 60);
        assert_eq!(defaults.interval_minutes, DEFAULT_INTERVAL_MINUTES);
        assert_eq!(defaults.hotkey, DEFAULT_HOTKEY);
        assert!(!defaults.auto_clean_on_threshold);
        assert!(!defaults.auto_clean_on_interval);
        assert!(!defaults.hotkey_enabled);

        let clamped_low = MemoryCleanerSettings {
            threshold_percent: 5,
            interval_minutes: 1,
            hotkey: "   ".to_string(),
            ..defaults.clone()
        }
        .sanitized();
        assert_eq!(clamped_low.threshold_percent, 60);
        assert_eq!(clamped_low.interval_minutes, 5);
        assert_eq!(clamped_low.hotkey, DEFAULT_HOTKEY);

        let clamped_high = MemoryCleanerSettings {
            threshold_percent: 99,
            interval_minutes: 9999,
            ..defaults
        }
        .sanitized();
        assert_eq!(clamped_high.threshold_percent, 95);
        assert_eq!(clamped_high.interval_minutes, 1440);

        assert_eq!(parse_hotkey("Ctrl+F1"), Some((MOD_CONTROL, 0x70)));
        assert_eq!(
            parse_hotkey("Ctrl+Shift+M"),
            Some((MOD_CONTROL | MOD_SHIFT, b'M' as u32))
        );
        assert_eq!(parse_hotkey("F1"), None);
        assert_eq!(parse_hotkey("A"), None);
        assert_eq!(parse_hotkey(""), None);
        assert_eq!(parse_hotkey("Ctrl+"), None);
        assert_eq!(parse_hotkey("Ctrl+Ctrl+F1"), None);
    }

    #[test]
    fn uwp_startup_view_beautifies_name_and_permission_denied_maps_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().join("data"),
        ));

        let wt_item = StartupItem {
            id: rcleaner_core::make_uwp_startup_id(
                "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
                "AppStartup",
            ),
            name: "Microsoft.WindowsTerminal_8wekyb3d8bbwe".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: None,
            executable_path: None,
            publisher: None,
            enabled: true,
            protected: false,
            hive: Some(rcleaner_core::RegistryHive::Hkcu),
            view: Some(rcleaner_core::RegistryView::Wow64_64),
            location: r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let wt_view = build_startup_item_view(&state, wt_item);
        assert_eq!(wt_view.friendly_name, "Windows Terminal");

        let vendor_item = StartupItem {
            id: rcleaner_core::make_uwp_startup_id(
                "Vendor.CoolApp_1234567890abc",
                "LaunchTask",
            ),
            name: "Vendor.CoolApp_1234567890abc".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: None,
            executable_path: None,
            publisher: None,
            enabled: false,
            protected: false,
            hive: Some(rcleaner_core::RegistryHive::Hkcu),
            view: Some(rcleaner_core::RegistryView::Wow64_64),
            location: "HKCU\\AppModel".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        let vendor_view = build_startup_item_view(&state, vendor_item);
        assert_eq!(vendor_view.friendly_name, "CoolApp");

        let com_denied = CoreError::Com {
            api: "ITaskFolder",
            hresult: 0x8007_0005,
            message: "access denied".to_string(),
        };
        assert!(com_denied.is_permission_denied());
        assert_eq!(com_denied.code(), "PERMISSION_DENIED");

        let com_elev = CoreError::Com {
            api: "ITaskFolder",
            hresult: 0x8007_02E4,
            message: "elevation required".to_string(),
        };
        assert!(com_elev.is_permission_denied());
        assert_eq!(com_elev.code(), "PERMISSION_DENIED");

        let w32_5 = CoreError::Win32 {
            api: "OpenServiceW",
            code: 5,
            message: "denied".to_string(),
        };
        assert!(w32_5.is_permission_denied());
        assert_eq!(w32_5.code(), "PERMISSION_DENIED");

        let w32_740 = CoreError::Win32 {
            api: "ShellExecuteW",
            code: 740,
            message: "elevation".to_string(),
        };
        assert!(w32_740.is_permission_denied());
        assert_eq!(w32_740.code(), "PERMISSION_DENIED");
    }

    #[test]
    fn state_invalidation_guard_runs_on_early_error_and_preserves_caution_tiers() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().to_path_buf(),
        ));

        let item = StartupItem {
            id: "run:guard:1".to_string(),
            name: "GuardApp".to_string(),
            source: StartupSourceKind::RegistryRun,
            command: None,
            executable_path: None,
            publisher: None,
            enabled: true,
            protected: false,
            hive: None,
            view: None,
            location: "HKCU\\Run".to_string(),
            service_start_type: None,
            raw_approved_bytes: None,
        };
        state.replace_startup_cache(&[item]);
        let mut names = HashMap::new();
        names.insert("run:guard:1".to_string(), "GuardApp (1)".to_string());
        state.replace_startup_friendly_names(names);

        let mut hmap = HashMap::new();
        hmap.insert("clean:r1".to_string(), vec![tmp.path().join("x.tmp")]);
        state.set_health_check_files(hmap);

        let mut opts = DiskScanOptions::for_root(tmp.path().to_path_buf());
        opts.prefer_mft = false;
        let cancel = rcleaner_core::CancelToken::new();
        let (_, tree) = analyze_disk_with_tree(&opts, &cancel, &NoopProgressReporter).unwrap();
        let sid = state.insert_disk_tree_session(Arc::new(tree));

        let mut idx = HashMap::new();
        idx.insert("sample".to_string(), (tmp.path().join("a.exe"), None));
        state.replace_installed_apps_icon_index(idx);
        assert!(!state.is_installed_apps_icon_index_stale());

        let failing_work = || -> rcleaner_core::CoreResult<()> {
            let _guard = state.invalidate_on_drop(
                CacheInvalidationMask::STARTUP
                    | CacheInvalidationMask::OPTIMIZER
                    | CacheInvalidationMask::DISK_TREE
                    | CacheInvalidationMask::ICON_PE
                    | CacheInvalidationMask::HEALTH_FILES,
            );
            Err(CoreError::Cancelled)
        };
        assert!(failing_work().is_err());

        assert!(state.get_cached_startup_item("run:guard:1").is_none());
        assert!(state.get_cached_startup_friendly_name("run:guard:1").is_none());
        assert!(state.get_disk_tree_session(&sid).is_none());
        assert!(state.is_installed_apps_icon_index_stale());
        assert!(state
            .get_health_check_files_for_items(&["clean:r1".to_string()])
            .is_empty());

        // Caution records remain protected even when cache reaches capacity.
        let caution_path = tmp.path().join("important_chat_video.mp4");
        state.record_scanned_tier(&caution_path, "social.video".to_string(), RiskTier::Caution);
        let safe_path = tmp.path().join("temp_0.tmp");
        state.record_scanned_tier(&safe_path, "sys.temp".to_string(), RiskTier::Safe);
        assert_eq!(
            state.lookup_scanned_tier(&caution_path).map(|(_, t)| t),
            Some(RiskTier::Caution)
        );
    }

    #[test]
    fn threshold_cooldown_backs_off_and_resets_when_below_threshold() {
        let mut tracker = ThresholdCooldownTracker::new();
        let t0 = std::time::Instant::now();
        assert_eq!(tracker.current_cooldown(), Duration::from_secs(THRESHOLD_BACKOFF_SECS[0]));
        assert!(tracker.can_trigger(t0));

        // Still >= threshold after cleanup -> back off 180s -> 360s.
        tracker.record_attempt(t0, Some(85), 80);
        assert_eq!(tracker.current_cooldown(), Duration::from_secs(360));
        assert!(!tracker.can_trigger(t0 + Duration::from_secs(180)));
        assert!(tracker.can_trigger(t0 + Duration::from_secs(360)));

        // Still >= threshold -> back off 360s -> 600s (cap).
        let t1 = t0 + Duration::from_secs(360);
        tracker.record_attempt(t1, Some(88), 80);
        assert_eq!(tracker.current_cooldown(), Duration::from_secs(600));
        assert!(!tracker.can_trigger(t1 + Duration::from_secs(360)));
        assert!(tracker.can_trigger(t1 + Duration::from_secs(600)));

        // Drops below threshold -> reset to 180s.
        tracker.on_below_threshold();
        assert_eq!(tracker.current_cooldown(), Duration::from_secs(180));
    }

    #[test]
    fn pending_action_allowlist_and_optimizer_card_forwarding() {
        assert_eq!(
            validate_pending_action("enable-skip-uac").unwrap(),
            PENDING_ACTION_ENABLE_SKIP_UAC
        );
        assert_eq!(
            validate_pending_action("disable-skip-uac").unwrap(),
            PENDING_ACTION_DISABLE_SKIP_UAC
        );
        assert!(validate_pending_action("arbitrary-cmd").is_err());
        assert_eq!(
            parse_pending_action_from_args(["--other", "--pending-action=enable-skip-uac"]),
            Some(PENDING_ACTION_ENABLE_SKIP_UAC)
        );
        assert_eq!(
            parse_pending_action_from_args(["--pending-action=evil"]),
            None
        );

        let view_card = crate::commands::OptimizerAppViewCard {
            card: rcleaner_core::OptimizerAppCard {
                app_id: "app:sample".to_string(),
                display_name: "Sample".to_string(),
                publisher: None,
                executable_path: None,
                impact_level: rcleaner_core::ImpactLevel::High,
                impact_score: 82,
                impact_reasons: vec!["开机自启".to_string(), "驻留后台".to_string()],
                status: rcleaner_core::OptimizerAppStatus::Active,
                sleeping_source: None,
                item_ids: vec![],
                enabled_item_count: 1,
                total_item_count: 1,
                running_process_count: 1,
                working_set_bytes: 1024,
                cpu_percent: 1.5,
                active_snapshot_id: None,
                manual_only_services: false,
            },
            icon_data_url: None,
            background_items: vec![],
        };
        let json = serde_json::to_value(&view_card).unwrap();
        assert_eq!(json["impact_score"], 82);
        assert_eq!(json["impact_reasons"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn scanned_tiers_batch_handles_150k_caution_linearly() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().to_path_buf(),
        ));
        let start = std::time::Instant::now();
        let batch: Vec<(std::path::PathBuf, String, RiskTier)> = (0..150_000usize)
            .map(|i| {
                (
                    std::path::PathBuf::from(format!(r"C:\MockSocial\file_{i}.dat")),
                    "social.caution".to_string(),
                    RiskTier::Caution,
                )
            })
            .collect();
        state.record_scanned_tiers_batch(batch);
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(
            state
                .lookup_scanned_tier(Path::new(r"C:\MockSocial\file_0.dat"))
                .map(|(_, t)| t),
            Some(RiskTier::Caution)
        );
        assert_eq!(
            state
                .lookup_scanned_tier(Path::new(r"C:\MockSocial\file_149999.dat"))
                .map(|(_, t)| t),
            Some(RiskTier::Caution)
        );
        // Safe insert must never downgrade an existing Caution entry.
        state.record_scanned_tier(
            Path::new(r"C:\MockSocial\file_0.dat"),
            "safe.rule".to_string(),
            RiskTier::Safe,
        );
        assert_eq!(
            state
                .lookup_scanned_tier(Path::new(r"C:\MockSocial\file_0.dat"))
                .map(|(_, t)| t),
            Some(RiskTier::Caution)
        );
        // Safe insert must never downgrade an existing Moderate entry.
        let mod_path = Path::new(r"C:\MockSocial\mod.log");
        state.record_scanned_tier(mod_path, "mod.rule".to_string(), RiskTier::Moderate);
        state.record_scanned_tier(mod_path, "safe.rule".to_string(), RiskTier::Safe);
        assert_eq!(
            state.lookup_scanned_tier(mod_path).map(|(_, t)| t),
            Some(RiskTier::Moderate)
        );
        // Overflow guard fails closed to Caution for unknown paths and resets cleanly.
        state.set_caution_overflowed_for_test(true);
        assert_eq!(
            state
                .lookup_scanned_tier(Path::new(r"C:\MockSocial\never_seen.dat"))
                .map(|(_, t)| t),
            Some(RiskTier::Caution)
        );
        state.reset_scanned_tiers();
        assert!(state
            .lookup_scanned_tier(Path::new(r"C:\MockSocial\never_seen.dat"))
            .is_none());
    }

    #[test]
    fn updater_semver_and_url_whitelist_guards() {
        use crate::updater::{
            evaluate_release_response, is_newer_version, parse_semver,
            validate_github_release_url, GITHUB_REPO_URL,
        };
        assert_eq!(parse_semver("0.9.0"), Some((0, 9, 0)));
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("V2.10.4-beta.1+meta"), Some((2, 10, 4)));
        assert_eq!(parse_semver("invalid"), None);
        assert_eq!(parse_semver("1.2"), None);
        assert!(is_newer_version("0.9.0", "v0.10.0"));
        assert!(is_newer_version("0.9.0", "1.0.0"));
        assert!(is_newer_version("1.0.0-beta.1", "1.0.0"));
        assert!(is_newer_version("1.0.0-alpha.2", "1.0.0-alpha.10"));
        assert!(!is_newer_version("1.0.0", "1.0.0-rc.1"));
        assert!(!is_newer_version("0.9.0", "v0.9.0"));
        assert!(!is_newer_version("0.9.0", "v0.8.9"));

        // 404 returns no_release_yet and never writes throttle timestamp.
        let (res_404, persist_404) = evaluate_release_response("1.0.0", 404, b"{}", 1_000);
        assert_eq!(res_404.status, "no_release_yet");
        assert!(res_404.release_url.is_none());
        assert!(!persist_404);

        // 403 / 407 report explicit error without throttling.
        let (res_403, persist_403) = evaluate_release_response("1.0.0", 403, b"", 1_000);
        assert_eq!(res_403.status, "offline_or_error");
        let msg_403 = res_403.message.unwrap();
        assert!(msg_403.contains("频繁"));
        assert!(!msg_403.contains("403"));
        assert!(!persist_403);
        let (res_407, persist_407) = evaluate_release_response("1.0.0", 407, b"", 1_000);
        assert_eq!(res_407.status, "offline_or_error");
        let msg_407 = res_407.message.unwrap();
        assert!(msg_407.contains("代理"));
        assert!(!msg_407.contains("407"));
        assert!(!persist_407);

        // 200 draft / prerelease / empty tag must NOT report up_to_date or persist throttle.
        let (res_draft, persist_draft) = evaluate_release_response(
            "1.0.0",
            200,
            br#"{"tag_name":"v1.1.0","draft":true}"#,
            1_000,
        );
        assert_eq!(res_draft.status, "no_release_yet");
        assert!(!persist_draft);
        let (res_pre, persist_pre) = evaluate_release_response(
            "1.0.0",
            200,
            br#"{"tag_name":"v1.1.0-beta.1","prerelease":true}"#,
            1_000,
        );
        assert_eq!(res_pre.status, "no_release_yet");
        assert!(!persist_pre);
        let (res_empty_tag, persist_empty) =
            evaluate_release_response("1.0.0", 200, br#"{"tag_name":""}"#, 1_000);
        assert_eq!(res_empty_tag.status, "offline_or_error");
        assert!(!persist_empty);

        // Valid stable release persists throttle and detects updates accurately.
        let (res_upd, persist_upd) = evaluate_release_response(
            "1.0.0",
            200,
            br#"{"tag_name":"v1.1.0","html_url":"https://github.com/Antelope-E/RCleaner/releases/tag/v1.1.0"}"#,
            1_000,
        );
        assert_eq!(res_upd.status, "update_available");
        assert_eq!(res_upd.latest_version.as_deref(), Some("1.1.0"));
        assert!(persist_upd);

        assert!(validate_github_release_url(GITHUB_REPO_URL));
        assert!(validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/releases"
        ));
        assert!(validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/releases/tag/v1.0.0"
        ));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/releases/tag/v1.0.0?foo=bar"
        ));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/releases/tag/v1.0.0#frag"
        ));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/%2e%2e/other"
        ));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/releases/tag/a%5Cb"
        ));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner-evil"
        ));
        assert!(!validate_github_release_url("https://example.com"));
        assert!(!validate_github_release_url("javascript:alert(1)"));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/../other"
        ));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/releases\nopen"
        ));
        assert!(!validate_github_release_url(
            "https://github.com/Antelope-E/RCleaner/issues/1"
        ));
    }

    #[test]
    fn app_preferences_defaults_and_atomic_roundtrip() {
        use crate::app_prefs::{
            app_preferences_path, load_app_preferences, save_app_preferences_atomic,
            AppPreferences, CloseBehavior,
        };
        let tmp = tempfile::tempdir().unwrap();
        let path = app_preferences_path(tmp.path());
        let missing = load_app_preferences(&path);
        assert_eq!(missing.close_behavior, CloseBehavior::Exit);
        assert!(!missing.close_prompt_remembered);
        assert!(missing.auto_check_updates);
        assert_eq!(missing.last_update_check_unix_secs, 0);

        fs::write(&path, b"{corrupt json").unwrap();
        assert_eq!(load_app_preferences(&path), AppPreferences::default());

        let next = AppPreferences {
            close_behavior: CloseBehavior::MinimizeToTray,
            close_prompt_remembered: true,
            auto_check_updates: false,
            last_update_check_unix_secs: 1_700_000_000,
        };
        save_app_preferences_atomic(&path, &next).unwrap();
        assert_eq!(load_app_preferences(&path), next);
    }

    #[test]
    fn all_90_ipc_commands_are_uniquely_registered() {
        assert_eq!(REGISTERED_COMMAND_NAMES.len(), 90);
        let unique: HashSet<&str> = REGISTERED_COMMAND_NAMES.iter().copied().collect();
        assert_eq!(unique.len(), 90);
        assert!(!unique.contains("preview_scheduled_task_xml"));
        assert!(unique.contains("remove_broken_uninstall_entry"));
        assert!(unique.contains("restart_explorer"));
        assert!(unique.contains("inspect_recycle_bin"));
        assert!(unique.contains("empty_recycle_bin"));
        for added in [
            "inspect_disks_health",
            "load_disk_health_ledger",
            "record_disk_health_snapshot",
            "set_disk_tbw_budget",
            "format_disk_health_text_report",
            "get_cached_winsxs_analysis",
            "inspect_hibernation_status",
            "set_hibernation_enabled",
            "analyze_winsxs_component_store",
            "clean_winsxs_component_store",
            "inspect_legacy_windows_installations",
            "open_disk_cleanup",
            "list_driver_backups",
            "restore_backed_up_driver",
            "recycle_disk_top_files",
        ] {
            assert!(unique.contains(added), "missing command name: {added}");
        }

        let lib_src = include_str!("lib.rs");
        let start = lib_src
            .find("tauri::generate_handler![")
            .expect("generate_handler macro must exist in lib.rs");
        let after_start = &lib_src[start..];
        let end = after_start
            .find("])")
            .expect("generate_handler macro must close in lib.rs");
        let handler_slice = &after_start[..end];
        assert!(!handler_slice.contains("commands::preview_scheduled_task_xml,"));
        for name in REGISTERED_COMMAND_NAMES {
            let needle = format!("commands::{name},");
            assert!(
                handler_slice.contains(&needle),
                "missing command registration in lib.rs: {needle}"
            );
        }
    }

    #[test]
    fn open_disk_cleanup_drive_letter_validation_rejects_injection() {
        use crate::commands::normalize_cleanmgr_drive_letter;
        assert_eq!(normalize_cleanmgr_drive_letter("c").unwrap(), "C:");
        assert_eq!(normalize_cleanmgr_drive_letter("D:").unwrap(), "D:");
        assert_eq!(normalize_cleanmgr_drive_letter("e:\\").unwrap(), "E:");
        assert_eq!(normalize_cleanmgr_drive_letter(" F:/ ").unwrap(), "F:");

        for bad in [
            "",
            "   ",
            "1:",
            "CC:",
            "C:\\Windows",
            "C: /sageset:1",
            "/d C:",
            "C:\"foo",
            "C:\n",
            r"\\server\share",
        ] {
            assert!(
                normalize_cleanmgr_drive_letter(bad).is_err(),
                "expected rejection for drive input: {bad:?}"
            );
        }
    }

    #[test]
    fn restore_backed_up_driver_rejects_outside_and_invalid_inf_paths() {
        use crate::commands::validate_driver_backup_inf_path;
        let tmp = tempfile::tempdir().unwrap();
        let backup_root = tmp.path().join("driver_backups");
        let pkg_dir = backup_root.join("oem99");
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let valid_inf = pkg_dir.join("sample_driver.inf");
        let wrong_ext = pkg_dir.join("sample_driver.inf.exe");
        let outside_inf = outside_dir.join("sample_driver.inf");
        fs::write(&valid_inf, b"[Version]\r\n").unwrap();
        fs::write(&wrong_ext, b"binary").unwrap();
        fs::write(&outside_inf, b"[Version]\r\n").unwrap();

        assert!(
            validate_driver_backup_inf_path(&backup_root, &valid_inf.to_string_lossy()).is_ok()
        );
        assert!(
            validate_driver_backup_inf_path(&backup_root, &outside_inf.to_string_lossy()).is_err()
        );
        assert!(
            validate_driver_backup_inf_path(&backup_root, &wrong_ext.to_string_lossy()).is_err()
        );
        let traversal = format!(
            "{}\\..\\outside\\sample_driver.inf",
            backup_root.to_string_lossy()
        );
        assert!(validate_driver_backup_inf_path(&backup_root, &traversal).is_err());
        assert!(
            validate_driver_backup_inf_path(&backup_root, r"\\server\share\drv.inf").is_err()
        );
        assert!(validate_driver_backup_inf_path(&backup_root, "").is_err());
    }

    #[test]
    fn disk_top_files_allowlist_buckets_by_drive_and_clears_all_on_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().to_path_buf(),
        ));
        let c_file = Path::new(r"C:\SampleFolder\archive_c.zip");
        let c_other = Path::new(r"C:\SampleFolder\other_c.bin");
        let d_file = Path::new(r"D:\SampleFolder\archive_d.iso");
        state.replace_disk_top_files_allowlist_for_drive(Path::new(r"C:\"), [c_file]);
        state.replace_disk_top_files_allowlist_for_drive(Path::new(r"D:\"), [d_file]);
        assert!(state.is_in_disk_top_files_allowlist(c_file));
        assert!(state.is_in_disk_top_files_allowlist(d_file));
        assert!(!state.is_in_disk_top_files_allowlist(c_other));

        // Re-scanning C:\ must replace only C:\ bucket without wiping D:\.
        state.replace_disk_top_files_allowlist_for_drive(Path::new(r"C:\"), [c_other]);
        assert!(!state.is_in_disk_top_files_allowlist(c_file));
        assert!(state.is_in_disk_top_files_allowlist(c_other));
        assert!(state.is_in_disk_top_files_allowlist(d_file));

        state.prune_disk_top_files_allowlist(&[d_file.to_path_buf()]);
        assert!(!state.is_in_disk_top_files_allowlist(d_file));
        assert!(state.is_in_disk_top_files_allowlist(c_other));

        state.invalidate_caches(CacheInvalidationMask::DISK_TREE);
        assert!(!state.is_in_disk_top_files_allowlist(c_other));
        assert!(!state.is_in_disk_top_files_allowlist(d_file));
    }

    #[test]
    fn build_ledger_view_computes_deltas_per_disk() {
        use crate::commands::build_ledger_view;
        use rcleaner_core::{DiskHealthLedger, DiskHealthSnapshot, DiskLedgerRecord};

        let ledger = DiskHealthLedger {
            schema_version: 1,
            disks: vec![DiskLedgerRecord {
                disk_uid: "nvme-sn-sample0001".to_string(),
                model: "Sample NVMe SSD 1TB".to_string(),
                tbw_budget_gb: Some(600_000),
                snapshots: vec![
                    DiskHealthSnapshot {
                        recorded_unix_secs: 1_700_000_000,
                        total_bytes_read: Some(10_000_000_000),
                        total_bytes_written: Some(5_000_000_000),
                        temperature_celsius: Some(38),
                        health_percent: Some(98),
                        power_on_hours: Some(100),
                        manual: true,
                        note: Some("基线".to_string()),
                    },
                    DiskHealthSnapshot {
                        recorded_unix_secs: 1_700_003_600,
                        total_bytes_read: Some(12_000_000_000),
                        total_bytes_written: Some(6_500_000_000),
                        temperature_celsius: Some(42),
                        health_percent: Some(98),
                        power_on_hours: Some(101),
                        manual: true,
                        note: Some("工作一小时后".to_string()),
                    },
                ],
            }],
        };

        let view = build_ledger_view(ledger);
        assert_eq!(view.schema_version, 1);
        assert_eq!(view.disks.len(), 1);
        assert_eq!(view.disks[0].deltas.len(), 1);
        let d = &view.disks[0].deltas[0];
        assert_eq!(d.elapsed_secs, 3600);
        assert_eq!(d.delta_read_bytes, Some(2_000_000_000));
        assert_eq!(d.delta_written_bytes, Some(1_500_000_000));
        assert_eq!(d.avg_read_bytes_per_hour, Some(2_000_000_000));
        assert_eq!(d.avg_written_bytes_per_hour, Some(1_500_000_000));
        assert_eq!(d.end_temperature_celsius, Some(42));
        assert!(d.manual);
        assert_eq!(d.note.as_deref(), Some("工作一小时后"));
    }

    #[test]
    fn sanitize_disk_health_note_strips_control_chars_and_truncates_at_60() {
        use crate::commands::sanitize_disk_health_note;
        assert_eq!(sanitize_disk_health_note(None), None);
        assert_eq!(sanitize_disk_health_note(Some("   \r\n\t  ")), None);
        assert_eq!(
            sanitize_disk_health_note(Some("  更新\r\n系统\t前\0打点  ")),
            Some("更新系统前打点".to_string())
        );
        let long_input = format!("  {}  ", "测".repeat(80));
        let cleaned = sanitize_disk_health_note(Some(&long_input)).unwrap();
        assert_eq!(cleaned.chars().count(), 60);
    }

    #[test]
    fn invalidate_disk_tree_session_for_drive_targets_single_drive_and_preserves_allowlist() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().to_path_buf(),
        ));
        let cancel = rcleaner_core::CancelToken::new();
        let (_, tree_c) = rcleaner_core::aggregate_mft_records_with_tree(
            &[],
            &DiskScanOptions::for_root(std::path::PathBuf::from(r"C:\")),
            0,
            false,
            &cancel,
        )
        .unwrap();
        let (_, tree_d) = rcleaner_core::aggregate_mft_records_with_tree(
            &[],
            &DiskScanOptions::for_root(std::path::PathBuf::from(r"D:\")),
            0,
            false,
            &cancel,
        )
        .unwrap();
        let sid_c = state.insert_disk_tree_session(Arc::new(tree_c));
        let sid_d = state.insert_disk_tree_session(Arc::new(tree_d));

        let c_file = Path::new(r"C:\SampleFolder\archive_c.zip");
        let d_file = Path::new(r"D:\SampleFolder\archive_d.iso");
        state.replace_disk_top_files_allowlist_for_drive(Path::new(r"C:\"), [c_file]);
        state.replace_disk_top_files_allowlist_for_drive(Path::new(r"D:\"), [d_file]);

        state.invalidate_disk_tree_session_for_drive(r"c:\");
        assert!(state.get_disk_tree_session(&sid_c).is_none());
        assert!(state.get_disk_tree_session(&sid_d).is_some());
        assert!(state.is_in_disk_top_files_allowlist(c_file));
        assert!(state.is_in_disk_top_files_allowlist(d_file));

        state.invalidate_disk_tree_session_for_drive("");
        assert!(state.get_disk_tree_session(&sid_d).is_some());
    }

    #[test]
    fn set_disk_tbw_budget_input_validation_enforces_length_limits() {
        use crate::commands::{
            validate_disk_tbw_budget_inputs, MAX_DISK_MODEL_CHARS, MAX_DISK_UID_LEN,
        };
        let ok_uid = "a".repeat(MAX_DISK_UID_LEN);
        let ok_model = "盘".repeat(MAX_DISK_MODEL_CHARS);
        let (uid, model) = validate_disk_tbw_budget_inputs(&ok_uid, &ok_model).unwrap();
        assert_eq!(uid.len(), MAX_DISK_UID_LEN);
        assert_eq!(model.chars().count(), MAX_DISK_MODEL_CHARS);

        let too_long_uid = "a".repeat(MAX_DISK_UID_LEN + 1);
        assert!(validate_disk_tbw_budget_inputs(&too_long_uid, "Sample SSD").is_err());

        let too_long_model = "盘".repeat(MAX_DISK_MODEL_CHARS + 1);
        assert!(validate_disk_tbw_budget_inputs("nvme-sn-0001", &too_long_model).is_err());

        assert!(validate_disk_tbw_budget_inputs("   ", "Sample SSD").is_err());
        assert!(validate_disk_tbw_budget_inputs("nvme\nsn", "Sample SSD").is_err());
    }

    #[test]
    fn clean_duplicates_rejects_deleting_all_copies_in_any_group() {
        struct RecordingDeleter {
            deleted: Arc<Mutex<Vec<String>>>,
        }
        impl FileDeleter for RecordingDeleter {
            fn strategy(&self) -> DeleteStrategy {
                DeleteStrategy::Permanent
            }
            fn delete_file(&self, path: &Path) -> rcleaner_core::CoreResult<()> {
                self.deleted
                    .lock()
                    .unwrap()
                    .push(path.to_string_lossy().into_owned());
                fs::remove_file(path)?;
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let g1_a = tmp.path().join("g1_a.bin");
        let g1_b = tmp.path().join("g1_b.bin");
        let g2_a = tmp.path().join("g2_a.bin");
        let g2_b = tmp.path().join("g2_b.bin");
        for f in [&g1_a, &g1_b, &g2_a, &g2_b] {
            fs::write(f, b"payload").unwrap();
        }

        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().join("data"),
        ));
        state.set_duplicate_groups_cache(&[
            vec![g1_a.clone(), g1_b.clone()],
            vec![g2_a.clone(), g2_b.clone()],
        ]);
        state.record_scanned_tiers_batch(
            [&g1_a, &g1_b, &g2_a, &g2_b]
                .into_iter()
                .map(|p| (p.as_path(), "duplicates".to_string(), RiskTier::Moderate)),
        );

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let deleter = RecordingDeleter {
            deleted: Arc::clone(&recorded),
        };
        let cancel = rcleaner_core::CancelToken::new();

        // Deleting both copies of group 1 must be refused before any delete happens.
        let both_g1 = [
            g1_a.to_string_lossy().into_owned(),
            g1_b.to_string_lossy().into_owned(),
        ];
        let err_all = crate::commands::execute_clean_duplicates_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &both_g1,
                strategy: DeleteStrategy::Permanent,
                allow_caution: false,
                default_rule_id: "duplicates",
            },
            &deleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap_err();
        assert!(matches!(err_all, CoreError::ProtectedTarget { .. }));
        assert!(g1_a.exists() && g1_b.exists());
        assert!(recorded.lock().unwrap().is_empty());

        // Deleting one copy of group 1 succeeds and keeps the surviving copy.
        let only_g1_a = [g1_a.to_string_lossy().into_owned()];
        let ok = crate::commands::execute_clean_duplicates_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &only_g1_a,
                strategy: DeleteStrategy::Permanent,
                allow_caution: false,
                default_rule_id: "duplicates",
            },
            &deleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(ok.deleted_files, 1);
        assert!(!g1_a.exists());
        assert!(g1_b.exists());

        // Follow-up attempt to delete the final surviving copy of group 1 must be refused.
        let only_g1_b = [g1_b.to_string_lossy().into_owned()];
        let err_last = crate::commands::execute_clean_duplicates_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &only_g1_b,
                strategy: DeleteStrategy::Permanent,
                allow_caution: false,
                default_rule_id: "duplicates",
            },
            &deleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap_err();
        assert!(matches!(err_last, CoreError::ProtectedTarget { .. }));
        assert!(g1_b.exists());

        // Cache invalidation via DISK_TREE clears duplicate groups cache and blocks cleanup.
        {
            let _inv = state.invalidate_on_drop(CacheInvalidationMask::DISK_TREE);
        }
        let only_g2_a = [g2_a.to_string_lossy().into_owned()];
        let err_invalidated = crate::commands::execute_clean_duplicates_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &only_g2_a,
                strategy: DeleteStrategy::Permanent,
                allow_caution: false,
                default_rule_id: "duplicates",
            },
            &deleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap_err();
        assert!(matches!(err_invalidated, CoreError::ProtectedTarget { .. }));
        assert!(g2_a.exists() && g2_b.exists());
    }

    #[test]
    fn scanned_cache_missing_tier_fails_closed_to_caution() {
        struct RecordingDeleter;
        impl FileDeleter for RecordingDeleter {
            fn strategy(&self) -> DeleteStrategy {
                DeleteStrategy::Permanent
            }
            fn delete_file(&self, path: &Path) -> rcleaner_core::CoreResult<()> {
                fs::remove_file(path)?;
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("no_tier_entry.dat");
        fs::write(&path, b"keep-until-confirmed").unwrap();

        let state = AppState::new_with_mocks(AppPaths::from_root(
            StorageMode::Portable,
            tmp.path().join("data"),
        ));
        state.record_scanned_allowlist([&path]);
        assert_eq!(
            state.lookup_scanned_tier(&path).map(|(_, t)| t),
            Some(RiskTier::Caution)
        );
        assert_eq!(
            state.lookup_allowed_scanned_tier(&path).map(|(_, t)| t),
            Some(RiskTier::Caution)
        );

        let args = [path.to_string_lossy().into_owned()];
        let cancel = rcleaner_core::CancelToken::new();
        let skipped = execute_selected_paths_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &args,
                strategy: DeleteStrategy::Permanent,
                allow_caution: false,
                default_rule_id: "test",
            },
            &RecordingDeleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(skipped.deleted_files, 0);
        assert_eq!(skipped.skipped_protected_files, 1);
        assert!(path.exists());

        let confirmed = execute_selected_paths_core(
            &state,
            &ExecutePathsRequest {
                selected_paths: &args,
                strategy: DeleteStrategy::Permanent,
                allow_caution: true,
                default_rule_id: "test",
            },
            &RecordingDeleter,
            &cancel,
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(confirmed.deleted_files, 1);
        assert!(!path.exists());
    }

    #[test]
    fn memory_settings_migrates_legacy_disabled_60_to_80_and_preserves_enabled_60() {
        use crate::memory_worker::{load_memory_settings, MEMORY_SETTINGS_SCHEMA_VERSION};

        let tmp = tempfile::tempdir().unwrap();

        let disabled_legacy = tmp.path().join("legacy_disabled.json");
        fs::write(
            &disabled_legacy,
            r#"{"auto_clean_on_threshold":false,"threshold_percent":60,"interval_minutes":30}"#,
        )
        .unwrap();
        let migrated = load_memory_settings(&disabled_legacy);
        assert_eq!(migrated.threshold_percent, 80);
        assert_eq!(migrated.settings_schema_version, MEMORY_SETTINGS_SCHEMA_VERSION);
        let persisted_v2: MemoryCleanerSettings =
            serde_json::from_slice(&fs::read(&disabled_legacy).unwrap()).unwrap();
        assert_eq!(persisted_v2.threshold_percent, 80);
        assert_eq!(persisted_v2.settings_schema_version, 2);

        let enabled_legacy = tmp.path().join("legacy_enabled.json");
        fs::write(
            &enabled_legacy,
            r#"{"auto_clean_on_threshold":true,"threshold_percent":60,"interval_minutes":30}"#,
        )
        .unwrap();
        let kept = load_memory_settings(&enabled_legacy);
        assert_eq!(kept.threshold_percent, 60);
        assert_eq!(kept.settings_schema_version, MEMORY_SETTINGS_SCHEMA_VERSION);

        let v2_disabled = tmp.path().join("v2_disabled.json");
        fs::write(
            &v2_disabled,
            r#"{"auto_clean_on_threshold":false,"threshold_percent":60,"interval_minutes":30,"settings_schema_version":2}"#,
        )
        .unwrap();
        let stayed = load_memory_settings(&v2_disabled);
        assert_eq!(stayed.threshold_percent, 60);
        assert_eq!(stayed.settings_schema_version, 2);
    }

    #[test]
    fn explorer_quoting_and_updater_proxy_fallback_guards() {
        use crate::commands::{build_explorer_select_arg, quote_explorer_arg};
        use crate::updater::should_fallback_to_default_proxy;

        assert_eq!(quote_explorer_arg(r"C:\"), r"C:\");
        assert_eq!(quote_explorer_arg(r"C:\Program Files\"), r#""C:\Program Files""#);
        assert_eq!(quote_explorer_arg(r"C:\a,b\c.txt"), r#""C:\a,b\c.txt""#);
        assert_eq!(
            build_explorer_select_arg(r"C:\a,b\c.txt"),
            r#"/select,"C:\a,b\c.txt""#
        );

        assert!(should_fallback_to_default_proxy(12029));
        assert!(should_fallback_to_default_proxy(12015));
        assert!(should_fallback_to_default_proxy(12166));
        assert!(should_fallback_to_default_proxy(87));
        assert!(!should_fallback_to_default_proxy(12175));
        assert!(!should_fallback_to_default_proxy(12045));
        assert!(!should_fallback_to_default_proxy(12038));
    }
}
