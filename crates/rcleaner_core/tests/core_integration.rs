use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rcleaner_core::{
    analyze_ai_model_space, analyze_disk_with_progress, analyze_old_drivers, apply_profile,
    build_task_xml, clean_registry_orphans_with_backup, diff_disk_snapshots,
    disable_this_pc_entries_with_backup, find_duplicates, find_duplicates_with_progress,
    resolve_app_paths, rollback_snapshot, run_batch_upgrades, run_health_check,
    scan_social_data, scan_rules_with_progress, validate_deletable_target_with,
    AiStorageScanOptions, AiToolKind, BrowserKind, CancelToken, CleanRule, CoreError,
    DefaultBrowserInspector, DiskScanEngineKind, DiskScanOptions, DuplicateScanOptions,
    HealthCategory, HealthCheckConfig, HealthCheckDeps, InstalledAppHint, KeepStrategy,
    MapEnvProvider, MockBrowserProcessInspector, MockPnpUtilRunner, MockProcessSampler,
    MockRegistryOrphanBackend, MockSocialDataLocator, MockStartupBackend,
    MockThisPcNamespaceBackend, MockWinGetRunner, NoopProgressReporter, PackageUpgradeStatus,
    ProfileAction, ProfileRule, RawProcessSample, RegistryBackupValue, RegistryHive,
    RegistryOrphanEntry, RegistryScanScope, RegistryView, RiskLevel, RiskTier, RuleCategory,
    RuleEngine, RunLevel, SceneProfile, SceneProfileKind, ScheduledTaskSpec, ServiceStartType,
    SocialAppKind, SocialAppRoots, SocialItemDisposition, StartupItem, StartupSourceKind,
    StorageMode, TaskScheduleTrigger, ThisPcNamespaceEntry, WinGetRawOutput,
    DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES, PORTABLE_MARKER_JSON,
};

#[test]
fn full_health_check_pipeline_runs_read_only_across_all_modules() {
    let dir = tempfile::tempdir().unwrap();
    let sandbox_temp = dir.path().join("Temp");
    fs::create_dir_all(&sandbox_temp).unwrap();
    fs::write(sandbox_temp.join("cache.bin"), vec![1u8; 512]).unwrap();

    let wechat_root = dir.path().join("WeChat Files").join("acct1");
    fs::create_dir_all(wechat_root.join("FileStorage").join("Cache")).unwrap();
    fs::create_dir_all(wechat_root.join("Msg")).unwrap();
    fs::write(wechat_root.join("FileStorage").join("Cache").join("t.tmp"), vec![2u8; 100]).unwrap();
    fs::write(wechat_root.join("Msg").join("MicroMsg.db"), vec![3u8; 300]).unwrap();

    let ai_cache_dir = dir.path().join("cursor_cache");
    fs::create_dir_all(&ai_cache_dir).unwrap();
    fs::write(ai_cache_dir.join("ui.cache"), vec![4u8; 200]).unwrap();

    let chrome_profile = dir.path().join("ChromeProfile");
    let ext_dir = chrome_profile
        .join("Extensions")
        .join("sampleext")
        .join("1.0.0");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(
        ext_dir.join("manifest.json"),
        r#"{"name":"Sample Ext","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        chrome_profile.join("Preferences"),
        r#"{"extensions":{"settings":{"sampleext":{"state":1,"disable_reasons":0}}}}"#,
    )
    .unwrap();

    let mut env = MapEnvProvider::new();
    env.insert("TEMP", sandbox_temp.to_string_lossy().into_owned())
        .insert("PROGRAMDATA", dir.path().to_string_lossy().into_owned());

    let search_db = dir
        .path()
        .join("Microsoft")
        .join("Search")
        .join("Data")
        .join("Applications")
        .join("Windows")
        .join("Windows.db");
    fs::create_dir_all(search_db.parent().unwrap()).unwrap();
    fs::write(&search_db, vec![0u8; 2048]).unwrap();

    let browser_inspector = DefaultBrowserInspector::new(MockBrowserProcessInspector {
        process_names: vec!["chrome.exe".to_string()],
    });

    let startup_backend = MockStartupBackend::new(vec![StartupItem {
        id: "reg:hkcu:64:run:DemoTray".to_string(),
        name: "DemoTray".to_string(),
        source: StartupSourceKind::RegistryRun,
        command: Some(r"C:\Apps\DemoSuite\tray.exe".to_string()),
        executable_path: Some(PathBuf::from(r"C:\Apps\DemoSuite\tray.exe")),
        publisher: Some("DemoCorp".to_string()),
        enabled: true,
        protected: false,
        hive: Some(RegistryHive::Hkcu),
        view: Some(RegistryView::Wow64_64),
        location: r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        service_start_type: None,
        raw_approved_bytes: Some(vec![0x02; 12]),
    }]);

    let sampler = MockProcessSampler::new(
        vec![
            vec![RawProcessSample {
                pid: 42,
                name: "demo.exe".to_string(),
                executable_path: None,
                cpu_time_100ns: 100_000,
                working_set_bytes: 1_024,
            }],
            vec![RawProcessSample {
                pid: 42,
                name: "demo.exe".to_string(),
                executable_path: None,
                cpu_time_100ns: 600_000,
                working_set_bytes: 2_048,
            }],
        ],
        4,
    );

    let winget = MockWinGetRunner {
        response: Ok(WinGetRawOutput {
            exit_code: 0,
            stdout: "Name       Id             Version Available Source\n\
                     ---------------------------------------------------\n\
                     DemoApp    Demo.App       1.0.0   1.1.0     winget\n\
                     1 upgrade available.\n"
                .to_string(),
            stderr: String::new(),
        }),
        not_found: false,
        package_responses: HashMap::new(),
        cancel_after_package: None,
    };

    let social_locator = MockSocialDataLocator {
        entries: vec![SocialAppRoots {
            app: SocialAppKind::WeChat,
            roots: vec![wechat_root.parent().unwrap().to_path_buf()],
        }],
    };
    let ai_opts = AiStorageScanOptions {
        extra_cache_targets: vec![(
            AiToolKind::Cursor,
            ai_cache_dir,
            RiskTier::Safe,
            "safe".to_string(),
        )],
        extra_model_roots: Vec::new(),
        top_model_files: 10,
    };
    let pnputil = MockPnpUtilRunner {
        drivers_output: "\
Published Name: oem1.inf
Original Name: video.inf
Provider Name: Demo
Class Name: Display
Driver Version: 01/01/2023 1.0.0.0

Published Name: oem2.inf
Original Name: video.inf
Provider Name: Demo
Class Name: Display
Driver Version: 01/01/2024 2.0.0.0
"
        .to_string(),
        connected_devices_output: "\
Instance ID: PCI\\VEN_0000&DEV_0001\\1
Driver Name: oem2.inf
"
        .to_string(),
    };

    let config = HealthCheckConfig {
        rules: vec![CleanRule {
            id: "sandbox.temp".to_string(),
            name: "Sandbox Temp".to_string(),
            description: String::new(),
            category: RuleCategory::SystemTemp,
            risk: RiskLevel::Low,
            risk_tier: RiskTier::Safe,
            risk_note: "临时测试缓存".to_string(),
            default_selected: true,
            enabled: true,
            paths: vec!["%TEMP%".to_string()],
            include_patterns: vec!["*".to_string()],
            exclude_patterns: vec![],
            min_age_days: 0,
            recursive: true,
        }],
        include_disabled_rules: false,
        browser_profiles: vec![(BrowserKind::Chrome, chrome_profile)],
        installed_app_hints: vec![InstalledAppHint {
            display_name: "Demo Suite".to_string(),
            publisher: Some("DemoCorp".to_string()),
            install_location: Some(PathBuf::from(r"C:\Apps\DemoSuite")),
        }],
        process_sample_interval: Duration::from_millis(0),
        check_winget_updates: true,
        check_social_cache: true,
        check_ai_cache: true,
        check_search_db_bloat: true,
        search_db_bloat_threshold_bytes: 1024,
        check_old_drivers: true,
    };

    let report = run_health_check(
        &config,
        &HealthCheckDeps {
            env: &env,
            browsers: &browser_inspector,
            startup: &startup_backend,
            sampler: &sampler,
            winget: &winget,
            social_locator: Some(&social_locator),
            ai_options: Some(&ai_opts),
            pnputil: Some(&pnputil),
        },
    )
    .unwrap();

    assert_eq!(report.total_reclaimable_bytes, 512 + 100 + 200);
    assert_eq!(report.safe_reclaimable_bytes, 512 + 100 + 200);
    assert_eq!(report.social_reclaimable_bytes, 100);
    assert_eq!(report.ai_cache_reclaimable_bytes, 200);
    assert_eq!(report.windows_search_db_bytes, Some(2048));
    assert_eq!(report.outdated_driver_count, 1);
    assert_eq!(report.total_extensions, 1);
    assert_eq!(report.total_startup_items, 1);
    assert_eq!(report.total_app_groups, 1);
    assert_eq!(report.total_outdated_packages, 1);
    assert_eq!(report.running_browsers.len(), 1);

    // Every Caution item must strictly disallow select-all.
    for item in &report.items {
        if item.risk_tier == RiskTier::Caution {
            assert!(!item.allow_select_all);
            assert!(!item.default_selected);
        }
    }
    assert!(report
        .items
        .iter()
        .any(|i| i.category == HealthCategory::SocialCleanup));
    assert!(report
        .items
        .iter()
        .any(|i| i.category == HealthCategory::AiCacheCleanup));
    assert!(report
        .items
        .iter()
        .any(|i| i.category == HealthCategory::SystemMaintenance));
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("Google Chrome") && w.contains("正在运行")));
    assert!(sandbox_temp.join("cache.bin").is_file());
}

#[test]
fn pipeline_degrades_gracefully_when_winget_is_missing() {
    let env = MapEnvProvider::new();
    let browsers = DefaultBrowserInspector::new(MockBrowserProcessInspector::default());
    let startup = MockStartupBackend::default();
    let sampler = MockProcessSampler::new(vec![vec![]], 2);
    let winget = MockWinGetRunner {
        response: Err("unused".to_string()),
        not_found: true,
        package_responses: HashMap::new(),
        cancel_after_package: None,
    };
    let report = run_health_check(
        &HealthCheckConfig {
            rules: vec![],
            include_disabled_rules: false,
            browser_profiles: vec![],
            installed_app_hints: vec![],
            process_sample_interval: Duration::from_millis(0),
            check_winget_updates: true,
            check_social_cache: false,
            check_ai_cache: false,
            check_search_db_bloat: false,
            search_db_bloat_threshold_bytes: DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES,
            check_old_drivers: false,
        },
        &HealthCheckDeps {
            env: &env,
            browsers: &browsers,
            startup: &startup,
            sampler: &sampler,
            winget: &winget,
            social_locator: None,
            ai_options: None,
            pnputil: None,
        },
    )
    .unwrap();
    assert!(report.warnings.iter().any(|w| w.contains("WinGet")));
}

#[test]
fn end_to_end_profile_snapshot_duplicates_and_task_xml() {
    let dir = tempfile::tempdir().unwrap();
    let dup_dir = dir.path().join("dups");
    fs::create_dir_all(&dup_dir).unwrap();
    fs::write(dup_dir.join("a.bin"), vec![7u8; 256]).unwrap();
    fs::write(dup_dir.join("b.bin"), vec![7u8; 256]).unwrap();

    let dups = find_duplicates(&DuplicateScanOptions {
        roots: vec![dup_dir],
        min_size_bytes: 1,
        partial_chunk_bytes: 16,
        skip_protected_system_dirs: true,
        keep_strategy: KeepStrategy::KeepNewest,
    })
    .unwrap();
    assert_eq!(dups.groups.len(), 1);
    assert_eq!(dups.total_wasted_bytes, 256);

    let item = StartupItem {
        id: "service:demoupdater".to_string(),
        name: "DemoUpdater".to_string(),
        source: StartupSourceKind::Service,
        command: Some(r"C:\Apps\Demo\updater.exe".to_string()),
        executable_path: Some(PathBuf::from(r"C:\Apps\Demo\updater.exe")),
        publisher: Some("Demo".to_string()),
        enabled: true,
        protected: false,
        hive: None,
        view: None,
        location: r"SCM\DemoUpdater".to_string(),
        service_start_type: Some(ServiceStartType::Automatic),
        raw_approved_bytes: None,
    };
    let backend = MockStartupBackend::new(vec![item.clone()]);
    let snap_path = dir.path().join("snap.json");
    let profile = SceneProfile {
        kind: SceneProfileKind::Game,
        name: "Game".to_string(),
        description: String::new(),
        rules: vec![ProfileRule {
            item_id: item.id.clone(),
            action: ProfileAction::Disable,
        }],
        rollback_on_partial_failure: false,
    };
    let applied = apply_profile(&backend, &profile, &snap_path).unwrap();
    assert_eq!(applied.succeeded_count, 1);
    let rb = rollback_snapshot(&backend, &applied.snapshot).unwrap();
    assert_eq!(rb.restored_count, 1);
    assert_eq!(backend.get_item(&item.id).unwrap(), item);

    let xml = build_task_xml(&ScheduledTaskSpec {
        task_name: "NightlyDryRun".to_string(),
        description: "Dry run check".to_string(),
        executable_path: r"C:\Apps\RCleaner\rcleaner.exe".to_string(),
        arguments: "--scan".to_string(),
        working_directory: None,
        run_level: RunLevel::LeastPrivilege,
        trigger: TaskScheduleTrigger::Daily { hour: 2, minute: 0 },
        start_when_available: true,
        allow_start_on_batteries: true,
    })
    .unwrap();
    assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
}

#[test]
fn hardening_end_to_end_portable_cancel_risk_im_and_registry_tx() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Portable vs Standard storage routing.
    let exe_portable = dir.path().join("portable_bin");
    fs::create_dir_all(&exe_portable).unwrap();
    fs::write(exe_portable.join(PORTABLE_MARKER_JSON), "{}").unwrap();
    let local_root = dir.path().join("local_app_data");
    let mut env = MapEnvProvider::new();
    env.insert("LOCALAPPDATA", local_root.to_string_lossy().into_owned());
    let portable = resolve_app_paths(&exe_portable, &env).unwrap();
    assert_eq!(portable.mode, StorageMode::Portable);
    portable.ensure_dirs().unwrap();

    // 2. Cooperative cancellation stops cleaner and duplicate finder cleanly.
    let cancel = CancelToken::new();
    cancel.cancel();
    assert!(matches!(
        scan_rules_with_progress(&[], false, &env, &cancel, &NoopProgressReporter),
        Err(CoreError::Cancelled)
    ));
    assert!(matches!(
        find_duplicates_with_progress(
            &DuplicateScanOptions {
                roots: vec![dir.path().to_path_buf()],
                ..Default::default()
            },
            &cancel,
            &NoopProgressReporter
        ),
        Err(CoreError::Cancelled)
    ));

    // 3. Built-in Caution rules cannot be default-selected or included in select-all.
    let engine = RuleEngine::load_builtin().unwrap();
    for rule in engine.rules().iter().filter(|r| r.risk_tier == RiskTier::Caution) {
        assert!(!rule.default_selected);
        assert!(!rule.allow_select_all());
    }

    // 4. IM chat database hard-lock check.
    assert!(matches!(
        validate_deletable_target_with(Path::new(r"D:\WeChat\Msg\MicroMsg.db"), &env),
        Err(CoreError::ProtectedTarget { .. })
    ));

    // 5. Mandatory `.reg` backup before orphan deletion.
    let entry = RegistryOrphanEntry {
        scope: RegistryScanScope::AppPaths,
        hive: RegistryHive::Hklm,
        view: RegistryView::Wow64_64,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\missing.exe".to_string(),
        value_name: None,
        referenced_path: r"C:\Missing\missing.exe".to_string(),
        backup_value: RegistryBackupValue::String(r"C:\Missing\missing.exe".to_string()),
        reason: "missing target".to_string(),
        source_label_zh: String::new(),
        reason_zh: String::new(),
        risk_tier: RiskTier::Moderate,
        companion_values: Vec::new(),
    };
    let reg_backend = MockRegistryOrphanBackend {
        entries: vec![entry.clone()],
        ..Default::default()
    };
    let bad_backup = dir.path().join("dir_not_file.reg");
    fs::create_dir_all(&bad_backup).unwrap();
    assert!(clean_registry_orphans_with_backup(
        &reg_backend,
        std::slice::from_ref(&entry),
        &bad_backup
    )
    .is_err());
    assert_eq!(reg_backend.deleted_count(), 0);

    let good_backup = portable.reg_backups_dir.join("orphans.reg");
    let tx_report = clean_registry_orphans_with_backup(&reg_backend, &[entry], &good_backup).unwrap();
    assert_eq!(tx_report.deleted_count, 1);

    // 6. WinGet batch upgrade tracks outcomes accurately.
    let batch_cancel = CancelToken::new();
    let mut pkg_map = HashMap::new();
    pkg_map.insert(
        "Demo.PkgA".to_string(),
        Ok(WinGetRawOutput {
            exit_code: 0,
            stdout: "updated".to_string(),
            stderr: String::new(),
        }),
    );
    pkg_map.insert(
        "Demo.PkgB".to_string(),
        Ok(WinGetRawOutput {
            exit_code: 5,
            stdout: String::new(),
            stderr: "failed".to_string(),
        }),
    );
    let wg_runner = MockWinGetRunner {
        response: Err("unused".to_string()),
        not_found: false,
        package_responses: pkg_map,
        cancel_after_package: None,
    };
    let batch = run_batch_upgrades(
        &wg_runner,
        &["Demo.PkgA".to_string(), "Demo.PkgB".to_string()],
        true,
        &batch_cancel,
        &NoopProgressReporter,
    )
    .unwrap();
    assert_eq!(batch.succeeded_count, 1);
    assert_eq!(batch.failed_count, 1);
    assert_eq!(batch.outcomes[1].status, PackageUpgradeStatus::Failed);
}

#[test]
fn expansion_end_to_end_social_ai_disk_and_offline_tools() {
    let dir = tempfile::tempdir().unwrap();
    let env = MapEnvProvider::new();

    // Social scan with chat DB hard lock.
    let wc_dir = dir.path().join("WeChat Files").join("acct");
    fs::create_dir_all(wc_dir.join("Msg")).unwrap();
    fs::create_dir_all(wc_dir.join("FileStorage").join("Cache")).unwrap();
    fs::write(wc_dir.join("Msg").join("MicroMsg.db"), vec![1u8; 64]).unwrap();
    fs::write(wc_dir.join("FileStorage").join("Cache").join("x.tmp"), vec![2u8; 32]).unwrap();
    let soc_rep = scan_social_data(
        &MockSocialDataLocator {
            entries: vec![SocialAppRoots {
                app: SocialAppKind::WeChat,
                roots: vec![wc_dir.parent().unwrap().to_path_buf()],
            }],
        },
        &env,
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    assert_eq!(soc_rep.total_locked_bytes, 64);
    assert_eq!(soc_rep.locked_entries[0].disposition, SocialItemDisposition::LockedProtected);
    assert_eq!(soc_rep.total_safe_bytes, 32);

    // AI model space analysis (read-only).
    let model_dir = dir.path().join("models");
    fs::create_dir_all(&model_dir).unwrap();
    fs::write(model_dir.join("sample.gguf"), vec![0u8; 512]).unwrap();
    let ai_models = analyze_ai_model_space(
        &env,
        &AiStorageScanOptions {
            extra_cache_targets: Vec::new(),
            extra_model_roots: vec![(AiToolKind::LmStudio, model_dir)],
            top_model_files: 10,
        },
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    assert_eq!(ai_models.total_bytes, 512);

    // Disk scan + snapshot diffing.
    let scan_root = dir.path().join("disk_sample");
    fs::create_dir_all(scan_root.join("folder")).unwrap();
    fs::write(scan_root.join("folder").join("f1.bin"), vec![1u8; 100]).unwrap();
    let opts = DiskScanOptions {
        root: scan_root.clone(),
        prefer_mft: false,
        top_dirs: 10,
        top_files: 10,
        snapshot_depth: 2,
        max_depth: Some(3),
        max_entries: Some(100),
    };
    let snap1 = analyze_disk_with_progress(&opts, &CancelToken::new(), &NoopProgressReporter)
        .unwrap()
        .snapshot;
    fs::write(scan_root.join("folder").join("f2.bin"), vec![1u8; 250]).unwrap();
    let snap2 = analyze_disk_with_progress(&opts, &CancelToken::new(), &NoopProgressReporter)
        .unwrap()
        .snapshot;
    let diff = diff_disk_snapshots(&snap1, &snap2, 5);
    assert_eq!(diff.net_delta_bytes, 250);

    // Offline driver analysis + This PC backup disable.
    let drv_rep = analyze_old_drivers(
        &MockPnpUtilRunner {
            drivers_output: "\
Published Name: oem10.inf
Original Name: audio.inf
Provider Name: DemoAudio
Class Name: MEDIA
Driver Version: 01/01/2023 1.0.0.0

Published Name: oem11.inf
Original Name: audio.inf
Provider Name: DemoAudio
Class Name: MEDIA
Driver Version: 01/01/2024 2.0.0.0
"
            .to_string(),
            connected_devices_output: "\
Instance ID: HDAUDIO\\FUNC_01&VEN_0000\\1
Driver Name: oem11.inf
"
            .to_string(),
        },
        &dir.path().join("drv_bak"),
    )
    .unwrap();
    assert_eq!(drv_rep.old_candidates.len(), 1);
    assert!(!drv_rep.old_candidates[0]
        .delete_command
        .args
        .contains(&"/force".to_string()));

    let thispc_backend = MockThisPcNamespaceBackend::default();
    let custom_icon = ThisPcNamespaceEntry {
        hive: RegistryHive::Hkcu,
        view: RegistryView::Wow64_64,
        subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(),
        clsid: "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(),
        display_name: "DemoIcon".to_string(),
        protected: false,
        backup_values: Vec::new(),
        backup_subkeys: Vec::new(),
        alternate_views: Vec::new(),
        alternate_view_backups: Vec::new(),
    };
    let thispc_reg = dir.path().join("thispc.reg");
    let disable_rep = disable_this_pc_entries_with_backup(
        &thispc_backend,
        std::slice::from_ref(&custom_icon),
        &thispc_reg,
    )
    .unwrap();
    assert_eq!(disable_rep.disabled_count, 1);
    assert!(thispc_reg.is_file());
}

#[test]
fn ipc_send_sync_static_and_error_serialization_assertions() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    use std::sync::Arc;
    use rcleaner_core::{
        AppSleepReport, BrowserInspector, BrowserProcessInspector, DiskTreeChildrenPage,
        DiskTreeNode, DiskTreeSession, EnvProvider, FileDeleter, HealthCheckBreakdownEntry,
        LocalDriveInfo, MemoryCleanOptions, MemoryCleanReport, MemoryCleanerBackend,
        MemorySnapshot, OptimizerAppCard, OptimizerExclusions, OwnedHealthCheckDeps,
        PnpUtilRunner, ProcessSampler, RegistryOrphanBackend, SafetyContext,
        SearchIndexRebuildBackend, SocialDataLocator, StartupBackend, ThisPcNamespaceBackend,
        UninstallBackend, UwpStartupStateInfo, WinGetRunner,
    };

    assert_send_sync_static::<Arc<dyn EnvProvider>>();
    assert_send_sync_static::<HealthCheckBreakdownEntry>();
    assert_send_sync_static::<UwpStartupStateInfo>();
    assert_send_sync_static::<Arc<dyn MemoryCleanerBackend>>();
    assert_send_sync_static::<MemorySnapshot>();
    assert_send_sync_static::<MemoryCleanOptions>();
    assert_send_sync_static::<MemoryCleanReport>();
    assert_send_sync_static::<Arc<dyn FileDeleter>>();
    assert_send_sync_static::<Arc<dyn RegistryOrphanBackend>>();
    assert_send_sync_static::<Arc<dyn SocialDataLocator>>();
    assert_send_sync_static::<Arc<dyn BrowserProcessInspector>>();
    assert_send_sync_static::<Arc<dyn BrowserInspector>>();
    assert_send_sync_static::<Arc<dyn ProcessSampler>>();
    assert_send_sync_static::<Arc<dyn PnpUtilRunner>>();
    assert_send_sync_static::<Arc<dyn SearchIndexRebuildBackend>>();
    assert_send_sync_static::<Arc<dyn ThisPcNamespaceBackend>>();
    assert_send_sync_static::<Arc<dyn UninstallBackend>>();
    assert_send_sync_static::<Arc<dyn WinGetRunner>>();
    assert_send_sync_static::<Arc<dyn StartupBackend>>();
    assert_send_sync_static::<Arc<dyn rcleaner_core::PostUninstallRegistryScanner>>();
    assert_send_sync_static::<SafetyContext>();
    assert_send_sync_static::<DiskTreeSession>();
    assert_send_sync_static::<LocalDriveInfo>();
    assert_send_sync_static::<DiskTreeNode>();
    assert_send_sync_static::<DiskTreeChildrenPage>();
    assert_send_sync_static::<OptimizerAppCard>();
    assert_send_sync_static::<rcleaner_core::SleepingSource>();
    assert_send_sync_static::<AppSleepReport>();
    assert_send_sync_static::<OptimizerExclusions>();
    assert_send_sync_static::<rcleaner_core::LeftoverConfidence>();
    assert_send_sync_static::<rcleaner_core::LeftoverEvidenceKind>();
    assert_send_sync_static::<rcleaner_core::InstalledApp>();
    assert_send_sync_static::<rcleaner_core::InstallerType>();
    assert_send_sync_static::<rcleaner_core::DeepFileLeftover>();
    assert_send_sync_static::<rcleaner_core::DeepRegistryLeftover>();
    assert_send_sync_static::<rcleaner_core::DeepRegistryLeftoverKind>();
    assert_send_sync_static::<rcleaner_core::DeepLeftoverScanReport>();
    assert_send_sync_static::<rcleaner_core::DeepLeftoverCleanReport>();
    assert_send_sync_static::<rcleaner_core::UninstallExecOptions>();
    assert_send_sync_static::<rcleaner_core::UninstallWaitOutcome>();
    assert_send_sync_static::<rcleaner_core::UninstallExitClassification>();
    assert_send_sync_static::<rcleaner_core::ShellMenuScope>();
    assert_send_sync_static::<Arc<dyn rcleaner_core::ContextMenuBackend>>();
    assert_send_sync_static::<rcleaner_core::ContextMenuInventory>();
    assert_send_sync_static::<rcleaner_core::ContextMenuClassicItem>();
    assert_send_sync_static::<rcleaner_core::ContextMenuPhysicalTarget>();
    assert_send_sync_static::<rcleaner_core::ContextMenuScope>();
    assert_send_sync_static::<rcleaner_core::ClassicEntryKind>();
    assert_send_sync_static::<rcleaner_core::GlobalBlockState>();
    assert_send_sync_static::<rcleaner_core::ContextMenuHiveScope>();
    assert_send_sync_static::<rcleaner_core::ShellNewItem>();
    assert_send_sync_static::<rcleaner_core::BlockedClsidEntry>();
    assert_send_sync_static::<rcleaner_core::Win11ClassicMenuStatus>();
    assert_send_sync_static::<rcleaner_core::PeVersionMeta>();
    assert_send_sync_static::<rcleaner_core::BackupCategorySummary>();
    assert_send_sync_static::<rcleaner_core::BackupStorageSummary>();
    assert_send_sync_static::<rcleaner_core::BackupPurgeScope>();
    assert_send_sync_static::<rcleaner_core::BackupPurgeReport>();
    assert_send_sync_static::<rcleaner_core::SearchIndexRebuildOptions>();
    assert_send_sync_static::<rcleaner_core::DiskFallbackKind>();
    assert_send_sync_static::<rcleaner_core::RecycleBinDriveSummary>();
    assert_send_sync_static::<rcleaner_core::RecycleBinSummary>();
    assert_send_sync_static::<rcleaner_core::RecycleBinEmptyReport>();
    assert_send_sync_static::<rcleaner_core::WingetStreamStage>();
    assert_send_sync_static::<rcleaner_core::DiskBusKind>();
    assert_send_sync_static::<rcleaner_core::DiskHealthTelemetryStatus>();
    assert_send_sync_static::<rcleaner_core::DiskHealthLevel>();
    assert_send_sync_static::<rcleaner_core::NvmeCriticalWarnings>();
    assert_send_sync_static::<rcleaner_core::NvmeHealthLogParsed>();
    assert_send_sync_static::<rcleaner_core::SataSmartParsed>();
    assert_send_sync_static::<rcleaner_core::PhysicalDiskHealth>();
    assert_send_sync_static::<rcleaner_core::DiskHealthReport>();
    assert_send_sync_static::<rcleaner_core::SmartAttributeStatus>();
    assert_send_sync_static::<rcleaner_core::SmartAttributeRow>();
    assert_send_sync_static::<rcleaner_core::NvmeExtendedHealth>();
    assert_send_sync_static::<rcleaner_core::DiskHealthSnapshot>();
    assert_send_sync_static::<rcleaner_core::DiskDeltaInterval>();
    assert_send_sync_static::<rcleaner_core::DiskLedgerRecord>();
    assert_send_sync_static::<rcleaner_core::DiskHealthLedger>();
    assert_send_sync_static::<rcleaner_core::HibernationStatus>();
    assert_send_sync_static::<rcleaner_core::HibernationToggleReport>();
    assert_send_sync_static::<rcleaner_core::WinSxSAnalysisReport>();
    assert_send_sync_static::<rcleaner_core::WinSxSCleanReport>();
    assert_send_sync_static::<rcleaner_core::LegacyWindowsDirEntry>();
    assert_send_sync_static::<rcleaner_core::LegacyWindowsReport>();
    assert_send_sync_static::<rcleaner_core::DiskFileEntry>();
    assert_send_sync_static::<OwnedHealthCheckDeps>();
    assert_send_sync_static::<CancelToken>();
    assert_send_sync_static::<CoreError>();

    assert_eq!(
        serde_json::to_value(rcleaner_core::DiskBusKind::Nvme).unwrap(),
        "nvme"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::DiskHealthTelemetryStatus::UnsupportedController)
            .unwrap(),
        "unsupported_controller"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::DiskHealthLevel::Critical).unwrap(),
        "critical"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::SmartAttributeStatus::Warning).unwrap(),
        "warning"
    );
    let legacy_disk: rcleaner_core::PhysicalDiskHealth = serde_json::from_value(serde_json::json!({
        "disk_index": 0,
        "model": "SyntheticDisk",
        "serial_number": null,
        "firmware_revision": null,
        "bus_type": "nvme",
        "capacity_bytes": 512000000000u64,
        "drive_letters": ["C:"],
        "telemetry_status": "ok",
        "telemetry_note": null,
        "health_level": "healthy",
        "health_percent": 99,
        "percentage_used": 1,
        "available_spare_percent": 100,
        "available_spare_threshold_percent": 10,
        "temperature_celsius": 38,
        "total_bytes_read": 1000,
        "total_bytes_written": 2000,
        "power_on_hours": 10,
        "power_cycles": 5,
        "unsafe_shutdowns": 0,
        "media_errors": 0,
        "error_log_entries": 0,
        "reallocated_sectors": null,
        "pending_sectors": null,
        "uncorrectable_sectors": null,
        "critical_warnings": null
    }))
    .unwrap();
    assert_eq!(legacy_disk.disk_uid, "");
    assert!(legacy_disk.nvme_extended.is_none());
    assert!(legacy_disk.smart_attributes.is_empty());
    let legacy_drv: rcleaner_core::DriverPackageInfo = serde_json::from_value(serde_json::json!({
        "published_name": "oem1.inf",
        "original_name": "demo.inf",
        "provider_name": "Demo",
        "class_name": "Display",
        "driver_version_raw": "01/01/2024 1.0.0.0",
        "version_tuple": [1, 0, 0, 0],
        "is_active": true,
        "is_critical_class": false
    }))
    .unwrap();
    assert_eq!(legacy_drv.estimated_bytes, 0);
    assert!(legacy_drv.driver_store_dir.is_none());
    let legacy_file: rcleaner_core::DiskFileEntry = serde_json::from_value(serde_json::json!({
        "path": "D:\\Downloads\\demo.bin",
        "size_bytes": 123
    }))
    .unwrap();
    assert_eq!(legacy_file.file_category, "普通文件");
    assert_eq!(legacy_file.risk_tier, RiskTier::Caution);
    assert!(!legacy_file.deletable);
    assert!(legacy_file.protected_reason.is_none());

    let dl_stage_json = serde_json::to_value(rcleaner_core::WingetStreamStage::Downloading {
        progress_text: "42.6 MB / 186 MB".to_string(),
    })
    .unwrap();
    assert_eq!(dl_stage_json["kind"], "downloading");
    assert_eq!(dl_stage_json["progress_text"], "42.6 MB / 186 MB");

    let legacy_item: rcleaner_core::WinGetUpgradeItem = serde_json::from_value(serde_json::json!({
        "name": "DemoApp",
        "id": "Acme.DemoApp",
        "current_version": "1.0.0",
        "available_version": "2.0.0",
        "source": "winget"
    }))
    .unwrap();
    assert!(legacy_item.detected_real_version.is_none());
    assert!(legacy_item.version_mismatch_note.is_none());
    let legacy_report: rcleaner_core::WinGetUpgradeReport =
        serde_json::from_value(serde_json::json!({
            "items": [],
            "raw_line_count": 0,
            "exit_code": 0
        }))
        .unwrap();
    assert_eq!(legacy_report.suppressed_up_to_date_count, 0);

    assert_eq!(
        serde_json::to_value(rcleaner_core::ContextMenuScope::AllFilesystemObjects).unwrap(),
        "all_filesystem_objects"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::ClassicEntryKind::ShellExHandler).unwrap(),
        "shell_ex_handler"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::GlobalBlockState::Both).unwrap(),
        "both"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::BackupPurgeScope::SearchDbBackups).unwrap(),
        "search_db_backups"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::DiskFallbackKind::MftCrossCheck).unwrap(),
        "mft_cross_check"
    );

    assert_eq!(
        serde_json::to_value(rcleaner_core::SleepingSource::RCleaner).unwrap(),
        "r_cleaner"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::SleepingSource::External).unwrap(),
        "external"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::LeftoverEvidenceKind::InferredInstallDir).unwrap(),
        "inferred_install_dir"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::LeftoverEvidenceKind::AppCompat).unwrap(),
        "app_compat"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::InstallerType::SevenZipSfx).unwrap(),
        "seven_zip_sfx"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::InstallerType::InstallShield).unwrap(),
        "install_shield"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::DeepRegistryLeftoverKind::AppCompat).unwrap(),
        "app_compat"
    );
    assert_eq!(
        serde_json::to_value(rcleaner_core::UninstallExitClassification::MsiBusyRetryable)
            .unwrap(),
        "msi_busy_retryable"
    );
    let json = serde_json::to_value(CoreError::Cancelled).unwrap();
    assert_eq!(json["code"], "CANCELLED");
    assert_eq!(json["retryable"], false);
}

#[test]
fn compliance_guards_browsers_readonly_and_forbidden_tokens() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let browsers_src = fs::read_to_string(manifest_dir.join("src").join("browsers.rs")).unwrap();
    let prod_part = browsers_src
        .split("#[cfg(test)]")
        .next()
        .unwrap_or(&browsers_src);
    for forbidden in [
        "fs::write",
        "OpenOptions",
        "remove_file",
        "create_dir",
        "RegSet",
        "RegDelete",
    ] {
        assert!(
            !prod_part.contains(forbidden),
            "browsers.rs production code must not contain '{forbidden}'"
        );
    }

    let user_root_needle = ["C:", "\\", "Users", "\\"].concat();
    let rules_json =
        fs::read_to_string(manifest_dir.join("src").join("rules").join("default_rules.json"))
            .unwrap();
    assert!(!rules_json.contains(&user_root_needle));

    // Walk `src/` and check production code for forbidden tokens.
    let mut stack = vec![manifest_dir.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                let text = fs::read_to_string(&p).unwrap();
                let prod = text.split("#[cfg(test)]").next().unwrap_or(&text);
                assert!(
                    !prod.contains(&user_root_needle),
                    "hardcoded user path found in {}",
                    p.display()
                );
                assert!(
                    !prod.contains("\"/force\"") && !prod.contains("StartTrace"),
                    "forbidden token found in {}",
                    p.display()
                );
            }
        }
    }
}

#[cfg(windows)]
#[test]
#[ignore = "reads real host Win32 startup/SCM/TaskScheduler inventory"]
fn probe_real_windows_startup_enumeration_read_only() {
    use rcleaner_core::{StartupBackend, WindowsStartupBackend};
    let items = WindowsStartupBackend.enumerate_all().unwrap();
    let reg_count = items
        .iter()
        .filter(|i| {
            matches!(
                i.source,
                StartupSourceKind::RegistryRun
                    | StartupSourceKind::RegistryRunOnce
                    | StartupSourceKind::StartupFolder
            )
        })
        .count();
    let task_count = items
        .iter()
        .filter(|i| i.source == StartupSourceKind::ScheduledTask)
        .count();
    let svc_count = items
        .iter()
        .filter(|i| i.source == StartupSourceKind::Service)
        .count();
    let shell_count = items
        .iter()
        .filter(|i| i.source == StartupSourceKind::ShellContextMenu)
        .count();
    println!(
        "PROBE_STARTUP total={} reg_folder={} tasks={} services={} shell_menus={}",
        items.len(),
        reg_count,
        task_count,
        svc_count,
        shell_count
    );
    assert_eq!(
        shell_count, 0,
        "ShellContextMenu must be decoupled from WindowsStartupBackend::enumerate_all"
    );
    assert!(!items.is_empty());
}

#[cfg(windows)]
#[test]
#[ignore = "reads real host Win32 Uninstall registry keys"]
fn probe_real_windows_uninstall_enumeration_read_only() {
    use rcleaner_core::{InstallerType, UninstallBackend, WindowsUninstallBackend};
    let apps = WindowsUninstallBackend.enumerate_installed_apps().unwrap();
    let total = apps.len();
    let hklm_64 = apps
        .iter()
        .filter(|a| a.hive == RegistryHive::Hklm && a.view == RegistryView::Wow64_64)
        .count();
    let hklm_32 = apps
        .iter()
        .filter(|a| a.hive == RegistryHive::Hklm && a.view == RegistryView::Wow64_32)
        .count();
    let hkcu_64 = apps
        .iter()
        .filter(|a| a.hive == RegistryHive::Hkcu && a.view == RegistryView::Wow64_64)
        .count();
    let hkcu_32 = apps
        .iter()
        .filter(|a| a.hive == RegistryHive::Hkcu && a.view == RegistryView::Wow64_32)
        .count();
    let loc_present = apps.iter().filter(|a| a.install_location.is_some()).count();
    let loc_inferred = apps.iter().filter(|a| a.install_location_inferred).count();
    let is_broken = apps.iter().filter(|a| a.is_broken).count();
    let is_msi_flag = apps.iter().filter(|a| a.is_windows_installer).count();
    let display_icon = apps.iter().filter(|a| a.display_icon.is_some()).count();
    let install_date = apps.iter().filter(|a| a.install_date.is_some()).count();
    let date_pct = if total > 0 {
        (install_date as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    let mut dist = [0usize; 8];
    for app in &apps {
        match app.installer_type {
            InstallerType::Msi => dist[0] += 1,
            InstallerType::InnoSetup => dist[1] += 1,
            InstallerType::Nsis => dist[2] += 1,
            InstallerType::Burn => dist[3] += 1,
            InstallerType::Squirrel => dist[4] += 1,
            InstallerType::InstallShield => dist[5] += 1,
            InstallerType::SevenZipSfx => dist[6] += 1,
            InstallerType::Unknown => dist[7] += 1,
        }
    }
    println!(
        "PROBE_UNINSTALL total={} hklm_64={} hklm_32={} hkcu_64={} hkcu_32={} loc_present={} loc_inferred={} is_broken={} is_windows_installer={} display_icon={} install_date={} install_date_pct={:.1}%",
        total, hklm_64, hklm_32, hkcu_64, hkcu_32, loc_present, loc_inferred, is_broken, is_msi_flag, display_icon, install_date, date_pct
    );
    println!(
        "PROBE_UNINSTALL_TYPES msi={} inno_setup={} nsis={} burn={} squirrel={} install_shield={} seven_zip_sfx={} unknown={}",
        dist[0], dist[1], dist[2], dist[3], dist[4], dist[5], dist[6], dist[7]
    );
    assert!(total > 0);
}

#[cfg(windows)]
#[test]
#[ignore = "reads real host Win32 MuiCache/AppPaths/SharedDLLs registry keys read-only"]
fn probe_real_windows_registry_orphans_read_only() {
    use rcleaner_core::{scan_registry_orphans, RegistryOrphanBackend, WindowsRegistryOrphanBackend};
    let backend = WindowsRegistryOrphanBackend;
    let mui_raw = backend
        .read_scope_entries(RegistryScanScope::MuiCache)
        .unwrap();
    let app_paths_raw = backend
        .read_scope_entries(RegistryScanScope::AppPaths)
        .unwrap();
    let shared_dlls_raw = backend
        .read_scope_entries(RegistryScanScope::SharedDlls)
        .unwrap();
    let orphans = scan_registry_orphans(
        &backend,
        &[
            RegistryScanScope::MuiCache,
            RegistryScanScope::AppPaths,
            RegistryScanScope::SharedDlls,
        ],
    )
    .unwrap();
    println!(
        "PROBE_REG_ORPHANS mui_raw={} app_paths_raw={} shared_dlls_raw={} orphans_total={}",
        mui_raw.len(),
        app_paths_raw.len(),
        shared_dlls_raw.len(),
        orphans.len()
    );
}

#[cfg(windows)]
#[test]
#[ignore = "read-only host probe for pnputil, This PC namespace, Windows.db, and C:\\ bounded disk fallback"]
fn probe_real_windows_readonly_pnp_thispc_and_disk_fallback() {
    use rcleaner_core::{
        inspect_windows_search_db, SystemEnvProvider, SystemPnpUtilRunner,
        ThisPcNamespaceBackend, WindowsThisPcNamespaceBackend,
    };

    let pnp = analyze_old_drivers(&SystemPnpUtilRunner, Path::new("unused_backup")).unwrap();
    println!(
        "PROBE_PNPUTIL total_drivers={} active_drivers={} old_candidates={}",
        pnp.total_drivers,
        pnp.active_driver_names.len(),
        pnp.old_candidates.len()
    );
    assert!(pnp.total_drivers > 0);

    let thispc_items = WindowsThisPcNamespaceBackend.enumerate_entries().unwrap();
    let protected_count = thispc_items.iter().filter(|i| i.protected).count();
    let third_party_count = thispc_items.len().saturating_sub(protected_count);
    for item in &thispc_items {
        println!(
            "PROBE_THISPC_ENTRY name={} protected={} clsid={}",
            item.display_name, item.protected, item.clsid
        );
        assert!(
            !item.display_name.starts_with("CLSID_ThisPC"),
            "raw English CLSID_ThisPC name leaked: {}",
            item.display_name
        );
    }
    println!(
        "PROBE_THISPC total={} protected={} third_party={}",
        thispc_items.len(),
        protected_count,
        third_party_count
    );

    // Strictly read-only memory snapshot probe (NEVER invokes `clean_memory`).
    let mem = rcleaner_core::MemoryCleanerBackend::query_snapshot(
        &rcleaner_core::WindowsMemoryCleanerBackend,
    )
    .unwrap();
    println!(
        "PROBE_MEMORY total_bytes={} avail_bytes={} used_bytes={} load_pct={} standby_bytes={} commit_total_bytes={} commit_used_bytes={} pagefile_total_bytes={} pagefile_used_bytes={} pagefile_configured={}",
        mem.total_physical_bytes,
        mem.available_physical_bytes,
        mem.used_physical_bytes,
        mem.memory_load_percent,
        mem.standby_cache_bytes,
        mem.commit_total_bytes,
        mem.commit_used_bytes,
        mem.pagefile_total_bytes,
        mem.pagefile_used_bytes,
        mem.pagefile_configured
    );
    assert!(mem.total_physical_bytes > 0);
    assert!(mem.commit_total_bytes > 0);
    assert!(mem.commit_total_bytes >= mem.total_physical_bytes);

    let search_db =
        inspect_windows_search_db(&SystemEnvProvider, DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES);
    println!(
        "PROBE_SEARCH_DB exists={} size_bytes={} is_bloated={} access_status={:?} requires_elevation={} db_kind={:?}",
        search_db.exists,
        search_db.size_bytes,
        search_db.is_bloated,
        search_db.access_status,
        search_db.requires_elevation,
        search_db.db_kind
    );

    let disk_rep = analyze_disk_with_progress(
        &DiskScanOptions {
            root: PathBuf::from(r"C:\"),
            prefer_mft: true,
            top_dirs: 5,
            top_files: 5,
            snapshot_depth: 2,
            max_depth: Some(2),
            max_entries: Some(2000),
        },
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    println!(
        "PROBE_DISK engine={:?} fallback_reason={:?} truncated={} files={} dirs={} total_bytes={} elapsed_ms={}",
        disk_rep.engine,
        disk_rep.fallback_reason,
        disk_rep.truncated,
        disk_rep.total_files,
        disk_rep.total_dirs,
        disk_rep.total_bytes,
        disk_rep.elapsed_ms
    );
    assert_eq!(disk_rep.engine, DiskScanEngineKind::FastParallelWalk);
    assert!(disk_rep
        .fallback_reason
        .as_deref()
        .map(|s| !s.is_empty())
        .unwrap_or(false));
}

#[cfg(windows)]
#[test]
#[ignore = "100% read-only host probe verifying local drives, browser scan speed, startup filtering, optimizer cards, uninstall dedup, and WOW64 orphan fix"]
fn probe_real_windows_readonly_perf_and_counts() {
    use std::time::Instant;
    use rcleaner_core::{
        build_optimizer_app_cards, list_local_drives, run_health_check_with_progress,
        scan_registry_orphans, scan_rules_filtered_with_progress, OptimizerAppCard, RuleEngine,
        StartupBackend, SystemEnvProvider, UninstallBackend, WindowsRegistryOrphanBackend,
        WindowsStartupBackend, WindowsUninstallBackend,
    };

    // 1. Real local drives.
    let drives = list_local_drives().unwrap();
    let drive_summary: Vec<String> = drives
        .iter()
        .map(|d| {
            format!(
                "{}({}/{}, total={}GiB, free={}GiB, used={:.1}%)",
                d.root_path,
                d.file_system,
                if d.is_fixed { "fixed" } else { "removable" },
                d.total_bytes / (1024 * 1024 * 1024),
                d.free_bytes / (1024 * 1024 * 1024),
                d.used_percent
            )
        })
        .collect();
    println!(
        "PROBE_DRIVES count={} drives={}",
        drives.len(),
        drive_summary.join(", ")
    );
    assert!(!drives.is_empty());

    // 2. Filtered BrowserCache scan timing.
    let engine = RuleEngine::load_builtin().unwrap();
    let started = Instant::now();
    let browser_scan = scan_rules_filtered_with_progress(
        &engine,
        false,
        Some(&[RuleCategory::BrowserCache]),
        &SystemEnvProvider,
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    let elapsed_ms = started.elapsed().as_millis();
    println!(
        "PROBE_BROWSER_SCAN rules={} files={} bytes={} elapsed_ms={}",
        browser_scan.reports.len(),
        browser_scan.total_files,
        browser_scan.total_bytes,
        elapsed_ms
    );

    // 3. Startup native service filtering counts.
    let startup_items = WindowsStartupBackend.enumerate_all().unwrap();
    let third_party = startup_items.iter().filter(|i| i.is_third_party()).count();
    let svc_total = startup_items
        .iter()
        .filter(|i| i.source == StartupSourceKind::Service)
        .count();
    let svc_third_party = startup_items
        .iter()
        .filter(|i| i.source == StartupSourceKind::Service && i.is_third_party())
        .count();
    let uwp_startup_count = startup_items
        .iter()
        .filter(|i| rcleaner_core::is_uwp_startup_item(i))
        .count();
    println!(
        "PROBE_STARTUP_FILTERED total={} third_party={} services_total={} services_third_party={} uwp_startup={}",
        startup_items.len(),
        third_party,
        svc_total,
        svc_third_party,
        uwp_startup_count
    );

    // 4. Optimizer third-party app cards (zero System32 / Microsoft Corporation noise).
    let apps = WindowsUninstallBackend.enumerate_installed_apps().unwrap();
    let hints: Vec<InstalledAppHint> = apps
        .iter()
        .map(|a| InstalledAppHint {
            display_name: a.display_name.clone(),
            publisher: a.publisher.clone(),
            install_location: a.install_location.clone(),
        })
        .collect();
    let cards = build_optimizer_app_cards(&startup_items, &hints, &[], &[], &[]);
    let top5: Vec<String> = cards
        .iter()
        .take(5)
        .map(|c| c.display_name.clone())
        .collect();
    for card in &cards {
        if let Some(ref exe) = card.executable_path {
            let low = exe.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
            assert!(
                !low.contains("\\windows\\system32\\")
                    && !low.contains("\\windows\\syswow64\\")
                    && !low.contains("\\windows\\winsxs\\"),
                "unexpected OS core optimizer card: {} ({low})",
                card.display_name
            );
        }
        assert!(
            !card.display_name.eq_ignore_ascii_case("system32"),
            "unexpected system32 optimizer card"
        );
    }
    println!(
        "PROBE_OPTIMIZER_CARDS total={} top5={:?}",
        cards.len(),
        top5
    );

    // 5. Uninstall deduplication counts.
    let hkcu_count = apps.iter().filter(|a| a.hive == RegistryHive::Hkcu).count();
    let hklm_count = apps.iter().filter(|a| a.hive == RegistryHive::Hklm).count();
    println!(
        "PROBE_UNINSTALL_DEDUP total={} hkcu={} hklm={}",
        apps.len(),
        hkcu_count,
        hklm_count
    );

    // 6. Registry orphans after SharedDLLs WOW64 redirect check + AppPaths consolidation.
    let orphans = scan_registry_orphans(
        &WindowsRegistryOrphanBackend,
        &[
            RegistryScanScope::MuiCache,
            RegistryScanScope::AppPaths,
            RegistryScanScope::SharedDlls,
        ],
    )
    .unwrap();
    let mui = orphans
        .iter()
        .filter(|o| o.scope == RegistryScanScope::MuiCache)
        .count();
    let app_paths = orphans
        .iter()
        .filter(|o| o.scope == RegistryScanScope::AppPaths)
        .count();
    let shared_dlls = orphans
        .iter()
        .filter(|o| o.scope == RegistryScanScope::SharedDlls)
        .count();
    let sample_reason = orphans
        .first()
        .map(|o| o.reason_zh.as_str())
        .unwrap_or("<none>");
    println!(
        "PROBE_REG_ORPHANS_V2 total={} mui={} app_paths={} shared_dlls={} sample_reason_zh={}",
        orphans.len(),
        mui,
        app_paths,
        shared_dlls,
        sample_reason
    );

    // 7. HKCU\Run duplicate audit (must be 0).
    let hkcu_runs: Vec<&StartupItem> = startup_items
        .iter()
        .filter(|i| {
            i.source == StartupSourceKind::RegistryRun && i.hive == Some(RegistryHive::Hkcu)
        })
        .collect();
    let mut hkcu_seen = std::collections::HashSet::new();
    let mut hkcu_dups = 0usize;
    for r in &hkcu_runs {
        if !hkcu_seen.insert(r.name.trim().to_ascii_lowercase()) {
            hkcu_dups += 1;
        }
    }
    println!(
        "PROBE_HKCU_RUN total={} duplicates={}",
        hkcu_runs.len(),
        hkcu_dups
    );
    assert_eq!(hkcu_dups, 0);

    // 8. Optimizer Active vs Sleeping(RCleaner/External) vs Excluded split.
    let active_cards: Vec<&OptimizerAppCard> = cards
        .iter()
        .filter(|c| c.status == rcleaner_core::OptimizerAppStatus::Active)
        .collect();
    let sleeping_rc: Vec<&OptimizerAppCard> = cards
        .iter()
        .filter(|c| {
            c.status == rcleaner_core::OptimizerAppStatus::Sleeping
                && c.sleeping_source == Some(rcleaner_core::SleepingSource::RCleaner)
        })
        .collect();
    let sleeping_ext: Vec<&OptimizerAppCard> = cards
        .iter()
        .filter(|c| {
            c.status == rcleaner_core::OptimizerAppStatus::Sleeping
                && c.sleeping_source == Some(rcleaner_core::SleepingSource::External)
        })
        .collect();
    let excluded_cards: Vec<&OptimizerAppCard> = cards
        .iter()
        .filter(|c| c.status == rcleaner_core::OptimizerAppStatus::Excluded)
        .collect();
    let active_top8: Vec<&str> = active_cards
        .iter()
        .take(8)
        .map(|c| c.display_name.as_str())
        .collect();
    let sleeping_top8: Vec<&str> = sleeping_ext
        .iter()
        .take(8)
        .map(|c| c.display_name.as_str())
        .collect();
    let mut seen_card_names = std::collections::HashSet::new();
    for c in &cards {
        assert_ne!(c.display_name, "软件", "dirty generic folder card detected");
        assert!(
            !c.display_name.eq_ignore_ascii_case("Startup"),
            "dirty Startup folder card detected"
        );
        assert!(
            !c.display_name.to_ascii_lowercase().starts_with("workfolders"),
            "unexpected WorkFolders task card: {}",
            c.display_name
        );
        assert!(
            !c.display_name.to_ascii_lowercase().starts_with("actioncenter"),
            "unexpected ActionCenter task card: {}",
            c.display_name
        );
        assert!(
            !c.display_name.to_ascii_lowercase().contains("softlanding"),
            "unexpected SoftLanding task card: {}",
            c.display_name
        );
        assert!(
            seen_card_names.insert(c.display_name.trim().to_ascii_lowercase()),
            "duplicate optimizer card display_name: {}",
            c.display_name
        );
        if c.status == rcleaner_core::OptimizerAppStatus::Sleeping {
            assert_eq!(
                c.impact_level,
                rcleaner_core::ImpactLevel::Low,
                "sleeping card {} must have Low impact_level",
                c.display_name
            );
        }
    }
    let manual_only_count = cards.iter().filter(|c| c.manual_only_services).count();
    println!(
        "PROBE_OPTIMIZER_SPLIT active={} sleeping_rcleaner={} sleeping_external={} excluded={} manual_only_services={} active_top8={:?} sleeping_top8={:?}",
        active_cards.len(),
        sleeping_rc.len(),
        sleeping_ext.len(),
        excluded_cards.len(),
        manual_only_count,
        active_top8,
        sleeping_top8
    );

    // 9. Read-only Health Check verification (deduplicated Chinese warnings & unified byte sum).
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let mut browser_profiles = Vec::new();
    if let Some(lad) = local_app_data {
        let chrome_ud = lad.join("Google").join("Chrome").join("User Data");
        if chrome_ud.is_dir() {
            browser_profiles.push((BrowserKind::Chrome, chrome_ud.join("Default")));
            browser_profiles.push((BrowserKind::Chrome, chrome_ud.join("Profile 1")));
        }
        let edge_ud = lad.join("Microsoft").join("Edge").join("User Data");
        if edge_ud.is_dir() {
            browser_profiles.push((BrowserKind::Edge, edge_ud.join("Default")));
        }
    }
    let hc_config = HealthCheckConfig {
        rules: engine.rules().to_vec(),
        browser_profiles,
        installed_app_hints: hints,
        process_sample_interval: Duration::from_millis(0),
        check_winget_updates: false,
        check_social_cache: true,
        check_ai_cache: true,
        check_search_db_bloat: true,
        check_old_drivers: true,
        ..HealthCheckConfig::default()
    };
    let hc_browsers =
        DefaultBrowserInspector::new(rcleaner_core::WindowsBrowserProcessInspector);
    let hc_sampler = rcleaner_core::WindowsProcessSampler;
    let hc_social = rcleaner_core::WindowsSocialDataLocator;
    let hc_pnp = rcleaner_core::SystemPnpUtilRunner;
    let hc_winget = rcleaner_core::SystemWinGetRunner;
    let hc_report = run_health_check_with_progress(
        &hc_config,
        &HealthCheckDeps {
            env: &SystemEnvProvider,
            browsers: &hc_browsers,
            startup: &WindowsStartupBackend,
            sampler: &hc_sampler,
            winget: &hc_winget,
            social_locator: Some(&hc_social),
            ai_options: None,
            pnputil: Some(&hc_pnp),
        },
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    let cleanable_sum: u64 = hc_report
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.category,
                HealthCategory::JunkCleanup
                    | HealthCategory::SocialCleanup
                    | HealthCategory::AiCacheCleanup
            )
        })
        .map(|i| i.reclaimable_bytes)
        .sum();
    let running_names: Vec<&str> = hc_report
        .running_browsers
        .iter()
        .map(|b| b.browser.display_name())
        .collect();
    let mut unique_ids = std::collections::HashSet::new();
    let mut duplicate_ids = Vec::new();
    for item in &hc_report.items {
        if !unique_ids.insert(item.id.as_str()) {
            duplicate_ids.push(item.id.clone());
        }
    }
    for rule in engine.rules() {
        assert!(
            !rule.name.contains("User Temporary Files")
                && !rule.name.contains("Windows Temporary Files"),
            "builtin rule name not localized: {}",
            rule.name
        );
    }
    let cleanable_items: Vec<&rcleaner_core::HealthCheckItem> = hc_report
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.category,
                HealthCategory::JunkCleanup
                    | HealthCategory::SocialCleanup
                    | HealthCategory::AiCacheCleanup
            )
        })
        .collect();
    for item in &cleanable_items {
        assert!(
            !item.impact_note.trim().is_empty(),
            "missing impact_note on {}",
            item.id
        );
        assert!(
            !item.breakdown.is_empty(),
            "missing breakdown on {}",
            item.id
        );
        assert!(item.breakdown.len() <= 12);
        for b in &item.breakdown {
            assert!(b.sample_paths.len() <= 5);
        }
    }
    println!(
        "PROBE_HEALTH_CHECK items={} cleanable_with_breakdown={} unique_ids_ok={} duplicate_ids={:?} warnings_count={} warnings={:?} total_bytes={} safe_bytes={} cleanable_sum={} running_browsers={:?}",
        hc_report.items.len(),
        cleanable_items.len(),
        duplicate_ids.is_empty(),
        duplicate_ids,
        hc_report.warnings.len(),
        hc_report.warnings,
        hc_report.total_reclaimable_bytes,
        hc_report.safe_reclaimable_bytes,
        cleanable_sum,
        running_names
    );
    assert!(duplicate_ids.is_empty(), "duplicate HealthCheckItem ids: {duplicate_ids:?}");
    assert_eq!(hc_report.total_reclaimable_bytes, cleanable_sum);
}

#[cfg(windows)]
#[test]
#[ignore = "100% read-only host probe for dynamic non-system NTFS volumes, 5-scope shell menus, and optimizer impact scoring"]
fn probe_real_windows_readonly_ntfs_shell_and_optimizer() {
    use rcleaner_core::{
        analyze_disk_with_tree, build_optimizer_app_cards, classify_shell_menu_scope,
        list_local_drives, sample_processes_once, ShellMenuScope, StartupBackend,
        UninstallBackend, WindowsProcessSampler, WindowsStartupBackend, WindowsUninstallBackend,
    };

    const GIB: u64 = 1024 * 1024 * 1024;
    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .trim_end_matches('\\')
        .to_ascii_uppercase();

    // 1. Dynamic non-system fixed NTFS volumes (> 10 GiB used) full cross-check probe.
    let drives = list_local_drives().unwrap();
    let mut drive_idx = 0usize;
    for drv in drives {
        let drv_key = drv.root_path.trim_end_matches('\\').to_ascii_uppercase();
        if !drv.is_fixed || !drv.is_ntfs || drv.used_bytes <= 10 * GIB || drv_key == sys_drive {
            continue;
        }
        drive_idx += 1;
        let opts = DiskScanOptions::for_root(PathBuf::from(&drv.root_path));
        let (rep, _tree) =
            analyze_disk_with_tree(&opts, &CancelToken::new(), &NoopProgressReporter).unwrap();
        let vol_used_gib = drv.used_bytes as f64 / GIB as f64;
        let scanned_gib = rep.total_bytes as f64 / GIB as f64;
        let coverage_pct = if drv.used_bytes > 0 {
            (rep.total_bytes as f64 / drv.used_bytes as f64) * 100.0
        } else {
            0.0
        };
        println!(
            "PROBE_NTFS_VOL drive_index={} engine={:?} elapsed_ms={} vol_used_gib={:.2} scanned_gib={:.2} coverage_pct={:.1} total_files={} fallback_reason={:?}",
            drive_idx,
            rep.engine,
            rep.elapsed_ms,
            vol_used_gib,
            scanned_gib,
            coverage_pct,
            rep.total_files,
            rep.fallback_reason
        );
    }

    // 2. Shell context menu 5-scope distribution (read-only).
    let startup_items = WindowsStartupBackend.enumerate_all().unwrap();
    let mut file_c = 0usize;
    let mut dir_c = 0usize;
    let mut dir_bg_c = 0usize;
    let mut drive_c = 0usize;
    let mut folder_c = 0usize;
    let mut other_c = 0usize;
    let mut shell_protected = 0usize;
    let mut shell_with_exe = 0usize;
    for item in startup_items
        .iter()
        .filter(|i| i.source == StartupSourceKind::ShellContextMenu)
    {
        match classify_shell_menu_scope(&item.location) {
            ShellMenuScope::File => file_c += 1,
            ShellMenuScope::Directory => dir_c += 1,
            ShellMenuScope::DirectoryBackground => dir_bg_c += 1,
            ShellMenuScope::Drive => drive_c += 1,
            ShellMenuScope::Folder => folder_c += 1,
            ShellMenuScope::Other => other_c += 1,
        }
        if item.protected {
            shell_protected += 1;
        }
        if item.executable_path.is_some() {
            shell_with_exe += 1;
        }
    }
    println!(
        "PROBE_SHELL_SCOPES file={} directory={} directory_background={} drive={} folder={} other={} protected={} with_executable_path={}",
        file_c, dir_c, dir_bg_c, drive_c, folder_c, other_c, shell_protected, shell_with_exe
    );
    assert_eq!(
        file_c + dir_c + dir_bg_c + drive_c + folder_c + other_c,
        0,
        "ShellContextMenu must no longer appear in WindowsStartupBackend::enumerate_all"
    );

    // 3. Optimizer impact distribution & top 3 sanitized reasons (no personal app names).
    let apps = WindowsUninstallBackend.enumerate_installed_apps().unwrap();
    let hints: Vec<InstalledAppHint> = apps
        .iter()
        .map(|a| InstalledAppHint {
            display_name: a.display_name.clone(),
            publisher: a.publisher.clone(),
            install_location: a.install_location.clone(),
        })
        .collect();
    let metrics =
        sample_processes_once(&WindowsProcessSampler, Duration::from_millis(250)).unwrap_or_default();
    let cards = build_optimizer_app_cards(&startup_items, &hints, &metrics, &[], &[]);
    let mut high_c = 0usize;
    let mut med_c = 0usize;
    let mut low_c = 0usize;
    for card in &cards {
        assert!(card.impact_score <= 100);
        assert!(!card.impact_reasons.is_empty());
        match card.impact_level {
            rcleaner_core::ImpactLevel::High => high_c += 1,
            rcleaner_core::ImpactLevel::Medium => med_c += 1,
            rcleaner_core::ImpactLevel::Low => low_c += 1,
        }
    }
    println!(
        "PROBE_OPTIMIZER_IMPACT total={} high={} medium={} low={}",
        cards.len(),
        high_c,
        med_c,
        low_c
    );
    for (idx, card) in cards.iter().take(3).enumerate() {
        println!(
            "PROBE_OPTIMIZER_TOP index={} level={:?} score={} status={:?} reasons={:?}",
            idx + 1,
            card.impact_level,
            card.impact_score,
            card.status,
            card.impact_reasons
        );
    }
}

#[cfg(windows)]
#[test]
#[ignore = "100% read-only host probe for context_menu engine, backup storage, Windows.db stale .bak, and DiskFallbackKind"]
fn probe_real_windows_readonly_context_menu_backup_and_disk_fallback() {
    use std::collections::HashSet;
    use rcleaner_core::{
        inspect_backup_storage, inspect_windows_search_db, resolve_current_app_paths,
        ContextMenuBackend, ContextMenuScope, DiskFallbackKind, SystemEnvProvider,
        WindowsContextMenuBackend,
    };

    // 1. Classic 7-scope + ShellNew + Blocked + Win11 style (strictly read-only).
    let inv = WindowsContextMenuBackend.list_inventory().unwrap();
    let mut seen_ids = HashSet::new();
    for item in &inv.classic_items {
        assert!(
            seen_ids.insert(item.id.as_str()),
            "duplicate classic logical ID detected: {}",
            item.id
        );
    }

    let mut scope_counts = [0usize; 7];
    let mut third_party_count = 0usize;
    let mut protected_count = 0usize;
    let mut globally_blocked_count = 0usize;
    for item in &inv.classic_items {
        match item.scope {
            ContextMenuScope::File => scope_counts[0] += 1,
            ContextMenuScope::Directory => scope_counts[1] += 1,
            ContextMenuScope::Folder => scope_counts[2] += 1,
            ContextMenuScope::DirectoryBackground => scope_counts[3] += 1,
            ContextMenuScope::DesktopBackground => scope_counts[4] += 1,
            ContextMenuScope::Drive => scope_counts[5] += 1,
            ContextMenuScope::AllFilesystemObjects => scope_counts[6] += 1,
        }
        if item.protected {
            protected_count += 1;
        } else {
            third_party_count += 1;
        }
        if item.global_block_state != rcleaner_core::GlobalBlockState::None {
            globally_blocked_count += 1;
        }

        let key_low = item.key_name.to_ascii_lowercase();
        let disp_low = item.display_name.to_ascii_lowercase();
        let is_target_builtin = key_low == "pintohomefile"
            || key_low == "removeproperties"
            || key_low == "updateencryptionsettingswork"
            || disp_low.contains("shellfolder for cd burning")
            || item.clsid.as_deref().is_some_and(|c| {
                c.eq_ignore_ascii_case("{fbeb8a05-beee-4442-804e-409d6c4515e9}")
                    || c.eq_ignore_ascii_case("{b455f46e-e4af-4035-b0a4-cf18d2f6f28e}")
                    || c.eq_ignore_ascii_case("{09a28848-0e97-4cef-b950-cea037161155}")
            });
        if is_target_builtin {
            assert!(
                item.protected,
                "system built-in context menu item MUST be protected=true: id={} key={} display={} clsid={:?} exe={:?}",
                item.id, item.key_name, item.display_name, item.clsid, item.executable_path
            );
            println!(
                "PROBE_CTX_BUILTIN_OK id={} protected={} display={}",
                item.id, item.protected, item.display_name
            );
        }
    }

    println!(
        "PROBE_CTX_SUMMARY classic_total={} unique_ids={} third_party={} protected={} global_blocked_hits={} blocked_registry_entries={} shell_new={} win11_or_later={} win11_classic_enabled={}",
        inv.classic_items.len(),
        seen_ids.len(),
        third_party_count,
        protected_count,
        globally_blocked_count,
        inv.blocked_clsids.len(),
        inv.shell_new_items.len(),
        inv.win11_classic_status.is_win11_or_later,
        inv.win11_classic_status.classic_enabled
    );
    println!(
        "PROBE_CTX_SCOPES file={} directory={} folder={} directory_background={} desktop_background={} drive={} all_filesystem_objects={}",
        scope_counts[0],
        scope_counts[1],
        scope_counts[2],
        scope_counts[3],
        scope_counts[4],
        scope_counts[5],
        scope_counts[6]
    );
    for (idx, item) in inv
        .classic_items
        .iter()
        .filter(|i| !i.protected)
        .take(6)
        .enumerate()
    {
        println!(
            "PROBE_CTX_THIRD_PARTY idx={} scope={:?} kind={:?} hive_scope={:?} enabled={} block_state={:?} key={} display={} icon={:?} icon_idx={:?}",
            idx + 1,
            item.scope,
            item.entry_kind,
            item.hive_scope,
            item.enabled,
            item.global_block_state,
            item.key_name,
            item.display_name,
            item.icon_path,
            item.icon_index
        );
    }
    for item in inv.classic_items.iter().filter(|i| {
        let kl = i.key_name.to_ascii_lowercase();
        let dl = i.display_name.to_ascii_lowercase();
        kl.contains("bdz") || kl.contains("baidu") || dl.contains("bandizip") || dl.contains("百度")
    }) {
        println!(
            "PROBE_CTX_HIGHLIGHT scope={:?} kind={:?} key={} display={} icon={:?} icon_idx={:?} protected={}",
            item.scope,
            item.entry_kind,
            item.key_name,
            item.display_name,
            item.icon_path,
            item.icon_index,
            item.protected
        );
    }
    let shell_new_exts: Vec<String> = inv
        .shell_new_items
        .iter()
        .map(|s| format!("{}({})[{}]", s.extension, s.display_name, s.trigger_kind))
        .collect();
    println!(
        "PROBE_SHELL_NEW_EXTS count={} items={}",
        inv.shell_new_items.len(),
        shell_new_exts.join(", ")
    );

    // 2. Backup storage & Windows.db stale `.bak` counts (read-only).
    if let Ok(app_paths) = resolve_current_app_paths() {
        let backup_summary = inspect_backup_storage(&app_paths, &SystemEnvProvider);
        println!(
            "PROBE_BACKUP_STORAGE total_files={} total_bytes={} reg_files={} reg_bytes={} drv_files={} drv_bytes={} search_bak_files={} search_bak_bytes={}",
            backup_summary.total_files,
            backup_summary.total_bytes,
            backup_summary.reg_backups.file_count,
            backup_summary.reg_backups.total_bytes,
            backup_summary.driver_backups.file_count,
            backup_summary.driver_backups.total_bytes,
            backup_summary.search_db_backups.file_count,
            backup_summary.search_db_backups.total_bytes
        );
    }
    let sdb =
        inspect_windows_search_db(&SystemEnvProvider, DEFAULT_SEARCH_DB_BLOAT_THRESHOLD_BYTES);
    println!(
        "PROBE_SEARCH_DB_V2 access_status={:?} size_bytes={} stale_backup_count={} stale_backup_bytes={}",
        sdb.access_status, sdb.size_bytes, sdb.stale_backup_count, sdb.stale_backup_bytes
    );

    // 3. Structured DiskFallbackKind probe on C:\ (bounded) and a temp subdirectory.
    let c_rep = analyze_disk_with_progress(
        &DiskScanOptions {
            root: PathBuf::from(r"C:\"),
            prefer_mft: true,
            top_dirs: 3,
            top_files: 3,
            snapshot_depth: 1,
            max_depth: Some(1),
            max_entries: Some(500),
        },
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    println!(
        "PROBE_DISK_FALLBACK target=C:\\ engine={:?} fallback_kind={:?}",
        c_rep.engine, c_rep.fallback_kind
    );
    let sub_dir = tempfile::tempdir().unwrap();
    let sub_rep = analyze_disk_with_progress(
        &DiskScanOptions {
            root: sub_dir.path().to_path_buf(),
            prefer_mft: true,
            top_dirs: 3,
            top_files: 3,
            snapshot_depth: 1,
            max_depth: Some(1),
            max_entries: Some(50),
        },
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    println!(
        "PROBE_DISK_FALLBACK target=temp_subdir engine={:?} fallback_kind={:?}",
        sub_rep.engine, sub_rep.fallback_kind
    );
    assert_eq!(sub_rep.fallback_kind, Some(DiskFallbackKind::Subdirectory));
}

#[cfg(windows)]
#[test]
#[ignore = "100% read-only host probe for v1.0.0 recycle bin, update guard, expanded rules, social/AI hits, and WinGet PE reconciliation"]
fn probe_real_windows_readonly_v101_core_signals() {
    use rcleaner_core::{
        inspect_recycle_bin, is_windows_update_active, list_available_upgrades_cancellable,
        reconcile_winget_upgrade_versions, scan_ai_caches, SystemEnvProvider, SystemWinGetRunner,
        UninstallBackend, WindowsSocialDataLocator, WindowsUninstallBackend,
    };

    // 1. Read-only Recycle Bin stats (NEVER invokes `empty_recycle_bin`).
    let rb = inspect_recycle_bin().unwrap();
    println!(
        "PROBE_RECYCLE_BIN drives={} total_items={} total_bytes={}",
        rb.drives.len(),
        rb.total_items,
        rb.total_bytes
    );

    // 2. Read-only Windows Update activity guard status.
    let wu_active = is_windows_update_active();
    println!("PROBE_WIN_UPDATE_ACTIVE active={wu_active}");

    // 3. Read-only scan of all default enabled v1.0.0 rules vs legacy 14-rule subset.
    let engine = RuleEngine::load_default().unwrap();
    let enabled_rules = engine.enabled_rules().len();
    let summary = scan_rules_with_progress(
        engine.rules(),
        false,
        &SystemEnvProvider,
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    const LEGACY_IDS: &[&str] = &[
        "system.user_temp",
        "system.windows_temp",
        "system.cbs_logs",
        "system.wer_reports",
        "system.minidumps",
        "system.user_crash_dumps",
        "browser.chrome_cache",
        "browser.edge_cache",
        "browser.firefox_cache",
        "ai.huggingface_cache",
        "ai.pip_cache",
        "ai.uv_cache",
        "ai.ollama_tmp",
        "ai.torch_cache",
    ];
    let hit_rules = summary
        .reports
        .iter()
        .filter(|r| !r.matched_files.is_empty())
        .count();
    let legacy_subset_bytes: u64 = summary
        .reports
        .iter()
        .filter(|r| LEGACY_IDS.contains(&r.rule_id.as_str()))
        .map(|r| r.total_bytes)
        .sum();
    println!(
        "PROBE_V101_RULES total_rules={} enabled_rules={} hit_rules={} total_files={} total_bytes={} legacy_subset_bytes={}",
        engine.rules().len(),
        enabled_rules,
        hit_rules,
        summary.total_files,
        summary.total_bytes,
        legacy_subset_bytes
    );

    // 4. Read-only social & AI storage hits (no user paths or personal names printed).
    let social_rep = scan_social_data(
        &WindowsSocialDataLocator,
        &SystemEnvProvider,
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    let ai_rep = scan_ai_caches(
        &SystemEnvProvider,
        &AiStorageScanOptions::default(),
        &CancelToken::new(),
        &NoopProgressReporter,
    )
    .unwrap();
    println!(
        "PROBE_V101_SOCIAL_AI social_cleanable_files={} social_cleanable_bytes={} social_locked_bytes={} ai_files={} ai_bytes={}",
        social_rep.cleanable_files.len(),
        social_rep.total_cleanable_bytes,
        social_rep.total_locked_bytes,
        ai_rep.entries.len(),
        ai_rep.total_bytes
    );

    // 5. Read-only WinGet upgrade listing + PE FileVersion reconciliation.
    match list_available_upgrades_cancellable(&SystemWinGetRunner, &CancelToken::new()) {
        Ok(mut wg_report) => {
            let before = wg_report.items.len();
            let apps = WindowsUninstallBackend
                .enumerate_installed_apps()
                .unwrap_or_default();
            reconcile_winget_upgrade_versions(&mut wg_report, &apps);
            let mismatch_noted = wg_report
                .items
                .iter()
                .filter(|i| i.detected_real_version.is_some())
                .count();
            println!(
                "PROBE_V101_WINGET_RECONCILE status=ok before={} after={} suppressed={} mismatch_noted={}",
                before,
                wg_report.items.len(),
                wg_report.suppressed_up_to_date_count,
                mismatch_noted
            );
        }
        Err(err) => {
            println!(
                "PROBE_V101_WINGET_RECONCILE status=unavailable code={}",
                err.code()
            );
        }
    }
}

#[cfg(windows)]
#[test]
#[ignore = "100% read-only host probe for v1.0.0 wave 2 disk health, hibernation, legacy Windows dirs, and driver sizes"]
fn probe_real_windows_readonly_v101_wave2_core_signals() {
    use rcleaner_core::{
        inspect_disks_health, inspect_hibernation_status, inspect_legacy_windows_installations,
        SystemPnpUtilRunner,
    };

    // 1. Physical disk health (100% read-only IOCTLs).
    let health = inspect_disks_health().unwrap();
    println!(
        "PROBE_WAVE2_DISK_HEALTH count={} elevated_required_any={}",
        health.disks.len(),
        health.elevated_required_any
    );
    for d in &health.disks {
        println!(
            "PROBE_WAVE2_DISK idx={} disk_uid={} model=\"{}\" bus={:?} capacity_bytes={} letters={:?} telemetry={:?} level={:?} health_pct={:?} temp_c={:?} read_bytes={:?} written_bytes={:?} poh={:?} smart_rows={} has_nvme_ext={} note={:?}",
            d.disk_index,
            d.disk_uid,
            d.model,
            d.bus_type,
            d.capacity_bytes,
            d.drive_letters,
            d.telemetry_status,
            d.health_level,
            d.health_percent,
            d.temperature_celsius,
            d.total_bytes_read,
            d.total_bytes_written,
            d.power_on_hours,
            d.smart_attributes.len(),
            d.nvme_extended.is_some(),
            d.telemetry_note
        );
    }

    // 2. Hibernation status (100% read-only registry + FindFirstFileW).
    let hiber = inspect_hibernation_status().unwrap();
    println!(
        "PROBE_WAVE2_HIBER enabled={} exists={} path={} bytes={} percent={:?}",
        hiber.enabled,
        hiber.hiberfil_exists,
        hiber.hiberfil_path,
        hiber.hiberfil_bytes,
        hiber.hiber_type_percent
    );

    // 3. Legacy Windows installations (100% read-only scan).
    let legacy = inspect_legacy_windows_installations(&CancelToken::new()).unwrap();
    println!(
        "PROBE_WAVE2_LEGACY drive={} entries={} total_bytes={}",
        legacy.system_drive,
        legacy.entries.len(),
        legacy.total_bytes
    );
    for e in &legacy.entries {
        println!(
            "PROBE_WAVE2_LEGACY_ENTRY name={} files={} bytes={}",
            e.name, e.file_count, e.total_bytes
        );
    }

    // 4. Old driver estimated sizes (100% read-only pnputil + DriverStore scan).
    let drv = analyze_old_drivers(&SystemPnpUtilRunner, Path::new("unused_backup")).unwrap();
    let matched_count = drv
        .all_drivers
        .iter()
        .filter(|d| d.driver_store_dir.is_some())
        .count();
    let total_est_all: u64 = drv
        .all_drivers
        .iter()
        .fold(0u64, |acc, d| acc.saturating_add(d.estimated_bytes));
    let total_est_old: u64 = drv
        .old_candidates
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.package.estimated_bytes));
    println!(
        "PROBE_WAVE2_DRIVERS total={} matched={} old_candidates={} total_est_all_bytes={} total_est_old_bytes={}",
        drv.total_drivers,
        matched_count,
        drv.old_candidates.len(),
        total_est_all,
        total_est_old
    );
}
