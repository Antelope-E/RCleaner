#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::var_os("RAYON_NUM_THREADS").is_none() {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let jobs = (cores / 2).clamp(2, 8);
        std::env::set_var("RAYON_NUM_THREADS", jobs.to_string());
    }

    let cli_args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let is_handoff = cli_args.iter().any(|arg| {
        arg == rcleaner_desktop_lib::skip_uac::SKIP_UAC_LAUNCH_ARG
            || arg == rcleaner_desktop_lib::single_instance::HANDOFF_LAUNCH_ARG
    }) || rcleaner_desktop_lib::privilege::parse_pending_action_from_args(cli_args.iter())
        .is_some();

    if rcleaner_desktop_lib::single_instance::acquire_single_instance(is_handoff)
        == rcleaner_desktop_lib::single_instance::AcquireOutcome::AlreadyRunning
    {
        let _ = rcleaner_desktop_lib::single_instance::notify_existing_instance();
        return;
    }

    if rcleaner_desktop_lib::skip_uac::try_bootstrap_via_skip_uac() {
        return;
    }
    rcleaner_desktop_lib::run();
    rcleaner_desktop_lib::single_instance::release_for_handoff();
}
