#[cfg(windows)]
fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--check-league-profile")) {
        if !nolag_service::league_profile::check(std::io::stdin().lock()) {
            eprintln!("League profile absent, untrusted, stale or out of scope.");
            std::process::exit(1);
        }
        println!("League profile verified. No network changes.");
        return;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--check-private-manifest")) {
        if !nolag_service::wireguard_trial::windows::host::provision::check_manifest(std::io::stdin().lock()) {
            eprintln!("Trial manifest, expiration or tool verification failed.");
            std::process::exit(1);
        }
        println!("Private trial manifest verified.");
        return;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--check-private-trial")) {
        use nolag_service::wireguard_trial::windows::host::{monitor, provision};
        if !monitor::stopped_network_read() {
            eprintln!("Private trial baseline unavailable or changed.");
            std::process::exit(1);
        }
        println!("Stable Windows baseline. Approved trial build: {}", provision::approved_build());
        return;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--check-local-pair")) {
        if let Err(error) = nolag_service::windows_service::check_pair_stdin() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(error) = nolag_service::windows_service::run_dispatcher() {
        eprintln!("NoLag service could not start: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("NoLag service is a Windows-only component.");
    std::process::exit(2);
}
