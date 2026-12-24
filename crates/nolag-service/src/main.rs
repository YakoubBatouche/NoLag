#[cfg(windows)]
fn main() {
    // Windows Installer invokes these elevated helper modes from the MSI Binary
    // table before replacing or removing the installed service/driver files.
    let mut helper_args = std::env::args_os().skip(1);
    match helper_args.next() {
        Some(command) if command == std::ffi::OsStr::new("--release-driver") => {
            let Some(install_dir) = helper_args.next() else {
                eprintln!("--release-driver requires the previous NoLag installation directory.");
                std::process::exit(2);
            };
            if helper_args.next().is_some() {
                eprintln!("--release-driver accepts exactly one installation directory.");
                std::process::exit(2);
            }
            if let Err(error) = nolag_service::windows_service::release_driver(std::path::Path::new(&install_dir)) {
                eprintln!("NoLag could not release its Windows driver safely: {error}");
                std::process::exit(1);
            }
            println!("NoLag service process and owned WinDivert driver were released.");
            return;
        }
        Some(command) if command == std::ffi::OsStr::new("--start-service") => {
            if helper_args.next().is_some() {
                eprintln!("--start-service does not accept arguments.");
                std::process::exit(2);
            }
            if let Err(error) = nolag_service::windows_service::start_service_for_rollback() {
                eprintln!("NoLag rollback could not restart its Windows service: {error}");
                std::process::exit(1);
            }
            println!("NoLag service rollback start completed.");
            return;
        }
        Some(command) if command == std::ffi::OsStr::new("--purge-config") => {
            let Some(install_dir) = helper_args.next() else {
                eprintln!("--purge-config requires the NoLag installation directory.");
                std::process::exit(2);
            };
            if helper_args.next().is_some() {
                eprintln!("--purge-config accepts exactly one installation directory.");
                std::process::exit(2);
            }
            if let Err(error) = nolag_service::windows_service::purge_machine_config(std::path::Path::new(&install_dir)) {
                eprintln!("NoLag could not remove its machine configuration: {error}");
                std::process::exit(1);
            }
            println!("NoLag-owned machine configuration and driver service removed.");
            return;
        }
        _ => {}
    }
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
