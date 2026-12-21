#[cfg(windows)]
fn main() {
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
