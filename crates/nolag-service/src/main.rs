#[cfg(windows)]
fn main() {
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
