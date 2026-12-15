use std::process::ExitCode;

#[cfg(target_os = "macos")]
fn main() -> ExitCode {
    wicket::command_line()
}

#[cfg(not(target_os = "macos"))]
fn main() -> ExitCode {
    eprintln!("wicket requires macOS with /usr/bin/sandbox-exec");
    ExitCode::from(2)
}
