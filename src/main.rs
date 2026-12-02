#[cfg(target_os = "macos")]
mod app;
#[cfg(target_os = "macos")]
mod ask;
#[cfg(target_os = "macos")]
mod audit;
#[cfg(target_os = "macos")]
mod brokers;
#[cfg(target_os = "macos")]
mod config;
#[cfg(target_os = "macos")]
mod control;
#[cfg(target_os = "macos")]
mod denials;
#[cfg(target_os = "macos")]
mod doctor;
#[cfg(target_os = "macos")]
mod glob;
#[cfg(target_os = "macos")]
mod hex;
#[cfg(target_os = "macos")]
mod inspect;
#[cfg(target_os = "macos")]
mod node;
#[cfg(target_os = "macos")]
mod package_cache;
#[cfg(target_os = "macos")]
mod permissions;
#[cfg(target_os = "macos")]
mod policy;
#[cfg(target_os = "macos")]
mod process;
#[cfg(target_os = "macos")]
mod registry;
#[cfg(target_os = "macos")]
mod requests;
#[cfg(target_os = "macos")]
mod shell;
#[cfg(target_os = "macos")]
mod trial;

use std::process::ExitCode;

#[cfg(target_os = "macos")]
fn main() -> ExitCode {
    match app::run() {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            eprintln!("wicket: {error:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> ExitCode {
    eprintln!("wicket requires macOS with /usr/bin/sandbox-exec");
    ExitCode::from(2)
}
