//! Wicket runs development tools inside a macOS Seatbelt sandbox: the
//! project is writable, the rest of the account is out of reach, and the
//! network is what a profile names.
//!
//! The `wicket` command is a thin layer over this library. A program that
//! starts commands of its own, such as a coding agent's harness, can do the
//! same through [`Sandbox`], and decide while they run which hosts and
//! requests go through, with a [`Decide`] of its own.
#![cfg(target_os = "macos")]

mod app;
mod ask;
mod audit;
mod brokers;
mod config;
mod control;
mod denials;
mod doctor;
mod glob;
mod hex;
mod inspect;
mod learn;
mod node;
mod options;
mod package_cache;
mod permissions;
mod policy;
mod policy_admin;
mod process;
mod registry;
mod requests;
mod sandbox;
mod shell;
mod trial;

pub use sandbox::{Running, Sandbox};
pub use wicket_egress::{Allowance, Decide, Event, Question, Verdict};

/// The `wicket` command line, as `src/main.rs` runs it.
pub fn command_line() -> std::process::ExitCode {
    match app::run() {
        Ok(status) => std::process::ExitCode::from(status),
        Err(error) => {
            eprintln!("wicket: {error:#}");
            std::process::ExitCode::from(2)
        }
    }
}
