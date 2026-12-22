//! Warnings printed to stderr

use colored::Colorize;
use std::fmt::Display;
use std::sync::Once;

/// Prints `message` to stderr after a yellow `warning:` prefix.
pub(crate) fn warn(message: impl Display) {
    eprintln!("{} {message}", "warning:".yellow());
}

/// Prints a warning only the first time `once` fires in this process.
pub(crate) fn warn_once(once: &'static Once, message: impl FnOnce() -> String) {
    once.call_once(|| warn(message()));
}
