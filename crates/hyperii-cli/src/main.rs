#![forbid(unsafe_code)]
//! # `hyperii` — Unified Developer CLI Toolchain (Chapter 11.3)

pub mod cli;
pub mod commands;

fn main() {
    cli::run_cli();
}
