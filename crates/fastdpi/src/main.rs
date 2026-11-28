//! fastdpi command-line entry point.

mod cli;
mod ipc;

use clap::Parser;

fn main() -> std::process::ExitCode {
    let cli = cli::Cli::parse();
    let _ = cli;
    todo!("fastdpi: main")
}
