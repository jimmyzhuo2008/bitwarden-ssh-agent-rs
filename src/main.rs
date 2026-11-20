#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agent;
mod bitwarden;
mod config;
mod core;
mod daemon;
mod i18n;
mod ipc;
mod ui;

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum UiMode {
    Main,
    Approve,
}

#[derive(Debug, Parser)]
#[command(
    name = "bw-ssh-agent",
    version,
    about = "Lightweight cross-platform Bitwarden SSH Agent desktop client"
)]
struct Cli {
    /// Run an on-demand egui UI subprocess instead of the resident tray/sync daemon
    #[arg(long, value_enum)]
    ui: Option<UiMode>,

    /// Pending approval request ID (used with --ui approve)
    #[arg(long)]
    request_id: Option<String>,

    /// Open the control panel window right after starting the daemon
    #[arg(long)]
    open: bool,
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.ui {
        None => daemon::run(cli.open),
        Some(UiMode::Main) => ui::main_window::run(),
        Some(UiMode::Approve) => match cli.request_id {
            Some(id) => ui::approve_popup::run(id),
            None => Err("--request-id is required when using --ui approve".to_string()),
        },
    };

    if let Err(err) = result {
        eprintln!("bw-ssh-agent error: {err}");
        std::process::exit(1);
    }
}
