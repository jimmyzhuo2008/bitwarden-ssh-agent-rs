#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::{Arc, mpsc};

use bw_ssh_agent_backend::{daemon, mcp};
use bw_ssh_agent_frontend::tray::event_loop::{TrayNotifier, run_headless_tray_loop};
use bw_ssh_agent_frontend::tray::host::DesktopUiHost;
use bw_ssh_agent_frontend::ui;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum UiMode {
    Main,
    Approve,
}

#[derive(Debug, Subcommand)]
enum CliCommand {
    #[command(about = "Run the read-only MCP (Model Context Protocol) server over stdio")]
    Mcp,
}

#[derive(Debug, Parser)]
#[command(
    name = "bw-ssh-agent",
    version,
    about = "Lightweight cross-platform Bitwarden SSH Agent desktop client"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<CliCommand>,

    #[arg(
        long,
        help = "Run the read-only MCP (Model Context Protocol) server over stdio"
    )]
    mcp: bool,

    #[arg(
        long,
        value_enum,
        help = "Run an on-demand egui UI subprocess instead of the resident tray/sync daemon"
    )]
    ui: Option<UiMode>,

    #[arg(long, help = "Pending approval request ID (used with --ui approve)")]
    request_id: Option<String>,

    #[arg(long, help = "Open the control panel window right after starting the daemon")]
    open: bool,
}

fn run_desktop_daemon(open_main_on_start: bool) -> Result<(), String> {
    let (tx, rx) = mpsc::channel();
    let notifier = TrayNotifier::new(tx);
    let ui_host = Arc::new(DesktopUiHost::new(notifier.clone()));

    daemon::run(open_main_on_start, ui_host, move |control| {
        run_headless_tray_loop(control, &notifier, rx)
    })
}

fn main() {
    let cli = Cli::parse();

    let result = if matches!(cli.command, Some(CliCommand::Mcp)) || cli.mcp {
        mcp::run_stdio()
    } else {
        match cli.ui {
            None => run_desktop_daemon(cli.open),
            Some(UiMode::Main) => ui::main_window::run(),
            Some(UiMode::Approve) => match cli.request_id {
                Some(id) => ui::approve_popup::run(id),
                None => Err("--request-id is required when using --ui approve".to_string()),
            },
        }
    };

    if let Err(err) = result {
        eprintln!("bw-ssh-agent error: {err}");
        std::process::exit(1);
    }
}
