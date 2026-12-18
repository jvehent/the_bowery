//! Standalone DMZ QUIC dead-drop binary (`bowery-dropbox`).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bowery_dropbox::Dropbox;
use bowery_dropbox::config::DropboxConfig;
use clap::Parser;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "bowery-dropbox",
    about = "Zero-knowledge DMZ QUIC dead-drop broker for untrusted Bowery edge agents"
)]
struct Cli {
    /// Path to `dropbox.toml`. Uses built-in defaults if omitted and missing.
    #[arg(long, default_value = "/etc/bowery/dropbox.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    if let Err(e) = run(&cli).await {
        eprintln!("bowery-dropbox error: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run(cli: &Cli) -> Result<()> {
    let cfg = if cli.config.exists() {
        DropboxConfig::load(&cli.config)?
    } else {
        DropboxConfig::default()
    };
    let dropbox = Dropbox::start(&cfg)?;
    info!(
        addr = %dropbox.local_addr(),
        fingerprint = %dropbox.fingerprint(),
        pubkey_b64 = %BASE64.encode(dropbox.verifying_key().as_bytes()),
        "dropbox ready"
    );

    tokio::signal::ctrl_c().await?;
    info!("shutting down bowery-dropbox");
    dropbox.shutdown().await;
    Ok(())
}
