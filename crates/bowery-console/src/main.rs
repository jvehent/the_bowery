//! `bowery-console` — interactive ncurses operator workspace for
//! The Bowery, modeled after Mozilla's mig-console. Wraps the
//! library exports of `bowery-cli` so every operation the CLI can
//! do is also available inside the console — but driven through
//! ratatui panes, hotkeys, and a `:command` palette.
//!
//! Phases (see DESIGN, console section):
//!   C-2 (this slice): skeleton, status bar, Query pane, palette.
//!   C-3 → C-5: Alerts / Audit / Peers / Doctor / Map.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

mod app;
mod browse;
mod input;
mod palette;
mod panes;
mod theme;

use app::{App, AppArgs};

/// CLI flags the console accepts at launch. Most are agent-targeting
/// — same as `bowery exec sql` — and act as the initial relay.
/// Operators can switch relays at runtime via `:connect`.
/// Crate version plus build commit; `-dirty` means uncommitted changes.
const CONSOLE_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "+", env!("BOWERY_GIT_COMMIT"));

#[derive(Parser, Debug)]
#[command(version = CONSOLE_VERSION, about = "The Bowery interactive operator console", long_about = None)]
struct Args {
    /// Path to the operator identity key.
    #[arg(long, default_value = "~/.bowery/operator.key")]
    operator_key: PathBuf,

    /// `host:port` of the relay agent to dial first.
    #[arg(long)]
    agent_addr: String,

    /// Hex fingerprint of the relay agent.
    #[arg(long)]
    agent_fp: String,

    /// Base64-encoded ML-DSA-65 verifying key of the relay agent.
    #[arg(long)]
    agent_pubkey_b64: String,

    /// Per-query default timeout. The agent enforces its own
    /// stricter cap.
    /// Mesh cluster id, needed to sign an alert silence. Must match the
    /// agents' `[mesh] cluster_id` — a staging silence must not be able
    /// to quiet production.
    #[arg(long)]
    cluster_id: Option<String>,

    #[arg(long, value_parser = humantime::parse_duration, default_value = "10s")]
    timeout: Duration,

    /// Path to a chat GGUF for the Chat pane (Qwen3.5-4B by default;
    /// Gemma 4 and standard `ChatML` models are also supported). When set
    /// (and the console is built with `--features llm-llama-cpp`), the
    /// Chat pane loads this model instead of falling back to the mock
    /// backend. Default: `~/.bowery/models/qwen3.5-4b-q4_k_m.gguf`
    /// — fetch with `bowery model fetch qwen3.5-4b-q4_k_m`.
    #[arg(long)]
    chat_model: Option<PathBuf>,

    /// Context length for the chat model. 8K is plenty for SQL-grounded
    /// chat and keeps RAM usage bounded.
    #[arg(long, default_value_t = 8192)]
    chat_n_ctx: u32,

    /// GPU layers to offload for the chat model (`0` = pure CPU).
    /// Defaults to `999` (all layers) when compiled with `llm-vulkan`,
    /// `llm-cuda`, or `llm-metal`, and `0` on CPU-only builds.
    #[arg(long, alias = "n-gpu-layers", default_value_t = bowery_llm::default_n_gpu_layers())]
    chat_gpu_layers: u32,

    /// CPU threads for the chat model (`0` = auto-scale to host cores).
    #[arg(long, default_value_t = 0)]
    chat_threads: i32,

    /// Start the Query and Chat panes in fleet fan-out mode (adds
    /// `_agent_name` and runs SQL across the relay and all peers).
    #[arg(long, default_value_t = false)]
    fanout: bool,
}

fn main() -> Result<()> {
    bowery_cli::install_external_pq_provider();
    let args = Args::parse();
    let operator_key = expand_tilde(&args.operator_key);
    let agent_addr = args
        .agent_addr
        .parse()
        .with_context(|| format!("parsing --agent-addr {:?}", args.agent_addr))?;
    let chat_model = args
        .chat_model
        .map(|p| expand_tilde(&p))
        .or_else(default_chat_model_path);
    let chat_n_ctx = args.chat_n_ctx;
    let chat_gpu_layers = args.chat_gpu_layers;
    let chat_threads = args.chat_threads;
    let fanout = args.fanout;
    let timeout = args.timeout;
    let agent_fp = args.agent_fp;
    let agent_pubkey_b64 = args.agent_pubkey_b64;
    let cluster_id = args.cluster_id;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;

    // Build the chat backend before we enter the alt screen so any
    // model-load failure prints cleanly.
    let chat_backend = runtime.block_on(build_chat_backend(
        chat_model,
        chat_n_ctx,
        chat_gpu_layers,
        chat_threads,
    ));

    let app_args = AppArgs {
        operator_key,
        agent_addr,
        agent_fp,
        agent_pubkey_b64,
        default_timeout: timeout,
        cluster_id,
        chat_backend,
        fanout,
    };

    // Park stderr in a log file before taking the alternate screen.
    // Anything that writes to the terminal behind ratatui's back tears
    // the layout apart, and we don't control every writer: llama.cpp and
    // ggml log to stderr from C (the chat backend voids those, but its
    // backend init can emit before the callback is installed), and any
    // dependency can print on a panic path. Redirecting keeps the screen
    // intact without throwing the output away.
    let stderr_log = redirect_stderr_to_log();

    enable_raw_mode().context("enable raw mode")?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste).context("enter alt screen")?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).context("construct terminal")?;

    let result = runtime.block_on(async move {
        let mut app = App::new(app_args);
        app.run(&mut terminal).await
    });

    disable_raw_mode().ok();
    let mut stdout = io::stdout();
    execute!(stdout, DisableBracketedPaste, LeaveAlternateScreen).ok();

    // Tell the operator where the noise went, but only if something
    // actually wrote there — otherwise it's just clutter on every exit.
    if let Some(path) = stderr_log
        && std::fs::metadata(&path).is_ok_and(|m| m.len() > 0)
    {
        eprintln!("(console stderr was logged to {})", path.display());
    }

    result
}

/// Point fd 2 at `~/.bowery/console.log` for the lifetime of the TUI.
///
/// Returns the path when the redirect happened. Skipped when stderr
/// isn't a terminal — if the operator already piped stderr somewhere
/// (`2>err.txt`, a systemd unit, CI) that's a deliberate choice and
/// there's no screen to protect.
///
/// The workspace denies `unsafe_code`; this is the only place the
/// console needs it, and it's two libc calls (`isatty`, `dup2`) that
/// have no safe equivalent in std. Scoped to this function rather than
/// exempting the whole crate.
fn redirect_stderr_to_log() -> Option<PathBuf> {
    let dir = bowery_platform::bowery_user_dir()?;
    let path = dir.join("console.log");
    bowery_platform::redirect_tty_stderr_to_file(&path)
}

fn default_chat_model_path() -> Option<PathBuf> {
    bowery_platform::bowery_user_dir().map(|dir| dir.join("models").join("qwen3.5-4b-q4_k_m.gguf"))
}

#[cfg(feature = "llm-llama-cpp")]
async fn build_chat_backend(
    model_path: Option<PathBuf>,
    n_ctx: u32,
    n_gpu_layers: u32,
    n_threads: i32,
) -> std::sync::Arc<dyn bowery_llm::Chat> {
    use bowery_llm::{Chat, LlamaCppChat, LlamaCppChatConfig, MockChat};
    use std::io::Write as _;

    let backend_name = bowery_llm::gpu_backend_name().unwrap_or("cpu");
    eprintln!(
        "Chat backend: llm-llama-cpp feature is ON (backend={backend_name}, gpu_layers={n_gpu_layers})."
    );
    let Some(mut path) = model_path else {
        eprintln!("no chat model configured (try --chat-model). Falling back to mock chat.");
        return std::sync::Arc::new(MockChat);
    };

    if !path.exists() {
        match prompt_and_fetch_chat_model(&path) {
            Ok(Some(downloaded)) => {
                path = downloaded;
            }
            Ok(None) => {
                eprintln!(
                    "Falling back to mock chat — fetch later with `bowery model fetch qwen3.5-4b-q4_k_m`."
                );
                return std::sync::Arc::new(MockChat);
            }
            Err(e) => {
                eprintln!("model download failed: {e:#}. Falling back to mock chat.");
                return std::sync::Arc::new(MockChat);
            }
        }
    }

    let cfg = LlamaCppChatConfig {
        model_path: path.clone(),
        n_ctx,
        n_threads,
        n_gpu_layers,
        ..LlamaCppChatConfig::default()
    };
    // llama.cpp loads + runs C++ here. If the binary was compiled
    // for a different CPU than it's running on, that dispatch can
    // abort the whole process with SIGILL ("Illegal instruction")
    // and no catchable Rust error — so warn *before* the load and
    // flush, giving the operator the cause if the next line never
    // prints. `scripts/build-console` sets the flag that avoids it.
    eprintln!(
        "loading {} (llama.cpp, backend={backend_name}, gpu_layers={n_gpu_layers})… \
         if this aborts with `Illegal instruction (core dumped)`, the binary was built \
         for a different CPU — rebuild with `./scripts/build-console`.",
        path.display()
    );
    std::io::stderr().flush().ok();

    match LlamaCppChat::new(cfg).await {
        Ok(chat) => {
            eprintln!(
                "Chat model {} loaded ({}) — Chat pane is live.",
                chat.name(),
                chat.runtime_summary()
            );
            std::sync::Arc::new(chat)
        }
        Err(e) => {
            eprintln!("chat model load failed: {e}. Falling back to mock chat.");
            std::sync::Arc::new(MockChat)
        }
    }
}

/// Ask the operator on stdin whether to download the default chat GGUF
/// (Qwen3.5-4B) when the configured `--chat-model` path doesn't exist.
/// Returns `Ok(Some(path))` when the download succeeded, `Ok(None)` when
/// the operator declined, `Err(_)` on download failure.
///
/// Runs *before* the terminal enters raw mode so a normal y/N
/// prompt works and any progress output streams cleanly.
#[cfg(feature = "llm-llama-cpp")]
fn prompt_and_fetch_chat_model(missing_path: &Path) -> anyhow::Result<Option<PathBuf>> {
    use std::io::{Write as _, stdin, stdout};

    const MODEL_NAME: &str = "qwen3.5-4b-q4_k_m";
    const APPROX_SIZE_LABEL: &str = "~2.6 GiB";

    println!();
    println!("The Chat pane needs Qwen3.5-4B (GGUF, {APPROX_SIZE_LABEL}).");
    println!("  expected at:  {}", missing_path.display());
    println!("  registry id:  {MODEL_NAME}");
    print!("Download now? [y/N] ");
    stdout().flush().ok();

    let mut answer = String::new();
    stdin().read_line(&mut answer)?;
    let yes = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    if !yes {
        return Ok(None);
    }

    // Always download into the canonical cache directory so the
    // file lands at `~/.bowery/models/<name>.gguf`. If the
    // operator passed a custom `--chat-model`, we still drop the
    // download into the canonical spot and surface the new path —
    // moving GBs around to satisfy a non-default flag would be
    // surprising.
    let out_dir = bowery_cli::model::default_out_dir()?;
    println!(
        "==> downloading to {} (this can take a while)",
        out_dir.display()
    );
    bowery_cli::model::fetch(MODEL_NAME, &out_dir, false)?;
    let downloaded = out_dir.join(format!("{MODEL_NAME}.gguf"));
    if !downloaded.exists() {
        anyhow::bail!(
            "fetch reported success but {} is missing",
            downloaded.display()
        );
    }
    Ok(Some(downloaded))
}

#[cfg(not(feature = "llm-llama-cpp"))]
#[allow(clippy::unused_async)] // signature mirrors the llama-cpp variant
async fn build_chat_backend(
    _model_path: Option<PathBuf>,
    _n_ctx: u32,
    _n_gpu_layers: u32,
    _n_threads: i32,
) -> std::sync::Arc<dyn bowery_llm::Chat> {
    eprintln!();
    eprintln!("─── Chat backend: MOCK ─────────────────────────────────────────────────");
    eprintln!("This bowery-console was built WITHOUT --features llm-llama-cpp, so the");
    eprintln!("Chat pane will use a deterministic mock that just echoes your message.");
    eprintln!();
    eprintln!("To get the real Qwen3.5-4B chatbot, rebuild with the wrapper that");
    eprintln!("also pins the CPU target (plain `cargo build --features` can SIGILL):");
    eprintln!();
    eprintln!("    ./scripts/build-console");
    eprintln!();
    eprintln!("On the test VM, the same build is run automatically by:");
    eprintln!();
    eprintln!("    ./scripts/xtest run-console");
    eprintln!();
    eprintln!("(or `xtest build` / `xtest ci`, which both also do the LLM-on build).");
    eprintln!("────────────────────────────────────────────────────────────────────────");
    eprintln!();
    std::sync::Arc::new(bowery_llm::MockChat)
}

/// Expand a leading `~` in a path to `$HOME`. The default
/// `~/.bowery/operator.key` value is parsed by clap as a literal
/// path — we expand here so users see the same behavior they'd
/// get from a shell.
fn expand_tilde(path: &Path) -> PathBuf {
    bowery_platform::expand_tilde(path)
}
