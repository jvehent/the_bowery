//! Thin entrypoint: parse args, init logging, build an [`Agent`], run until
//! a termination signal arrives (or manage / run under the Windows Service
//! Control Manager on Windows).

mod win_service;

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use bowery_agent::{Agent, Config};
use bowery_crypto::Identity;
use bowery_events::source::{EventSource, NoopEventSource};
use clap::{Parser, Subcommand};
use tracing::{error, info};

#[cfg(not(windows))]
const DEFAULT_CONFIG_PATH: &str = "/etc/bowery/agent.toml";
#[cfg(windows)]
const DEFAULT_CONFIG_PATH: &str = r"C:\ProgramData\Bowery\agent.toml";

/// Rotate the service log file on startup when it exceeds 32 MiB so an
/// unattended Windows Service never grows unbounded on disk.
const MAX_LOG_FILE_BYTES_ON_START: u64 = 32 * 1024 * 1024;

#[derive(Subcommand, Debug, Clone)]
enum TopCommand {
    /// Install, start, stop, query, or remove the Windows Service (`BoweryAgent`).
    Service {
        #[command(subcommand)]
        sub: win_service::ServiceCommand,
    },
}

#[derive(Parser, Debug, Clone)]
#[command(version = bowery_agent::AGENT_VERSION, about = "The Bowery agent daemon", long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Option<TopCommand>,

    /// Path to the agent configuration file.
    #[arg(long, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,

    /// Override the identity key path from config.
    #[arg(long)]
    identity: Option<PathBuf>,

    /// Emit logs as JSON (machine-readable). Default is human-friendly.
    #[arg(long)]
    log_json: bool,

    /// Append logs to a private (`0600` / protected `D:P` NTFS DACL) file instead of stdout.
    #[arg(long)]
    log_file: Option<PathBuf>,

    /// Run under the Windows Service Control Manager (`services.exe`).
    /// Register via `bowery-agent.exe service install`.
    #[arg(long)]
    service: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();

    if let Some(TopCommand::Service { ref sub }) = args.command {
        return match win_service::handle_service_cli(sub) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e:#}");
                ExitCode::FAILURE
            }
        };
    }

    #[cfg(windows)]
    if args.service {
        let log_path = args
            .log_file
            .clone()
            .unwrap_or_else(|| PathBuf::from(win_service::DEFAULT_WINDOWS_LOG_PATH));
        if let Err(e) = init_tracing(args.log_json, Some(&log_path)) {
            eprintln!(
                "error initialising service log {}: {e:#}",
                log_path.display()
            );
            return ExitCode::FAILURE;
        }
        let args_for_scm = args;
        return match win_service::run_under_scm(move |stop_rx, on_ready| {
            run(&args_for_scm, Some(stop_rx), Some(on_ready))
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                error!(error = ?e, "Windows service dispatcher exited with error");
                ExitCode::FAILURE
            }
        };
    }

    #[cfg(not(windows))]
    if args.service {
        eprintln!("error: --service is only supported on Windows (use systemd on Linux)");
        return ExitCode::FAILURE;
    }

    if let Err(e) = init_tracing(args.log_json, args.log_file.as_deref()) {
        eprintln!("error initialising logging: {e:#}");
        return ExitCode::FAILURE;
    }

    match run(&args, None, None) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!(error = ?e, "agent exited with error");
            ExitCode::FAILURE
        }
    }
}

fn attach_default_event_source() -> Box<dyn EventSource> {
    #[cfg(target_os = "linux")]
    {
        match bowery_ebpf_loader::BpfEventSource::from_default_locations() {
            Ok(src) => {
                info!(path = %src.obj_path().display(), "attached BPF event source");
                Box::new(src)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "BPF event source unavailable; running without kernel events"
                );
                Box::new(NoopEventSource)
            }
        }
    }
    #[cfg(windows)]
    {
        match bowery_etw_loader::EtwEventSource::attach_default() {
            Ok(src) => {
                info!(session = %src.session_name(), "attached Windows ETW event source");
                Box::new(src)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Windows ETW event source unavailable; running without kernel events"
                );
                Box::new(NoopEventSource)
            }
        }
    }
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    {
        tracing::warn!(
            os = std::env::consts::OS,
            "native kernel event sensor not available on this OS; running with mesh, SQL, and file monitoring only"
        );
        Box::new(NoopEventSource)
    }
}

fn run(
    args: &Args,
    scm_stop_rx: Option<tokio::sync::watch::Receiver<bool>>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> Result<()> {
    let config = Config::load(&args.config)
        .with_context(|| format!("loading config from {}", args.config.display()))?;

    let identity_path = args
        .identity
        .clone()
        .unwrap_or_else(|| config.identity.path.clone());

    let (identity, generated) = Identity::load_or_generate(&identity_path)
        .with_context(|| format!("identity at {}", identity_path.display()))?;
    let identity = Arc::new(identity);

    if generated {
        info!(
            fingerprint = %identity.fingerprint(),
            path = %identity_path.display(),
            "generated new identity key on first start"
        );
    } else {
        info!(
            fingerprint = %identity.fingerprint(),
            path = %identity_path.display(),
            "loaded existing identity key"
        );
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("bowery-agent")
        .build()
        .context("building tokio runtime")?;

    runtime.block_on(async {
        let event_source = attach_default_event_source();

        // Pick the LLM backend. With `--features llm-llama-cpp` and a
        // `[llm.llama_cpp]` block in the config, we load the configured
        // GGUF (Qwen3.5-0.8B / Qwen3.5-2B recommended) via llama.cpp;
        // otherwise the Agent's default mock is used.
        let agent = match build_llm(&config).await? {
            Some(llm) => Agent::start_with_llm(config, identity, event_source, llm)
                .await
                .context("starting agent (llama-cpp)")?,
            None => Agent::start(config, identity, event_source)
                .await
                .context("starting agent")?,
        };
        if let Some(notify_ready) = on_ready {
            notify_ready();
        }
        wait_for_shutdown(scm_stop_rx).await?;
        agent.shutdown().await.context("shutting down agent")?;
        Ok::<(), anyhow::Error>(())
    })?;

    info!("bowery-agent shut down cleanly");
    Ok(())
}

/// Construct the optional real LLM backend. Returns `None` when the
/// agent should use its default (mock) analyzer.
#[cfg(feature = "llm-llama-cpp")]
async fn build_llm(config: &Config) -> Result<Option<Arc<dyn bowery_llm::LlmAnalyzer>>> {
    use bowery_llm::{LlamaCppAnalyzer, LlamaCppConfig};

    let Some(toml) = &config.llm.llama_cpp else {
        return Ok(None);
    };

    let llama_cfg = LlamaCppConfig {
        model_path: toml.model_path.clone(),
        n_ctx: toml.n_ctx,
        n_threads: toml.n_threads,
        n_gpu_layers: toml.n_gpu_layers,
        max_tokens: toml.max_tokens,
        temperature: toml.temperature,
    };
    info!(
        model = %llama_cfg.model_path.display(),
        n_ctx = llama_cfg.n_ctx,
        n_threads = llama_cfg.n_threads,
        gpu_backend = bowery_llm::gpu_backend_name().unwrap_or("cpu"),
        n_gpu_layers = llama_cfg.n_gpu_layers,
        "loading GGUF model via llama-cpp"
    );
    #[cfg(windows)]
    if bowery_llm::gpu_backend_name().is_none() {
        tracing::warn!(
            "this Windows bowery-agent.exe was compiled without a GPU backend; rebuild with \
             `--features llm-vulkan` (or `llm-cuda`) or `./scripts/build-windows` to enable GPU offload"
        );
    }
    let analyzer = LlamaCppAnalyzer::new(llama_cfg.clone())
        .await
        .context("loading GGUF model")?;
    let gpu_offload = analyzer.gpu_offload_active();
    info!(
        runtime = %analyzer.runtime_summary(),
        gpu_offload,
        "GGUF model loaded"
    );
    #[cfg(windows)]
    if bowery_llm::gpu_backend_name().is_some() && !gpu_offload && llama_cfg.n_gpu_layers > 0 {
        tracing::warn!(
            n_gpu_layers = llama_cfg.n_gpu_layers,
            gpu_backend = bowery_llm::gpu_backend_name().unwrap_or("unknown"),
            "Windows GPU offload did not activate; check GPU driver / Vulkan runtime, and if \
             running as a Windows Service under LocalSystem (Session 0), check whether the GPU \
             ICD allows headless Session 0 compute"
        );
    }
    Ok(Some(Arc::new(analyzer) as Arc<dyn bowery_llm::LlmAnalyzer>))
}

#[cfg(not(feature = "llm-llama-cpp"))]
#[allow(clippy::unused_async)]
async fn build_llm(config: &Config) -> Result<Option<Arc<dyn bowery_llm::LlmAnalyzer>>> {
    if config.llm.llama_cpp.is_some() {
        tracing::warn!(
            "[llm.llama_cpp] is set but the binary was built without \
             --features llm-llama-cpp; falling back to the mock LLM"
        );
    }
    Ok(None)
}

#[cfg(unix)]
async fn wait_for_shutdown(_scm_stop_rx: Option<tokio::sync::watch::Receiver<bool>>) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("install SIGINT handler")?;

    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM, shutting down"),
        _ = sigint.recv()  => info!("received SIGINT, shutting down"),
    }
    Ok(())
}

#[cfg(not(unix))]
async fn wait_for_shutdown(scm_stop_rx: Option<tokio::sync::watch::Receiver<bool>>) -> Result<()> {
    if let Some(mut rx) = scm_stop_rx {
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        info!("received Windows Service stop/shutdown control, shutting down");
        return Ok(());
    }
    tokio::signal::ctrl_c()
        .await
        .context("waiting for Ctrl-C / console shutdown signal")?;
    info!("received Ctrl-C, shutting down");
    Ok(())
}

#[derive(Clone)]
struct SharedLogFile(Arc<Mutex<File>>);

struct LogFileGuard<'a>(std::sync::MutexGuard<'a, File>);

impl Write for LogFileGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogFile {
    type Writer = LogFileGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LogFileGuard(
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

fn open_private_log_writer(log_path: &Path) -> Result<SharedLogFile> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        bowery_platform::ensure_private_dir(parent)
            .with_context(|| format!("creating private log directory {}", parent.display()))?;
    }
    if let Ok(md) = std::fs::metadata(log_path)
        && md.len() > MAX_LOG_FILE_BYTES_ON_START
    {
        let rotated = log_path.with_extension("log.1");
        let _ = std::fs::rename(log_path, rotated);
    }
    let file = bowery_platform::open_private_append(log_path)
        .with_context(|| format!("opening private log file {}", log_path.display()))?;
    Ok(SharedLogFile(Arc::new(Mutex::new(file))))
}

fn init_tracing(json: bool, log_file: Option<&Path>) -> Result<()> {
    use tracing_subscriber::EnvFilter;
    use tracing_subscriber::fmt;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    if let Some(path) = log_file {
        let writer = open_private_log_writer(path)?;
        if json {
            fmt()
                .with_env_filter(filter)
                .with_writer(writer)
                .with_ansi(false)
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .init();
        } else {
            fmt()
                .with_env_filter(filter)
                .with_writer(writer)
                .with_ansi(false)
                .compact()
                .init();
        }
    } else if json {
        fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(false)
            .with_span_list(false)
            .init();
    } else {
        let ansi = bowery_platform::enable_ansi_support();
        fmt()
            .with_env_filter(filter)
            .with_ansi(ansi)
            .compact()
            .init();
    }
    Ok(())
}
