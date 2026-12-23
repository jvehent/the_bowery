//! llama.cpp-backed LLM analyzer (Qwen3.5-0.8B / Qwen3.5-2B by default).
//!
//! Loaded behind the `llama-cpp` feature so default builds stay free of
//! the C++ build dependency. Uses [`llama_cpp_2`] under the hood.
//!
//! Threading model: llama.cpp's `LlamaModel` and `LlamaContext` are not
//! `Send`. We park them on a single dedicated OS thread, communicating
//! via tokio channels: callers `await` a oneshot response while the
//! worker runs inference synchronously. This keeps the tokio runtime
//! unblocked even when a single inference call takes seconds.
//!
//! Resource expectations (Qwen3.5 `Q4_K_M`):
//! - `qwen3.5-0.8b`: ~533 MB GGUF (Pi / <=2G edge)
//! - `qwen3.5-2b`: ~1.28 GB GGUF (standard Linux/Windows server)
//!
//! GPU offload (Vulkan, CUDA, or Metal) is enabled by compiling with the
//! corresponding `llama-cpp-{vulkan,cuda,metal}` feature and setting
//! [`LlamaCppConfig::n_gpu_layers`] (default: `999` on GPU builds, `0` on
//! CPU-only builds).

use std::num::NonZeroU32;
use std::path::PathBuf;

use async_trait::async_trait;
use llama_cpp_2::context::params::LlamaContextParams;
use llama_cpp_2::llama_backend::LlamaBackend;
use llama_cpp_2::llama_batch::LlamaBatch;
use llama_cpp_2::model::LlamaModel;
use llama_cpp_2::sampling::LlamaSampler;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::backend::{LlmAnalyzer, LlmError, LlmVerdict};
use crate::context::AnalysisContext;
use crate::parse::parse_verdict;
use crate::prompt::{PromptStyle, verdict_gbnf_grammar};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlamaCppConfig {
    /// Path to the GGUF model file. The agent's `[llm.llama_cpp]
    /// model_path` knob feeds this.
    pub model_path: PathBuf,
    /// Context window in tokens. 4096 covers our prompt (~500 tokens) +
    /// generous headroom for context expansion in later phases.
    pub n_ctx: u32,
    /// CPU threads for the matmul kernels. `0` auto-scales to host cores
    /// (decode capped at `4..=8`, prompt batch capped at `16`).
    pub n_threads: i32,
    /// GPU layers to offload (`0` = pure CPU). Defaults to `999` when a GPU
    /// backend feature (`llama-cpp-vulkan`, `llama-cpp-cuda`, or
    /// `llama-cpp-metal`) is compiled in, and `0` on CPU-only builds.
    pub n_gpu_layers: u32,
    /// Maximum response length in tokens. Bowery's prompt asks for a
    /// short JSON object; 256 is plenty.
    pub max_tokens: usize,
    /// Sampling temperature. Lower = more deterministic. JSON output
    /// benefits from low temperature.
    pub temperature: f32,
}

impl Default for LlamaCppConfig {
    fn default() -> Self {
        #[cfg(windows)]
        let default_model = PathBuf::from(r"C:\ProgramData\Bowery\models\qwen3.5-2b-q4_k_m.gguf");
        #[cfg(not(windows))]
        let default_model = PathBuf::from("/var/lib/bowery/models/qwen3.5-0.8b-q4_k_m.gguf");
        Self {
            model_path: default_model,
            n_ctx: 4096,
            n_threads: 0,
            n_gpu_layers: crate::default_n_gpu_layers(),
            max_tokens: 256,
            temperature: 0.2,
        }
    }
}

#[derive(Debug, Clone)]
struct RuntimeInfo {
    gpu_offload_active: bool,
    gpu_device: Option<String>,
    n_gpu_layers: u32,
    n_threads: i32,
    n_threads_batch: i32,
}

/// `llama.cpp`-backed analyzer. Holds a worker thread that owns the model.
pub struct LlamaCppAnalyzer {
    request_tx: mpsc::Sender<Request>,
    backend_tag: String,
    /// Chosen from the model file, so a reasoning model is told not to
    /// reason — see [`PromptStyle::for_model`].
    prompt_style: PromptStyle,
    max_tokens: usize,
    runtime_info: RuntimeInfo,
}

/// Hard cap on requests in flight between the analyzer and its dedicated
/// llama.cpp thread. The upstream `InferenceQueue` already bounds + sheds
/// at its own capacity, so under the queue's single-worker contract this
/// channel only ever holds one request at a time. The bound exists as
/// defense-in-depth: any future code path that calls `analyze()` directly
/// (tests, debug tooling, multi-worker queues) cannot grow this channel
/// without bound and exhaust memory.
const REQUEST_CHANNEL_DEPTH: usize = 32;

impl std::fmt::Debug for LlamaCppAnalyzer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlamaCppAnalyzer")
            .field("backend_tag", &self.backend_tag)
            .finish_non_exhaustive()
    }
}

struct Request {
    prompt: String,
    max_tokens: usize,
    responder: oneshot::Sender<Result<String, LlmError>>,
}

impl LlamaCppAnalyzer {
    /// Initialise the backend, load the model, and spawn the worker.
    /// Returns once the worker is ready to accept requests.
    pub async fn new(config: LlamaCppConfig) -> Result<Self, LlmError> {
        info!(
            model = %config.model_path.display(),
            backend = crate::gpu_backend_name().unwrap_or("cpu"),
            n_gpu_layers = config.n_gpu_layers,
            "loading GGUF model (this is slow)"
        );

        let (request_tx, mut request_rx) = mpsc::channel::<Request>(REQUEST_CHANNEL_DEPTH);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<RuntimeInfo, LlmError>>();

        let max_tokens = config.max_tokens;
        let cfg = config.clone();
        std::thread::Builder::new()
            .name("bowery-llm-worker".to_string())
            .spawn(move || {
                let worker = match Worker::new(&cfg) {
                    Ok((w, info)) => {
                        let _ = ready_tx.send(Ok(info));
                        w
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                debug!("LLM worker ready");
                while let Some(req) = request_rx.blocking_recv() {
                    let response = worker.run(&req.prompt, req.max_tokens);
                    if req.responder.send(response).is_err() {
                        debug!("LLM client dropped its responder before we replied");
                    }
                }
                info!("LLM worker shutting down");
            })
            .map_err(|e| LlmError::ModelNotLoaded(format!("spawn worker: {e}")))?;

        let runtime_info = ready_rx
            .await
            .map_err(|_| LlmError::ModelNotLoaded("worker exited before ready".into()))??;

        Ok(Self {
            request_tx,
            backend_tag: crate::backend::backend_tag_for(&config.model_path),
            prompt_style: PromptStyle::for_model(&config.model_path),
            max_tokens,
            runtime_info,
        })
    }

    /// Whether `llama.cpp` reported GPU offload active with `n_gpu_layers > 0`.
    #[must_use]
    pub const fn gpu_offload_active(&self) -> bool {
        self.runtime_info.gpu_offload_active
    }

    /// Human-readable summary of the active backend, offload, and thread counts.
    #[must_use]
    pub fn runtime_summary(&self) -> String {
        let info = &self.runtime_info;
        let device_part = info
            .gpu_device
            .as_deref()
            .map(|d| format!(", device={d}"))
            .unwrap_or_default();
        format!(
            "backend={}, gpu_layers={}, gpu_offload={}{}, threads={}/{}",
            crate::gpu_backend_name().unwrap_or("cpu"),
            info.n_gpu_layers,
            if info.gpu_offload_active { "yes" } else { "no" },
            device_part,
            info.n_threads,
            info.n_threads_batch,
        )
    }
}

#[async_trait]
impl LlmAnalyzer for LlamaCppAnalyzer {
    async fn analyze(&self, ctx: &AnalysisContext) -> Result<LlmVerdict, LlmError> {
        let prompt = self.prompt_style.render(ctx);
        let (responder, response_rx) = oneshot::channel();
        // Honor `LlamaCppConfig.max_tokens` instead of hardcoding 256.
        // try_send (not send().await) so backpressure surfaces as
        // BadResponse rather than blocking the caller — the upstream
        // queue already runs us single-worker, so Full here would mean
        // a concurrent direct caller is racing.
        self.request_tx
            .try_send(Request {
                prompt,
                max_tokens: self.max_tokens,
                responder,
            })
            .map_err(|_| LlmError::Cancelled)?;
        let raw = response_rx.await.map_err(|_| LlmError::Cancelled)??;
        parse_verdict(&raw, &self.backend_tag)
    }

    fn name(&self) -> &str {
        &self.backend_tag
    }
}

// ---------------------------------------------------------------------------
// Worker — runs on its own thread, owns the model + backend.
// ---------------------------------------------------------------------------

struct Worker {
    backend: LlamaBackend,
    model: LlamaModel,
    ctx_params: LlamaContextParams,
    n_ctx: usize,
    temperature: f32,
    verdict_grammar: String,
}

impl Worker {
    fn new(config: &LlamaCppConfig) -> Result<(Self, RuntimeInfo), LlmError> {
        let backend = LlamaBackend::init().map_err(|e| LlmError::ModelNotLoaded(e.to_string()))?;
        let (model_params, gpu_offload_active, selected_gpu) =
            crate::configure_gpu_model_params(config.n_gpu_layers, &backend);
        let (n_threads, n_threads_batch) = crate::resolve_threads(config.n_threads);
        let model = LlamaModel::load_from_file(&backend, &config.model_path, &model_params)
            .map_err(|e| LlmError::ModelNotLoaded(e.to_string()))?;
        let n_ctx = NonZeroU32::new(config.n_ctx).unwrap_or(NonZeroU32::new(2048).unwrap());
        let ctx_params = LlamaContextParams::default()
            .with_n_ctx(Some(n_ctx))
            .with_n_threads(n_threads)
            .with_n_threads_batch(n_threads_batch)
            .with_offload_kqv(gpu_offload_active)
            .with_op_offload(gpu_offload_active);
        let info = RuntimeInfo {
            gpu_offload_active,
            gpu_device: selected_gpu.map(|d| d.summary_label()),
            n_gpu_layers: config.n_gpu_layers,
            n_threads,
            n_threads_batch,
        };
        Ok((
            Self {
                backend,
                model,
                ctx_params,
                n_ctx: n_ctx.get() as usize,
                temperature: config.temperature,
                verdict_grammar: verdict_gbnf_grammar(),
            },
            info,
        ))
    }

    // llama.cpp uses i32 for batch indices and token positions; usize→i32
    // casts are safe at the magnitudes we operate at (n_ctx ≤ 4096, max
    // tokens ≤ 256 in our config).
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    fn run(&self, prompt: &str, max_tokens: usize) -> Result<String, LlmError> {
        let mut ctx = self
            .model
            .new_context(&self.backend, self.ctx_params.clone())
            .map_err(|e| LlmError::Inference(format!("new_context: {e}")))?;

        let vocab = self.model.vocab();
        let tokens = vocab.tokenize(prompt.as_bytes(), true, true);

        if tokens.is_empty() {
            return Err(LlmError::Inference("empty tokenisation".into()));
        }

        // Feed the prompt in chunks bounded by `PROMPT_BATCH_SIZE` so long
        // prompts stay within `llama.cpp`'s `cparams.n_batch`.
        let prompt_len = tokens.len();
        if prompt_len >= self.n_ctx {
            return Err(LlmError::Inference(format!(
                "prompt ({prompt_len} tokens) exceeds context window ({} tokens)",
                self.n_ctx
            )));
        }
        let mut batch = LlamaBatch::new(crate::PROMPT_BATCH_SIZE, 1);
        let last_idx = (prompt_len - 1) as i32;
        for range in crate::prompt_chunk_ranges(prompt_len, crate::PROMPT_BATCH_SIZE) {
            batch.clear();
            for (pos, &token) in (range.start..range.end).zip(&tokens[range.clone()]) {
                let pos_i32 = pos as i32;
                batch
                    .add(token, pos_i32, &[0], pos_i32 == last_idx)
                    .map_err(|e| LlmError::Inference(format!("batch.add prompt: {e}")))?;
            }
            ctx.decode(&mut batch)
                .map_err(|e| LlmError::Inference(format!("decode prompt: {e}")))?;
        }

        let mut samplers: Vec<LlamaSampler> = Vec::with_capacity(5);
        match LlamaSampler::grammar(&self.model, &self.verdict_grammar, "root") {
            Ok(g) => samplers.push(g),
            Err(e) => warn!(error = %e, "GBNF grammar init failed; continuing unconstrained"),
        }
        if self.temperature <= 0.0 {
            samplers.push(LlamaSampler::greedy());
        } else {
            samplers.push(LlamaSampler::top_k(40));
            samplers.push(LlamaSampler::top_p(0.95, 1));
            samplers.push(LlamaSampler::temp(self.temperature));
            samplers.push(LlamaSampler::dist(42));
        }
        let mut sampler = LlamaSampler::chain_simple(samplers);
        // Accumulate raw bytes from token_to_piece — UTF-8 sequences can
        // span multiple tokens, so we can't decode per-token safely.
        let mut output_bytes: Vec<u8> = Vec::with_capacity(max_tokens * 4);
        let mut n_cur = prompt_len as i32;
        let max_total = (prompt_len + max_tokens).min(self.n_ctx) as i32;

        while n_cur < max_total {
            // `llama_sampler_sample` already calls `llama_sampler_accept` internally;
            // calling `sampler.accept` again double-advances the GBNF grammar stack
            // and throws `std::runtime_error` across C FFI.
            let token = sampler.sample(&ctx, batch.n_tokens() - 1);
            if vocab.is_eog(token) {
                break;
            }
            // `false` means "don't render <|special|> tokens as their text form".
            vocab.token_to_piece_into(token, &mut output_bytes, false, None);

            batch.clear();
            batch
                .add(token, n_cur, &[0], true)
                .map_err(|e| LlmError::Inference(format!("batch.add token: {e}")))?;
            ctx.decode(&mut batch)
                .map_err(|e| LlmError::Inference(format!("decode token: {e}")))?;
            n_cur += 1;
        }

        // Lossy is correct here: the model can emit malformed UTF-8 if it
        // truncates mid-codepoint at max_tokens. We'd rather get the
        // best-effort string than fail the verdict.
        let response = String::from_utf8_lossy(&output_bytes).into_owned();
        if response.is_empty() {
            warn!("LLM produced empty response");
        }
        Ok(response)
    }
}

impl Drop for LlamaCppAnalyzer {
    fn drop(&mut self) {
        // Closing the request channel signals the worker to exit.
        // Nothing else to do; the OS thread joins on next runtime
        // shutdown via its own drop.
        debug!("dropping LlamaCppAnalyzer");
    }
}

// ---------------------------------------------------------------------------
// Tests — only compile-checked here. Real inference tests need a model
// file and live in the agent's integration-test layer (or are run
// manually on the VM via xtest).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_default_is_sensible() {
        let cfg = LlamaCppConfig::default();
        assert!(cfg.n_ctx >= 2048);
        assert!(cfg.max_tokens > 0);
        assert!(cfg.temperature > 0.0 && cfg.temperature <= 1.0);
    }

    /// We can't load a model in unit tests (no GGUF on the test host),
    /// but we can at least confirm the config serialises round-trip
    /// so config files don't silently drift.
    #[test]
    fn config_roundtrips_through_json() {
        let cfg = LlamaCppConfig::default();
        let s = serde_json::to_string(&cfg).unwrap();
        let parsed: LlamaCppConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(parsed.model_path, cfg.model_path);
        assert_eq!(parsed.n_ctx, cfg.n_ctx);
    }
}
