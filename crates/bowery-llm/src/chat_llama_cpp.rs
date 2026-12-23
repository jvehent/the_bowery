//! `llama.cpp`-backed [`Chat`] for the operator console and web UI —
//! same worker-thread architecture as [`crate::llama_cpp::LlamaCppAnalyzer`]
//! but tailored to multi-turn free-form chat (Qwen3.5-4B by default, with
//! automatic template dispatch for Gemma 4 and standard `ChatML` models).
//!
//! This module is gated behind the `llama-cpp` feature so consoles
//! that don't want the C++ build dep stay lean.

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

use crate::backend::LlmError;
use crate::chat::{Chat, ChatMessage, ChatPromptStyle, strip_chat_markers};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlamaCppChatConfig {
    /// Path to the chat GGUF file (Qwen3.5-4B by default; also supports
    /// Gemma 4 `<|turn>` and generic `ChatML` models).
    pub model_path: PathBuf,
    /// Context window in tokens. Default 8K fits the schema-grounded
    /// chat prompt comfortably while keeping RAM usage bounded.
    pub n_ctx: u32,
    /// CPU threads. `0` auto-scales to host cores (decode capped at `4..=8`,
    /// prompt batch capped at `16`).
    pub n_threads: i32,
    /// GPU layers to offload (`0` = pure CPU). Defaults to `999` when a GPU
    /// backend feature (`llama-cpp-vulkan`, `llama-cpp-cuda`, or
    /// `llama-cpp-metal`) is compiled in, and `0` on CPU-only builds.
    pub n_gpu_layers: u32,
    /// Maximum response length per turn.
    pub max_tokens: usize,
    /// Sampling temperature. Slightly higher than the analyzer's
    /// (0.2) since chat replies benefit from a touch of variety.
    pub temperature: f32,
}

impl Default for LlamaCppChatConfig {
    fn default() -> Self {
        // Operator-side default — workstation home dir, not the agent's
        // `/var/lib` path. Check `USERPROFILE` on Windows when `HOME` is unset.
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.is_empty()))
            .map_or_else(std::env::temp_dir, PathBuf::from);
        Self {
            model_path: home.join(".bowery/models/qwen3.5-4b-q4_k_m.gguf"),
            n_ctx: 8192,
            n_threads: 0,
            n_gpu_layers: crate::default_n_gpu_layers(),
            max_tokens: 512,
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

/// Holds a worker thread that owns the model. Same architecture as
/// the analyzer's worker — the two could share a thread later, but
/// they're built for different prompt families and we keep them
/// independent for now so the analyzer's tight JSON loop isn't
/// affected by chat-style sampling decisions.
pub struct LlamaCppChat {
    request_tx: mpsc::Sender<Request>,
    backend_tag: String,
    prompt_style: ChatPromptStyle,
    max_tokens: usize,
    runtime_info: RuntimeInfo,
}

impl std::fmt::Debug for LlamaCppChat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlamaCppChat")
            .field("backend_tag", &self.backend_tag)
            .finish_non_exhaustive()
    }
}

const REQUEST_CHANNEL_DEPTH: usize = 8;

struct Request {
    prompt: String,
    max_tokens: usize,
    responder: oneshot::Sender<Result<String, LlmError>>,
}

impl LlamaCppChat {
    /// Initialise the backend, load the model, and spawn the worker.
    /// Returns once the worker is ready to accept requests.
    pub async fn new(config: LlamaCppChatConfig) -> Result<Self, LlmError> {
        info!(
            model = %config.model_path.display(),
            backend = crate::gpu_backend_name().unwrap_or("cpu"),
            n_gpu_layers = config.n_gpu_layers,
            "loading GGUF model for chat"
        );

        let (request_tx, mut request_rx) = mpsc::channel::<Request>(REQUEST_CHANNEL_DEPTH);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<RuntimeInfo, LlmError>>();

        let max_tokens = config.max_tokens;
        let cfg = config.clone();
        std::thread::Builder::new()
            .name("bowery-chat-worker".to_string())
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
                debug!("chat worker ready");
                while let Some(req) = request_rx.blocking_recv() {
                    let response = worker.run(&req.prompt, req.max_tokens);
                    if req.responder.send(response).is_err() {
                        debug!("chat client dropped its responder before we replied");
                    }
                }
                info!("chat worker shutting down");
            })
            .map_err(|e| LlmError::ModelNotLoaded(format!("spawn chat worker: {e}")))?;

        let runtime_info = ready_rx
            .await
            .map_err(|_| LlmError::ModelNotLoaded("chat worker exited before ready".into()))??;

        Ok(Self {
            request_tx,
            backend_tag: crate::backend::backend_tag_for(&config.model_path),
            prompt_style: ChatPromptStyle::for_model(&config.model_path),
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
impl Chat for LlamaCppChat {
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
        let prompt = self.prompt_style.render(messages);
        let (responder, response_rx) = oneshot::channel();
        self.request_tx
            .try_send(Request {
                prompt,
                max_tokens: self.max_tokens,
                responder,
            })
            .map_err(|_| LlmError::Cancelled)?;
        let raw = response_rx.await.map_err(|_| LlmError::Cancelled)??;
        Ok(strip_chat_markers(&raw))
    }

    fn name(&self) -> &str {
        &self.backend_tag
    }
}

// ---------------------------------------------------------------------------
// Worker — owns the model, runs on its own OS thread.
// ---------------------------------------------------------------------------

struct Worker {
    backend: LlamaBackend,
    model: LlamaModel,
    ctx_params: LlamaContextParams,
    n_ctx: usize,
    temperature: f32,
}

impl Worker {
    fn new(config: &LlamaCppChatConfig) -> Result<(Self, RuntimeInfo), LlmError> {
        let mut backend =
            LlamaBackend::init().map_err(|e| LlmError::ModelNotLoaded(e.to_string()))?;
        // llama.cpp and ggml log to stderr by default, and they are
        // chatty — model metadata on load, then per-inference lines.
        // This backend is only ever driven by the ncurses console, which
        // renders on an alternate screen: raw writes to the terminal
        // punch straight through the TUI and shred the layout. Void them
        // at the source (llama_log_set also covers ggml). Errors still
        // surface as `LlmError`s, which the console shows in its own
        // chrome.
        backend.void_logs();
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
            },
            info,
        ))
    }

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

        let prompt_len = tokens.len();
        if prompt_len >= self.n_ctx {
            return Err(LlmError::Inference(format!(
                "prompt ({prompt_len} tokens) exceeds context window ({} tokens); \
                 start a new session or raise --chat-n-ctx",
                self.n_ctx
            )));
        }

        // Feed the prompt in chunks bounded by `PROMPT_BATCH_SIZE` so long
        // multi-turn prompts stay within `llama.cpp`'s `cparams.n_batch`.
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

        let mut sampler = if self.temperature <= 0.0 {
            LlamaSampler::chain_simple([
                LlamaSampler::penalties(vocab.n_tokens(), 64, 1.1, 0.0, 0.0),
                LlamaSampler::greedy(),
            ])
        } else {
            LlamaSampler::chain_simple([
                LlamaSampler::penalties(vocab.n_tokens(), 64, 1.1, 0.0, 0.0),
                LlamaSampler::top_k(40),
                LlamaSampler::top_p(0.95, 1),
                LlamaSampler::temp(self.temperature),
                LlamaSampler::dist(42),
            ])
        };
        let mut output_bytes: Vec<u8> = Vec::with_capacity(max_tokens * 4);
        let mut n_cur = prompt_len as i32;
        let max_total = (prompt_len + max_tokens).min(self.n_ctx) as i32;

        while n_cur < max_total {
            // `llama_sampler_sample` already calls `llama_sampler_accept` internally;
            // accepting twice double-counts tokens in the repeat-penalty sampler.
            let token = sampler.sample(&ctx, batch.n_tokens() - 1);
            if vocab.is_eog(token) {
                break;
            }
            vocab.token_to_piece_into(token, &mut output_bytes, false, None);

            batch.clear();
            batch
                .add(token, n_cur, &[0], true)
                .map_err(|e| LlmError::Inference(format!("batch.add token: {e}")))?;
            ctx.decode(&mut batch)
                .map_err(|e| LlmError::Inference(format!("decode token: {e}")))?;
            n_cur += 1;
        }

        let response = String::from_utf8_lossy(&output_bytes).into_owned();
        if response.is_empty() {
            warn!("chat backend produced empty response");
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_default_is_sensible() {
        let cfg = LlamaCppChatConfig::default();
        assert!(cfg.n_ctx >= 2048);
        assert!(cfg.max_tokens > 0);
        assert!(cfg.temperature > 0.0 && cfg.temperature <= 1.0);
    }

    #[test]
    fn config_roundtrips_through_json() {
        let cfg = LlamaCppChatConfig::default();
        let s = serde_json::to_string(&cfg).unwrap();
        let parsed: LlamaCppChatConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(parsed.model_path, cfg.model_path);
        assert_eq!(parsed.n_ctx, cfg.n_ctx);
    }

    #[test]
    fn end_marker_stripped() {
        assert_eq!(strip_chat_markers("hello<turn|>"), "hello");
        assert_eq!(strip_chat_markers("hello<turn|>\n"), "hello");
        assert_eq!(
            strip_chat_markers("<|channel>thought\nplan\n<channel|>SELECT 1;<turn|>"),
            "SELECT 1;"
        );
        assert_eq!(
            strip_chat_markers("<think>\nplan\n</think>\n\nSELECT 1;<|im_end|>"),
            "SELECT 1;"
        );
        assert_eq!(strip_chat_markers("hello<end_of_turn>"), "hello");
        assert_eq!(strip_chat_markers("hello<end_of_turn>\n"), "hello");
        assert_eq!(strip_chat_markers("hello"), "hello");
    }
}
