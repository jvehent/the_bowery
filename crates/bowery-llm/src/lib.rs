//! LLM analyzer for The Bowery.
//!
//! Phase 4 surface:
//! - [`LlmAnalyzer`] trait with async `analyze`.
//! - [`AnalysisContext`] / [`LlmVerdict`] — the structured I/O the trait
//!   exchanges with whichever backend is plugged in.
//! - [`prompt`]: deterministic prompt builder shaped for Qwen3 chat
//!   formatting (works with any chat-tuned model that follows the
//!   chatml-style `<|im_start|>` / `<|im_end|>` convention).
//! - [`MockLlmAnalyzer`]: deterministic, no-cost backend used in default
//!   builds and tests. Returns a verdict derived from the input — useful
//!   to exercise the rest of the pipeline without depending on a model
//!   file.
//! - [`InferenceQueue`]: bounded SLO-based scheduler. Drops oldest
//!   pending requests when the backlog grows past the configured
//!   capacity so the LLM never becomes a back-pressure bottleneck on the
//!   event pipeline.
//! - With the `llama-cpp` feature: a real Qwen3-0.6B-capable backend
//!   wrapping llama.cpp. The build dep is opt-in because llama.cpp adds
//!   ~30s to the build and a C++ toolchain requirement.
//!
//! See [DESIGN.md](../../DESIGN.md) §6 for why we gate the LLM behind
//! the rules + scorer instead of running it on every event.

pub mod backend;
pub mod chat;
#[cfg(feature = "llama-cpp")]
pub mod chat_llama_cpp;
pub mod context;
#[cfg(feature = "llama-cpp")]
pub mod llama_cpp;
pub mod parse;
pub mod prompt;
pub mod queue;

pub use backend::{LlmAnalyzer, LlmError, LlmVerdict, MockLlmAnalyzer, MockMode};
pub use chat::{Chat, ChatMessage, ChatRole, MockChat, render_gemma_prompt};
#[cfg(feature = "llama-cpp")]
pub use chat_llama_cpp::{LlamaCppChat, LlamaCppChatConfig};
pub use context::AnalysisContext;
#[cfg(feature = "llama-cpp")]
pub use llama_cpp::{LlamaCppAnalyzer, LlamaCppConfig};
pub use parse::parse_verdict;
pub use prompt::PromptStyle;
pub use queue::{InferenceOutcome, InferenceQueue, QueueConfig, ShedReason, Submitter};

/// Compiled GPU offload backend name, if a GPU backend feature is active.
///
/// On Apple Silicon macOS, `llama-cpp-2` enables Metal automatically when
/// the `llama-cpp` feature is turned on.
#[must_use]
pub const fn gpu_backend_name() -> Option<&'static str> {
    #[cfg(feature = "llama-cpp-cuda")]
    {
        Some("cuda")
    }
    #[cfg(all(not(feature = "llama-cpp-cuda"), feature = "llama-cpp-vulkan"))]
    {
        Some("vulkan")
    }
    #[cfg(all(
        not(feature = "llama-cpp-cuda"),
        not(feature = "llama-cpp-vulkan"),
        any(
            feature = "llama-cpp-metal",
            all(feature = "llama-cpp", target_os = "macos", target_arch = "aarch64")
        )
    ))]
    {
        Some("metal")
    }
    #[cfg(all(
        not(feature = "llama-cpp-cuda"),
        not(feature = "llama-cpp-vulkan"),
        not(feature = "llama-cpp-metal"),
        not(all(feature = "llama-cpp", target_os = "macos", target_arch = "aarch64"))
    ))]
    {
        None
    }
}

/// Default `n_gpu_layers` for the active compile-time backend.
///
/// Returns `999` (offload all layers) when a GPU backend is compiled in,
/// and `0` (CPU only) otherwise. Operators can still pass `0` explicitly
/// to force CPU execution on a GPU-enabled binary.
#[must_use]
pub const fn default_n_gpu_layers() -> u32 {
    if gpu_backend_name().is_some() { 999 } else { 0 }
}

/// Maximum tokens decoded per prompt batch. Matches `llama.cpp`'s default
/// `n_ubatch` (`512`) and stays safely under the default `n_batch` (`2048`)
/// so long prompts never trip `GGML_ASSERT(n_tokens_all <= cparams.n_batch)`.
#[cfg(any(feature = "llama-cpp", test))]
pub(crate) const PROMPT_BATCH_SIZE: usize = 512;

/// Partition a prompt of `prompt_len` tokens into non-overlapping
/// `[start..end]` chunks of at most `batch_size` tokens.
#[cfg(any(feature = "llama-cpp", test))]
pub(crate) fn prompt_chunk_ranges(
    prompt_len: usize,
    batch_size: usize,
) -> Vec<std::ops::Range<usize>> {
    let step = batch_size.max(1);
    let mut out = Vec::with_capacity(prompt_len.div_ceil(step));
    let mut start = 0;
    while start < prompt_len {
        let end = (start + step).min(prompt_len);
        out.push(start..end);
        start = end;
    }
    out
}

/// Resolve `(n_threads, n_threads_batch)` from an operator request (`0` = auto).
#[cfg(any(feature = "llama-cpp", test))]
pub(crate) fn resolve_threads(requested: i32) -> (i32, i32) {
    let avail = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    resolve_threads_for_cpus(requested, avail)
}

#[cfg(any(feature = "llama-cpp", test))]
fn resolve_threads_for_cpus(requested: i32, avail: usize) -> (i32, i32) {
    if requested > 0 {
        return (requested, requested);
    }
    let decode = if avail <= 4 {
        avail.max(1)
    } else {
        (avail / 2).clamp(4, 8)
    };
    let batch = avail.clamp(1, 16);
    (
        i32::try_from(decode).unwrap_or(4),
        i32::try_from(batch).unwrap_or(4),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_defaults_are_consistent() {
        if gpu_backend_name().is_some() {
            assert_eq!(default_n_gpu_layers(), 999);
        } else {
            assert_eq!(default_n_gpu_layers(), 0);
        }
    }

    #[test]
    fn resolve_threads_respects_explicit_and_scales_auto() {
        assert_eq!(resolve_threads_for_cpus(6, 24), (6, 6));
        assert_eq!(resolve_threads_for_cpus(0, 1), (1, 1));
        assert_eq!(resolve_threads_for_cpus(0, 4), (4, 4));
        assert_eq!(resolve_threads_for_cpus(0, 8), (4, 8));
        assert_eq!(resolve_threads_for_cpus(0, 16), (8, 16));
        assert_eq!(resolve_threads_for_cpus(0, 24), (8, 16));
        let (decode, batch) = resolve_threads(0);
        assert!(decode >= 1 && batch >= decode);
    }

    #[test]
    fn prompt_chunk_ranges_cover_full_prompt_without_exceeding_batch() {
        assert!(prompt_chunk_ranges(0, 512).is_empty());
        assert_eq!(prompt_chunk_ranges(1, 512), vec![0..1]);
        assert_eq!(prompt_chunk_ranges(512, 512), vec![0..512]);
        assert_eq!(prompt_chunk_ranges(513, 512), vec![0..512, 512..513]);
        let long = prompt_chunk_ranges(2500, PROMPT_BATCH_SIZE);
        assert_eq!(long.len(), 5);
        assert_eq!(long.first().unwrap().start, 0);
        assert_eq!(long.last().unwrap().end, 2500);
        assert!(long.iter().all(|r| r.len() <= PROMPT_BATCH_SIZE));
    }
}
