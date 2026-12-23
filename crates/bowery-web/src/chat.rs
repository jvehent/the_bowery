//! In-process local LLM chat runtime for `bowery-web` (Qwen3.5-4B by default).
//!
//! Reuses `bowery-llm` and the terminal console's exact SQL-grounded
//! system prompt so both operator surfaces speak the same schema and
//! guardrails without drifting apart.

use std::path::PathBuf;
use std::sync::Arc;

use bowery_llm::Chat;

/// System prompt shared verbatim with `bowery-console`.
pub(crate) const SYSTEM_PROMPT: &str =
    include_str!("../../bowery-console/src/panes/chat_system_prompt.txt");

/// Active chat backend plus display metadata surfaced on `/api/health`
/// and `/api/chat`.
pub(crate) struct ChatRuntime {
    pub backend: Arc<dyn Chat>,
    pub backend_name: String,
    pub is_mock: bool,
    pub summary: String,
    pub model_path: Option<PathBuf>,
}

impl std::fmt::Debug for ChatRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatRuntime")
            .field("backend_name", &self.backend_name)
            .field("is_mock", &self.is_mock)
            .field("summary", &self.summary)
            .field("model_path", &self.model_path)
            .finish_non_exhaustive()
    }
}

/// Canonical default chat GGUF location under `~/.bowery/models/` (or
/// `%USERPROFILE%\.bowery\models\` on Windows).
pub(crate) fn default_chat_model_path() -> Option<PathBuf> {
    bowery_platform::bowery_user_dir().map(|dir| dir.join("models").join("qwen3.5-4b-q4_k_m.gguf"))
}

#[cfg(feature = "llm-llama-cpp")]
pub(crate) async fn build_chat_runtime(
    model_path: Option<PathBuf>,
    n_ctx: u32,
    n_gpu_layers: u32,
    n_threads: i32,
) -> ChatRuntime {
    use bowery_llm::{LlamaCppChat, LlamaCppChatConfig, MockChat};
    use tracing::{info, warn};

    let accel = bowery_llm::gpu_backend_name().unwrap_or("cpu");
    let Some(path) = model_path else {
        return ChatRuntime {
            backend: Arc::new(MockChat),
            backend_name: "mock-chat".to_string(),
            is_mock: true,
            summary: "mock — no chat model path (pass --chat-model or set home dir)".to_string(),
            model_path: None,
        };
    };

    if !path.exists() {
        let summary = format!(
            "mock — model not found at {}; run `bowery model fetch qwen3.5-4b-q4_k_m`",
            path.display()
        );
        warn!("{summary}");
        return ChatRuntime {
            backend: Arc::new(MockChat),
            backend_name: "mock-chat".to_string(),
            is_mock: true,
            summary,
            model_path: Some(path),
        };
    }

    let cfg = LlamaCppChatConfig {
        model_path: path.clone(),
        n_ctx,
        n_threads,
        n_gpu_layers,
        ..LlamaCppChatConfig::default()
    };
    info!(
        model = %path.display(),
        backend = accel,
        n_ctx,
        n_gpu_layers,
        n_threads,
        "loading chat model"
    );

    match LlamaCppChat::new(cfg).await {
        Ok(chat) => {
            let backend_name = chat.name().to_string();
            let summary = chat.runtime_summary();
            info!(backend = %backend_name, summary = %summary, "chat backend ready");
            ChatRuntime {
                backend: Arc::new(chat),
                backend_name,
                is_mock: false,
                summary,
                model_path: Some(path),
            }
        }
        Err(e) => {
            let summary = format!("mock — failed to load {}: {e}", path.display());
            warn!("{summary}");
            ChatRuntime {
                backend: Arc::new(MockChat),
                backend_name: "mock-chat".to_string(),
                is_mock: true,
                summary,
                model_path: Some(path),
            }
        }
    }
}

#[cfg(not(feature = "llm-llama-cpp"))]
#[allow(clippy::unused_async)]
pub(crate) async fn build_chat_runtime(
    model_path: Option<PathBuf>,
    _n_ctx: u32,
    _n_gpu_layers: u32,
    _n_threads: i32,
) -> ChatRuntime {
    ChatRuntime {
        backend: Arc::new(bowery_llm::MockChat),
        backend_name: "mock-chat".to_string(),
        is_mock: true,
        summary: "mock — built without --features llm-llama-cpp (rebuild with -p bowery-web --features llm-llama-cpp or llm-vulkan)".to_string(),
        model_path,
    }
}

/// Live relay context appended to [`SYSTEM_PROMPT`] so the model knows
/// which host/OS it is querying and whether fan-out is enabled.
#[derive(Debug, Clone, Default)]
pub(crate) struct ChatContext {
    pub relay_name: Option<String>,
    pub relay_addr: String,
    pub relay_fp_short: String,
    pub relay_hostname: Option<String>,
    pub relay_os: Option<String>,
    pub fanout: bool,
    pub known_peers: Vec<String>,
}

/// Build the full system prompt with live `# Current Session` context.
pub(crate) fn build_system_prompt(ctx: &ChatContext) -> String {
    use std::fmt::Write as _;

    let mut out = String::from(SYSTEM_PROMPT);
    out.push_str("\n\n# Current Session\n");
    let relay_label = ctx
        .relay_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let _ = write!(
        out,
        "- Connected relay: {relay_label} ({}, fp={}",
        ctx.relay_addr, ctx.relay_fp_short
    );
    if let Some(host) = ctx.relay_hostname.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, ", host={host}");
    }
    if let Some(os) = ctx.relay_os.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, ", os={os}");
    }
    out.push_str(")\n");
    if ctx.fanout {
        out.push_str(
            "- Query scope: FLEET FANOUT — queries run across the relay and all peers and \
             automatically include `_agent_name`.\n",
        );
    } else {
        out.push_str(
            "- Query scope: SINGLE RELAY — queries run only on the connected relay. Enable \
             \"fan out to every peer\" or click \"run on fleet\" to query all peers.\n",
        );
    }
    if !ctx.known_peers.is_empty() {
        let _ = writeln!(out, "- Known peers: {}", ctx.known_peers.join(", "));
    }
    out
}

/// Find the first fenced ```sql … ``` block in a model reply.
///
/// Falls back to the first closed generic ``` … ``` block so models
/// that omit the language tag still yield a runnable draft.
pub(crate) fn extract_sql_block(text: &str) -> Option<String> {
    let mut chunks = text.split("```");
    let _ = chunks.next();
    while let Some(chunk) = chunks.next() {
        let body = chunk
            .strip_prefix("sql")
            .or_else(|| chunk.strip_prefix("SQL"));
        let body = if let Some(b) = body {
            b
        } else {
            if chunks.clone().count() == 0 {
                return None;
            }
            chunk
        };
        let trimmed = body.trim_start_matches('\n').trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
        let _ = chunks.next();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use bowery_llm::ChatMessage;

    #[test]
    fn extract_sql_block_variants() {
        assert_eq!(
            extract_sql_block("run:\n```sql\nSELECT 1;\n```\ndone").as_deref(),
            Some("SELECT 1;")
        );
        assert_eq!(
            extract_sql_block("```SQL\nSELECT 2 FROM os_version;\n```").as_deref(),
            Some("SELECT 2 FROM os_version;")
        );
        assert_eq!(
            extract_sql_block("```\nSELECT 3;\n```").as_deref(),
            Some("SELECT 3;")
        );
        assert!(extract_sql_block("```\nunclosed").is_none());
        assert!(extract_sql_block("plain text only").is_none());
    }

    #[test]
    fn build_system_prompt_includes_session_context() {
        let ctx = ChatContext {
            relay_name: Some("hawk2".into()),
            relay_addr: "100.117.62.35:9902".into(),
            relay_fp_short: "4d67ab3e1967351d".into(),
            relay_hostname: Some("hawk2".into()),
            relay_os: Some("Windows 11".into()),
            fanout: true,
            known_peers: vec!["otter1".into(), "legolas".into()],
        };
        let fanout_prompt = build_system_prompt(&ctx);
        assert!(fanout_prompt.contains("# Current Session"));
        assert!(fanout_prompt.contains("hawk2"));
        assert!(fanout_prompt.contains("Windows 11"));
        assert!(fanout_prompt.contains("FLEET FANOUT"));
        assert!(fanout_prompt.contains("otter1, legolas"));

        let single_prompt = build_system_prompt(&ChatContext {
            fanout: false,
            ..ctx
        });
        assert!(single_prompt.contains("SINGLE RELAY"));
        assert!(single_prompt.contains("run on fleet"));
    }

    #[tokio::test]
    async fn mock_runtime_completes() {
        let rt = build_chat_runtime(None, 8192, 0, 0).await;
        assert!(rt.is_mock);
        let reply = rt
            .backend
            .complete(&[ChatMessage::user("hello")])
            .await
            .unwrap();
        assert!(reply.contains("hello"));
    }
}
