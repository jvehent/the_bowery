//! Chat backend for the operator console and web UI — separate from
//! the agent-side [`crate::backend::LlmAnalyzer`] so the two surfaces
//! can evolve independently.
//!
//! Different from the analyzer:
//!
//! - **Multi-turn**: takes a list of [`ChatMessage`]s, returns the
//!   model's free-form reply.
//! - **No JSON contract**: the analyzer is wired to `parse_verdict`;
//!   the chat returns the raw text and lets the caller (the console or
//!   web `Chat` pane) decide how to interpret it.
//! - **Multi-template support**: [`ChatPromptStyle::for_model`] picks
//!   `ChatML` (with `<think>` pre-closed for Qwen3 / Qwen3.5 / `QwQ`) or
//!   Gemma 4 `<|turn>` markers based on the configured model filename.
//!
//! The mock backend exists so the console builds without
//! `--features llm-llama-cpp`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::backend::LlmError;

/// Speaker role on a single chat turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    System,
    User,
    Assistant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::System,
            content: content.into(),
        }
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::User,
            content: content.into(),
        }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
        }
    }
}

/// Backend-agnostic chat trait. Async because real backends
/// off-load to a worker thread.
#[async_trait]
pub trait Chat: Send + Sync {
    /// Run a multi-turn completion. The trailing assistant turn (if
    /// any) is the seed for what the model continues — typically you
    /// pass `[system, user, assistant, user, ...]` ending in a User
    /// turn and the model emits the next Assistant turn.
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError>;

    /// Backend identifier — e.g. `"llama-cpp/qwen3.5-4b-q4_k_m"`.
    fn name(&self) -> &str;
}

// ---------------------------------------------------------------------------
// Mock — always-on, no model file required.
// ---------------------------------------------------------------------------

/// A no-cost mock chat backend. Echoes the last user message and
/// pretends to be helpful. Useful for tests + when the operator
/// hasn't configured a real model.
#[derive(Debug, Default, Clone, Copy)]
pub struct MockChat;

#[async_trait]
impl Chat for MockChat {
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
        let last_user = messages
            .iter()
            .rev()
            .find(|m| m.role == ChatRole::User)
            .map_or("", |m| m.content.as_str());
        Ok(format!(
            "(mock chat — no model loaded) you said: {}\n\n\
             To get a real local Qwen3.5 chatbot, rebuild bowery-console with \
             `--features llm-llama-cpp` and re-launch. The binary will then \
             offer to download the GGUF on first run. See `docs/CONSOLE.md` \
             or press 8 (Help) for the full handbook.",
            last_user.lines().next().unwrap_or("")
        ))
    }

    fn name(&self) -> &'static str {
        "mock-chat"
    }
}

// ---------------------------------------------------------------------------
// Multi-template chat prompt rendering (ChatML / Qwen3.5 + Gemma 4).
// ---------------------------------------------------------------------------

/// Prompt template family selector for multi-turn chat backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChatPromptStyle {
    /// `ChatML` (`<|im_start|>role\n...<|im_end|>`) with Qwen3 / Qwen3.5's
    /// empty thinking block pre-closed (`<think>\n\n</think>\n\n`).
    #[default]
    ChatMlNoThink,
    /// Standard `ChatML` without a pre-closed `<think>` block.
    ChatMl,
    /// Gemma 4 native `<|turn>system` / `<|turn>user` / `<|turn>model`
    /// markers.
    Gemma4,
}

impl ChatPromptStyle {
    /// Pick a chat prompt template from the GGUF filename.
    #[must_use]
    pub fn for_model(model_path: &std::path::Path) -> Self {
        let stem = model_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if stem.contains("gemma") {
            Self::Gemma4
        } else if stem.contains("qwen3") || stem.contains("qwq") {
            Self::ChatMlNoThink
        } else {
            Self::ChatMl
        }
    }

    /// Render `messages` into a single prompt string for this template.
    #[must_use]
    pub fn render(self, messages: &[ChatMessage]) -> String {
        match self {
            Self::ChatMlNoThink => render_chatml_prompt(messages, true),
            Self::ChatMl => render_chatml_prompt(messages, false),
            Self::Gemma4 => render_gemma_prompt(messages),
        }
    }
}

/// Render a list of chat messages into a `ChatML` prompt.
///
/// Merges all `system` messages into a single leading `<|im_start|>system`
/// block, formats `user`/`assistant` turns with `<|im_start|>` /
/// `<|im_end|>`, and opens `<|im_start|>assistant\n`. When
/// `close_thinking` is `true`, appends `<think>\n\n</think>\n\n`
/// (matching the official Qwen3 / Qwen3.5 `chat_template.jinja` for
/// `enable_thinking=false`).
#[must_use]
pub fn render_chatml_prompt(messages: &[ChatMessage], close_thinking: bool) -> String {
    let mut out =
        String::with_capacity(messages.iter().map(|m| m.content.len() + 32).sum::<usize>() + 48);
    let mut system_parts: Vec<&str> = Vec::new();
    let mut rest: Vec<&ChatMessage> = Vec::with_capacity(messages.len());

    for msg in messages {
        if msg.role == ChatRole::System {
            let trimmed = msg.content.trim();
            if !trimmed.is_empty() {
                system_parts.push(trimmed);
            }
        } else {
            rest.push(msg);
        }
    }

    if !system_parts.is_empty() {
        out.push_str("<|im_start|>system\n");
        out.push_str(&system_parts.join("\n\n"));
        out.push_str("<|im_end|>\n");
    }

    for msg in rest {
        let role = match msg.role {
            ChatRole::User => "user",
            ChatRole::Assistant => "assistant",
            ChatRole::System => unreachable!(),
        };
        out.push_str("<|im_start|>");
        out.push_str(role);
        out.push('\n');
        out.push_str(msg.content.trim());
        out.push_str("<|im_end|>\n");
    }

    out.push_str("<|im_start|>assistant\n");
    if close_thinking {
        out.push_str("<think>\n\n</think>\n\n");
    }
    out
}

/// Strip leading reasoning blocks (`<think>…</think>` or Gemma 4
/// `<|channel>thought…<channel|>`) and trailing turn-stop markers
/// (`<|im_end|>`, `<|endoftext|>`, `<turn|>`, `<end_of_turn>`) emitted
/// as literal text.
#[must_use]
pub fn strip_chat_markers(s: &str) -> String {
    let mut body = s.trim_start();
    if let Some(rest) = body.strip_prefix("<think>")
        && let Some((_, after)) = rest.split_once("</think>")
    {
        body = after.trim_start();
    } else if let Some(rest) = body.strip_prefix("<|channel>thought")
        && let Some((_, after)) = rest.split_once("<channel|>")
    {
        body = after.trim_start();
    }

    let mut out = body.trim();
    loop {
        let prev = out;
        for marker in ["<|im_end|>", "<|endoftext|>", "<turn|>", "<end_of_turn>"] {
            out = out.trim_end().trim_end_matches(marker);
        }
        out = out.trim();
        if out.len() == prev.len() {
            break;
        }
    }
    out.to_string()
}

/// Render a list of chat messages into a Gemma 4 prompt. Per the
/// official Gemma 4 `tokenizer.chat_template` embedded in the GGUF:
///
/// ```text
/// <|turn>system
/// {content}<turn|>
/// <|turn>user
/// {content}<turn|>
/// <|turn>model
/// {content}<turn|>
/// ```
///
/// Leading/system messages are merged into a native `<|turn>system`
/// block, and the prompt ends with `<|turn>model\n` to open the
/// assistant generation turn.
#[must_use]
pub fn render_gemma_prompt(messages: &[ChatMessage]) -> String {
    let mut out =
        String::with_capacity(messages.iter().map(|m| m.content.len() + 32).sum::<usize>() + 32);
    let mut system_parts: Vec<&str> = Vec::new();
    let mut rest: Vec<&ChatMessage> = Vec::with_capacity(messages.len());

    for msg in messages {
        if msg.role == ChatRole::System {
            let trimmed = msg.content.trim();
            if !trimmed.is_empty() {
                system_parts.push(trimmed);
            }
        } else {
            rest.push(msg);
        }
    }

    if !system_parts.is_empty() {
        out.push_str("<|turn>system\n");
        out.push_str(&system_parts.join("\n\n"));
        out.push_str("<turn|>\n");
    }

    for msg in rest {
        let role = match msg.role {
            ChatRole::User => "user",
            ChatRole::Assistant => "model",
            ChatRole::System => unreachable!(),
        };
        out.push_str("<|turn>");
        out.push_str(role);
        out.push('\n');
        out.push_str(msg.content.trim());
        out.push_str("<turn|>\n");
    }

    // Open a model turn for Gemma 4 to continue from.
    out.push_str("<|turn>model\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_basic_user_only() {
        let p = render_gemma_prompt(&[ChatMessage::user("hello")]);
        assert!(p.contains("<|turn>user\nhello<turn|>\n"));
        assert!(p.ends_with("<|turn>model\n"));
    }

    #[test]
    fn render_system_as_native_turn() {
        let p = render_gemma_prompt(&[
            ChatMessage::system("you are bowery's helper"),
            ChatMessage::user("list ssh processes"),
        ]);
        assert!(p.starts_with("<|turn>system\nyou are bowery's helper<turn|>\n"));
        assert!(p.contains("<|turn>user\nlist ssh processes<turn|>\n"));
        assert!(p.ends_with("<|turn>model\n"));
    }

    #[test]
    fn render_multi_turn() {
        let p = render_gemma_prompt(&[
            ChatMessage::user("hi"),
            ChatMessage::assistant("hello"),
            ChatMessage::user("bye"),
        ]);
        assert!(p.contains("<|turn>user\nhi<turn|>\n"));
        assert!(p.contains("<|turn>model\nhello<turn|>\n"));
        assert!(p.contains("<|turn>user\nbye<turn|>\n"));
        assert!(p.ends_with("<|turn>model\n"));
    }

    #[tokio::test]
    async fn mock_chat_round_trips() {
        let chat = MockChat;
        let r = chat
            .complete(&[ChatMessage::user("hi there")])
            .await
            .unwrap();
        assert!(r.contains("hi there"));
    }

    #[test]
    fn chat_prompt_style_selects_by_filename() {
        use std::path::Path;
        assert_eq!(
            ChatPromptStyle::for_model(Path::new("/m/qwen3.5-4b-q4_k_m.gguf")),
            ChatPromptStyle::ChatMlNoThink
        );
        assert_eq!(
            ChatPromptStyle::for_model(Path::new("/m/Qwen3-0.6B-Q4_K_M.gguf")),
            ChatPromptStyle::ChatMlNoThink
        );
        assert_eq!(
            ChatPromptStyle::for_model(Path::new("/m/QwQ-32B.gguf")),
            ChatPromptStyle::ChatMlNoThink
        );
        assert_eq!(
            ChatPromptStyle::for_model(Path::new("/m/gemma-4-e2b-it-q4_k_m.gguf")),
            ChatPromptStyle::Gemma4
        );
        assert_eq!(
            ChatPromptStyle::for_model(Path::new("/m/phi-4-mini.gguf")),
            ChatPromptStyle::ChatMl
        );
    }

    #[test]
    fn render_chatml_with_and_without_closed_think() {
        let msgs = [
            ChatMessage::system("sys1"),
            ChatMessage::system("sys2"),
            ChatMessage::user("hi"),
            ChatMessage::assistant("hello"),
            ChatMessage::user("list procs"),
        ];
        let closed = render_chatml_prompt(&msgs, true);
        assert!(closed.starts_with("<|im_start|>system\nsys1\n\nsys2<|im_end|>\n"));
        assert!(closed.contains("<|im_start|>user\nhi<|im_end|>\n"));
        assert!(closed.contains("<|im_start|>assistant\nhello<|im_end|>\n"));
        assert!(closed.contains("<|im_start|>user\nlist procs<|im_end|>\n"));
        assert!(closed.ends_with("<|im_start|>assistant\n<think>\n\n</think>\n\n"));

        let open = render_chatml_prompt(&msgs, false);
        assert!(open.ends_with("<|im_start|>assistant\n"));
        assert!(!open.contains("<think>"));
    }

    #[test]
    fn strip_chat_markers_handles_qwen_and_gemma() {
        assert_eq!(
            strip_chat_markers("<think>\nplan\n</think>\n\nSELECT 1;<|im_end|>"),
            "SELECT 1;"
        );
        assert_eq!(
            strip_chat_markers("SELECT 1;<|im_end|>\n<|endoftext|>"),
            "SELECT 1;"
        );
        assert_eq!(
            strip_chat_markers("<|channel>thought\nplan\n<channel|>SELECT 1;<turn|>"),
            "SELECT 1;"
        );
        assert_eq!(strip_chat_markers("hello<end_of_turn>\n"), "hello");
        assert_eq!(strip_chat_markers("hello"), "hello");
    }
}
