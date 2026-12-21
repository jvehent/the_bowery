//! Chat backend for the operator console — separate from the
//! agent-side [`crate::backend::LlmAnalyzer`] so the two surfaces
//! can evolve independently.
//!
//! Different from the analyzer:
//!
//! - **Multi-turn**: takes a list of [`ChatMessage`]s, returns the
//!   model's free-form reply.
//! - **No JSON contract**: the analyzer is wired to `parse_verdict`;
//!   the chat returns the raw text and lets the caller (the console
//!   `Chat` pane) decide how to interpret it.
//! - **Different prompt template family**: the agent is tuned for
//!   `Qwen3` `ChatML`; the operator chat targets Gemma's
//!   `<start_of_turn>` markers (per the Gemma 4 model card).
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

    /// Backend identifier — e.g. `"llama-cpp/gemma-4-e2b-it"`.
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
             To get a real Gemma 4 chatbot, rebuild bowery-console with \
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
// Gemma 4 prompt template renderer (standalone — usable from any
// chat backend that wants Gemma 4 chat formatting).
// ---------------------------------------------------------------------------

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
}
