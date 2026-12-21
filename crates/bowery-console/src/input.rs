//! Single-line input editor — the bottom prompt for the active
//! pane and for the `:command` palette. Multi-line editing is on
//! the C-4 wishlist; for now we keep it simple.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Default)]
pub(crate) struct InputState {
    pub(crate) buffer: String,
    pub(crate) cursor: usize,
    /// History (most recent at index 0). Walked with up/down arrow.
    pub(crate) history: Vec<String>,
    /// Index into `history` while walking; `None` = editing a new
    /// line that hasn't been committed yet.
    history_cursor: Option<usize>,
}

#[derive(Debug)]
pub(crate) enum InputAction {
    /// Bound to Enter — caller should treat the buffer as a
    /// completed line and process it. Returns the line and clears
    /// the editor.
    Submit(String),
    /// Bound to Esc — caller should cancel any modal it had open.
    Cancel,
    /// Editing happened; redraw and continue.
    Edited,
    /// No input action this key — caller may consume the key for
    /// pane-level navigation.
    Passthrough,
}

impl InputState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn clear(&mut self) {
        self.buffer.clear();
        self.cursor = 0;
        self.history_cursor = None;
    }

    /// Normalize pasted text for the single-line prompt: flatten newlines
    /// and tabs into single spaces, drop other control characters, and
    /// insert at the cursor without auto-submitting.
    pub(crate) fn insert_paste(&mut self, text: &str) -> bool {
        let mut cleaned = String::with_capacity(text.len());
        let mut last_was_space = false;
        for ch in text.chars() {
            if matches!(ch, '\r' | '\n' | '\t' | ' ') {
                if !last_was_space {
                    cleaned.push(' ');
                    last_was_space = true;
                }
            } else if !ch.is_control() {
                cleaned.push(ch);
                last_was_space = false;
            }
        }
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            return false;
        }
        let cursor = clamp_char_boundary(&self.buffer, self.cursor);
        self.buffer.insert_str(cursor, cleaned);
        self.cursor = cursor + cleaned.len();
        self.history_cursor = None;
        true
    }

    pub(crate) fn handle_key(&mut self, key: KeyEvent) -> InputAction {
        match (key.code, key.modifiers) {
            (KeyCode::Enter, KeyModifiers::NONE) => {
                let line = std::mem::take(&mut self.buffer);
                self.cursor = 0;
                self.history_cursor = None;
                if !line.is_empty() {
                    self.history.insert(0, line.clone());
                    self.history.truncate(500);
                }
                InputAction::Submit(line)
            }
            (KeyCode::Esc, _) => InputAction::Cancel,
            (KeyCode::Char('u'), KeyModifiers::CONTROL) => {
                if self.buffer.is_empty() {
                    InputAction::Passthrough
                } else {
                    self.clear();
                    InputAction::Edited
                }
            }
            (KeyCode::Char('a'), KeyModifiers::CONTROL) | (KeyCode::Home, _) => {
                self.cursor = 0;
                InputAction::Edited
            }
            (KeyCode::Char('e'), KeyModifiers::CONTROL) | (KeyCode::End, _) => {
                self.cursor = self.buffer.len();
                InputAction::Edited
            }
            (KeyCode::Backspace, _) => {
                let cursor = clamp_char_boundary(&self.buffer, self.cursor);
                if cursor > 0 {
                    let prev = prev_char_boundary(&self.buffer, cursor);
                    self.buffer.drain(prev..cursor);
                    self.cursor = prev;
                    InputAction::Edited
                } else {
                    InputAction::Passthrough
                }
            }
            (KeyCode::Delete, _) => {
                let cursor = clamp_char_boundary(&self.buffer, self.cursor);
                if cursor < self.buffer.len() {
                    let next = next_char_boundary(&self.buffer, cursor);
                    self.buffer.drain(cursor..next);
                    InputAction::Edited
                } else {
                    InputAction::Passthrough
                }
            }
            (KeyCode::Left, _) => {
                let cursor = clamp_char_boundary(&self.buffer, self.cursor);
                if cursor > 0 {
                    self.cursor = prev_char_boundary(&self.buffer, cursor);
                    InputAction::Edited
                } else {
                    InputAction::Passthrough
                }
            }
            (KeyCode::Right, _) => {
                let cursor = clamp_char_boundary(&self.buffer, self.cursor);
                if cursor < self.buffer.len() {
                    self.cursor = next_char_boundary(&self.buffer, cursor);
                    InputAction::Edited
                } else {
                    InputAction::Passthrough
                }
            }
            (KeyCode::Up, _) => self.history_step(1),
            (KeyCode::Down, _) => self.history_step(-1),
            (KeyCode::Char(c), m) if !m.contains(KeyModifiers::CONTROL) => {
                let cursor = clamp_char_boundary(&self.buffer, self.cursor);
                self.buffer.insert(cursor, c);
                self.cursor = cursor + c.len_utf8();
                InputAction::Edited
            }
            _ => InputAction::Passthrough,
        }
    }

    fn history_step(&mut self, dir: i32) -> InputAction {
        if self.history.is_empty() {
            return InputAction::Passthrough;
        }
        let new_cursor = match self.history_cursor {
            None if dir > 0 => Some(0),
            Some(i) if dir > 0 => Some((i + 1).min(self.history.len() - 1)),
            Some(0) if dir < 0 => None,
            Some(i) if dir < 0 => Some(i - 1),
            other => other,
        };
        self.history_cursor = new_cursor;
        if let Some(i) = new_cursor {
            self.buffer.clone_from(&self.history[i]);
            self.cursor = self.buffer.len();
        } else {
            self.buffer.clear();
            self.cursor = 0;
        }
        InputAction::Edited
    }
}

fn clamp_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    s[..idx].char_indices().next_back().map_or(0, |(i, _)| i)
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    s[idx..]
        .char_indices()
        .nth(1)
        .map_or(s.len(), |(offset, _)| idx + offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_paste_flattens_multiline_sql_and_strips_controls() {
        let mut input = InputState::new();
        assert!(input.insert_paste("SELECT a\r\n  FROM b\n\tWHERE c = 1;\x07\n"));
        assert_eq!(input.buffer, "SELECT a FROM b WHERE c = 1;");
        assert_eq!(input.cursor, input.buffer.len());
        assert!(!input.insert_paste("\n\r\t\x1b"));
    }

    #[test]
    fn utf8_cursor_navigation_and_deletion_are_safe() {
        let mut input = InputState::new();
        assert!(input.insert_paste("a—b…c"));
        let _ = input.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        let _ = input.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        let _ = input.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        assert_eq!(input.buffer, "a—…c");
        let _ = input.handle_key(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
        assert_eq!(input.buffer, "a—c");
        let _ = input.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL));
        assert_eq!(input.cursor, 0);
        let _ = input.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::CONTROL));
        assert_eq!(input.cursor, input.buffer.len());
        let _ = input.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert!(input.buffer.is_empty());
        assert_eq!(input.cursor, 0);
    }
}
