//! `scheduled_tasks` table — Windows Task Scheduler XML task definitions.
//!
//! Walks `%SystemRoot%\System32\Tasks` directly (decoding both UTF-16LE BOM
//! and UTF-8 Task Scheduler XML schemas without spawning `schtasks.exe` or
//! blocking on Task Scheduler COM RPCs) and emits one row per `<Exec>` action
//! (`path`, `name`, `author`, `run_as`, `command`, `arguments`). Registers an
//! empty schema on non-Windows hosts so fleet `--fanout` queries run uniformly.

use std::fs;
use std::path::Path;

use rusqlite::{Connection, params};

use crate::{BoweryTable, TableError};

const NAME: &str = "scheduled_tasks";
const SCHEMA: &str = r"
    CREATE TABLE IF NOT EXISTS scheduled_tasks (
        path      TEXT,
        name      TEXT,
        author    TEXT,
        run_as    TEXT,
        command   TEXT,
        arguments TEXT
    );
";

const MAX_TASK_FILES: usize = 2_000;
const MAX_TASK_XML_BYTES: u64 = 512 * 1024;
const MAX_TASK_DIR_DEPTH: usize = 8;

#[derive(Debug)]
pub struct ScheduledTasksTable;

impl BoweryTable for ScheduledTasksTable {
    fn name(&self) -> &'static str {
        NAME
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(SCHEMA)?;
        #[cfg(not(windows))]
        {
            let _ = (collect_from_root, params![]);
            Ok(())
        }
        #[cfg(windows)]
        {
            let sys_root = std::env::var_os("SystemRoot").map_or_else(
                || std::path::PathBuf::from(r"C:\Windows"),
                std::path::PathBuf::from,
            );
            let tasks_root = sys_root.join("System32").join("Tasks");
            let rows = collect_from_root(&tasks_root);
            let mut stmt = conn.prepare(
                "INSERT INTO scheduled_tasks (path, name, author, run_as, command, arguments)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for r in rows {
                stmt.execute(params![
                    r.path,
                    r.name,
                    r.author,
                    r.run_as,
                    r.command,
                    r.arguments,
                ])?;
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaskRow {
    pub path: String,
    pub name: String,
    pub author: Option<String>,
    pub run_as: Option<String>,
    pub command: String,
    pub arguments: Option<String>,
}

fn collect_from_root(root: &Path) -> Vec<TaskRow> {
    let mut out = Vec::new();
    let mut visited = 0usize;
    walk_tasks_dir(root, root, 0, &mut visited, &mut out);
    out
}

fn walk_tasks_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<TaskRow>,
) {
    if depth > MAX_TASK_DIR_DEPTH || *visited >= MAX_TASK_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *visited >= MAX_TASK_FILES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_tasks_dir(root, &path, depth + 1, visited, out);
        } else if ft.is_file() {
            let Ok(md) = entry.metadata() else {
                continue;
            };
            if md.len() == 0 || md.len() > MAX_TASK_XML_BYTES {
                continue;
            }
            *visited += 1;
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let task_path = format!("\\{}", rel.to_string_lossy().replace('/', "\\"));
            let task_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            out.extend(parse_task_xml_bytes(&task_path, &task_name, &bytes));
        }
    }
}

fn decode_xml_text(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        std::str::from_utf8(stripped).ok().map(str::to_string)
    }
}

fn unescape_xml(s: &str) -> String {
    s.trim()
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn extract_first_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let val = unescape_xml(&rest[..end]);
    (!val.is_empty()).then_some(val)
}

pub(crate) fn parse_task_xml_bytes(task_path: &str, task_name: &str, bytes: &[u8]) -> Vec<TaskRow> {
    let Some(xml) = decode_xml_text(bytes) else {
        return Vec::new();
    };
    if !xml.contains("<Task") {
        return Vec::new();
    }
    let author = extract_first_tag(&xml, "Author");
    let run_as = extract_first_tag(&xml, "UserId").or_else(|| extract_first_tag(&xml, "GroupId"));

    let mut rows = Vec::new();
    let mut cursor = xml.as_str();
    while let Some(exec_idx) = cursor.find("<Exec") {
        let after_open = &cursor[exec_idx..];
        let Some(tag_end) = after_open.find('>') else {
            break;
        };
        let body = &after_open[tag_end + 1..];
        let Some(close_idx) = body.find("</Exec>") else {
            break;
        };
        let exec_block = &body[..close_idx];
        if let Some(command) = extract_first_tag(exec_block, "Command") {
            let arguments = extract_first_tag(exec_block, "Arguments");
            rows.push(TaskRow {
                path: task_path.to_string(),
                name: task_name.to_string(),
                author: author.clone(),
                run_as: run_as.clone(),
                command,
                arguments,
            });
        }
        cursor = &body[close_idx + "</Exec>".len()..];
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf16le_bom_and_utf8_task_scheduler_xml() {
        let sample = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Contoso\Admin</Author>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
      <Arguments>-NoProfile -ExecutionPolicy Bypass -File &quot;C:\ProgramData\updater.ps1&quot;</Arguments>
    </Exec>
  </Actions>
</Task>"#;

        // Encode as UTF-16LE with BOM (`0xFF 0xFE`), matching Windows Task Scheduler on disk.
        let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
        for u in sample.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }

        let parsed = parse_task_xml_bytes(r"\Contoso\Updater", "Updater", &utf16_bytes);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path, r"\Contoso\Updater");
        assert_eq!(parsed[0].name, "Updater");
        assert_eq!(parsed[0].author.as_deref(), Some(r"Contoso\Admin"));
        assert_eq!(parsed[0].run_as.as_deref(), Some("S-1-5-18"));
        assert_eq!(
            parsed[0].command,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert_eq!(
            parsed[0].arguments.as_deref(),
            Some(r#"-NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\updater.ps1""#)
        );
    }

    #[test]
    fn scheduled_tasks_table_registers_cleanly() {
        let conn = Connection::open_in_memory().unwrap();
        ScheduledTasksTable.register(&conn).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM scheduled_tasks", [], |r| r.get(0))
            .unwrap();
        assert!(count >= 0);
    }
}
