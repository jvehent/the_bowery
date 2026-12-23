//! Append-only per-agent event log — the local history behind
//! "what happened on this host between 14:20 and 14:40?".
//!
//! The baseline (`bowery-baseline`) stores *aggregates*: how many
//! times a sha has been seen, which parent spawned which child. That
//! answers "is this normal here?" but cannot reconstruct a timeline,
//! because the individual observations are folded away on write. This
//! store keeps the observations themselves.
//!
//! # Append-only, with a policy pruner
//!
//! The recording path only ever `INSERT`s — nothing updates or deletes a
//! row that has been written. The single exception is [`EventLog::prune`],
//! which drops the *oldest* rows to honour the retention policy. That is
//! a deliberate distinction: an operator can trust that a row they read
//! was never edited, while disk stays bounded. It is not tamper-proof
//! against a root-level attacker on the host — `seq` is monotonic so a
//! deletion is detectable as a gap, and making that evidence durable
//! means witnessing the chain off-box (see `DESIGN.md`).
//!
//! # Why its own `SQLite` file
//!
//! Separate from the baseline because the two have opposite profiles:
//! the baseline is small, hot, and read on every exec; the event log is
//! large, write-heavy, and read only during an investigation. Splitting
//! them keeps event-write volume from thrashing the baseline's page
//! cache, lets retention differ, and — most usefully — lets the SQL
//! surface `ATTACH` this file read-only and query it with real indexes
//! instead of copying it row by row.
//!
//! # Schema shape
//!
//! One wide table rather than a table per event kind. A timeline query
//! is the dominant access pattern (`WHERE ts_unix_ms BETWEEN ? AND ?
//! ORDER BY seq`), and that is a single scan over one table with one
//! index instead of a five-way `UNION ALL`. The cost is NULL columns for
//! fields that don't apply to a kind, which `SQLite` stores in ~1 byte
//! each.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use bowery_events::{Event, FileOp, NetFamily};
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

/// `seq` is `INTEGER PRIMARY KEY AUTOINCREMENT` — monotonic across the
/// life of the file and never reused, even after pruning, so a gap in
/// `seq` means rows were removed. `AUTOINCREMENT` (rather than plain
/// rowid) is what guarantees non-reuse.
///
/// Indexes are deliberately few: every index is a write amplifier, and
/// this table's write rate is its defining constraint. `ts_unix_ms`
/// serves time-range queries (the dominant investigative access) and the
/// retention pruner. `kind` serves "show me all network connections".
/// Anything else falls back to a scan, which is the right trade for a
/// table that is written constantly and read rarely.
const SCHEMA_V1: &str = "
CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix_ms   INTEGER NOT NULL,
    kind         TEXT    NOT NULL,
    pid          INTEGER,
    ppid         INTEGER,
    uid          INTEGER,
    comm         TEXT,
    exe_path     TEXT,
    args         TEXT,
    exit_code    INTEGER,
    net_family   TEXT,
    dst_addr     TEXT,
    dst_port     INTEGER,
    local_port   INTEGER,
    local_addr   TEXT,
    direction    TEXT,
    path         TEXT,
    file_op      TEXT,
    open_flags   INTEGER
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_unix_ms);
CREATE INDEX IF NOT EXISTS idx_events_kind_ts ON events(kind, ts_unix_ms);
";

#[derive(Debug, Error)]
pub enum Error {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("io error on event log path {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

/// Kind discriminator written to the `kind` column.
///
/// These strings are an operator-facing API — they appear in every
/// `WHERE kind = '…'` an operator writes — so they are spelled out
/// explicitly rather than derived from the Rust variant names, which are
/// free to change.
pub const KIND_EXEC: &str = "exec";
pub const KIND_EXIT: &str = "exit";
pub const KIND_CONNECT: &str = "connect";
pub const KIND_FILE_OPEN: &str = "file_open";
pub const KIND_FILE_CHANGE: &str = "file_change";
/// An access the agent both matched against a watch rule *and* managed
/// to attribute to a binary.
///
/// Distinct from `file_open`, which carries `comm` and no `exe_path`:
/// resolving the exe for every write-intent open on the host would put
/// a readlink on the hottest path the agent has. Rule-matched accesses
/// are rare enough to enrich, and they are the only ones a peer is ever
/// asked about.
///
/// Recorded whether or not the access produced an alert. The
/// corroboration question is "does this happen on your host", not "is
/// it a finding there" — a peer whose own `sshd` is sanctioned must
/// still be able to say that its `sshd` reads host keys.
pub const KIND_FILE_ACCESS: &str = "file_access";
/// A kernel module entering the running kernel.
pub const KIND_MODULE_LOAD: &str = "module_load";
/// One process taking control of another.
pub const KIND_PTRACE: &str = "ptrace";

/// Retention policy. Both bounds apply; whichever bites first wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// Drop rows older than this many seconds. `0` disables the age bound.
    pub max_age_secs: u64,
    /// Drop oldest rows beyond this count. `0` disables the size bound.
    ///
    /// This is the bound that actually protects a small disk. Age alone
    /// is unbounded in the bad case — an exec storm can write more in an
    /// hour than a quiet week.
    pub max_rows: u64,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_age_secs: 7 * 24 * 3600,
            max_rows: 500_000,
        }
    }
}

/// What the store currently holds. Surfaced over SQL so an operator can
/// tell "nothing happened" from "we stopped recording" — a silent sensor
/// is the failure mode that matters most in an EDR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub rows: u64,
    pub oldest_ts_unix_ms: Option<u64>,
    pub newest_ts_unix_ms: Option<u64>,
    /// Highest `seq` ever assigned. Compared against `rows`, the
    /// difference is how many rows retention has reclaimed.
    pub highest_seq: u64,
}

/// One outbound connection matching a peer's correlation query.
///
/// The process fields are the point: the accepting host can never know
/// them, so this is the only way an inbound connection gets attributed
/// to something that ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionMatch {
    pub ts_unix_ms: u64,
    pub pid: u32,
    pub comm: String,
    pub exe_path: String,
}

/// What a host can say about one `(exe, path)` access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessEvidence {
    /// This host recorded exactly that.
    Seen,
    /// This host attributes accesses, and has no record of this one.
    NotSeen,
    /// This host has attributed no access at all in the window, so its
    /// silence is not evidence of anything.
    CannotAttribute,
}

/// How routinely a host does something, across everything it retains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessHabit {
    /// Times recorded. Never zero — absence is `None`.
    pub count: u64,
    /// When it last happened.
    pub last_unix_ms: u64,
}

/// Compact summary of one recent event drawn from [`EventLog::recent_process_window`]
/// for feeding a bounded behavioral timeline to the local LLM triage stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentEventSummary {
    pub ts_unix_ms: u64,
    pub kind: String,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub comm: Option<String>,
    pub detail: String,
}

impl RecentEventSummary {
    /// Format as a single concise prompt line relative to `ref_ts_unix_ms`.
    #[must_use]
    pub fn format_for_prompt(&self, ref_ts_unix_ms: u64) -> String {
        let delta_s = ref_ts_unix_ms.saturating_sub(self.ts_unix_ms) / 1000;
        let pid_str = self.pid.map_or_else(String::new, |p| format!(" pid={p}"));
        let comm_str = self
            .comm
            .as_deref()
            .filter(|c| !c.is_empty())
            .map_or_else(String::new, |c| format!(" ({c})"));
        format!(
            "[t-{delta_s}s] {}{pid_str}{comm_str} {}",
            self.kind, self.detail
        )
    }
}

/// Pre-encoded wide-table row for [`EventLog::append_raw_rows`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawEventRow {
    pub ts_unix_ms: i64,
    pub kind: String,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub comm: Option<String>,
    pub exe_path: Option<String>,
    pub args: Option<String>,
    pub exit_code: Option<i32>,
    pub net_family: Option<String>,
    pub dst_addr: Option<String>,
    pub dst_port: Option<u16>,
    pub local_port: Option<u16>,
    pub local_addr: Option<String>,
    pub direction: Option<String>,
    pub path: Option<String>,
    pub file_op: Option<String>,
    pub open_flags: Option<i32>,
}

/// Append-only event store.
#[derive(Debug)]
pub struct EventLog {
    inner: Mutex<Connection>,
    path: PathBuf,
}

impl EventLog {
    /// Open or create an event log at `path`, creating parent
    /// directories as needed.
    ///
    /// Parent directories created here receive mode `0700`, and the
    /// `SQLite` database plus its `-wal`/`-shm` sidecars are created or
    /// tightened to mode `0600` (`O_NOFOLLOW`) so local unprivileged
    /// users cannot read recorded `argv` secrets or poison telemetry.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_private_dir_all(parent).map_err(|source| Error::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        ensure_private_db_file(&path).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        let conn = Connection::open(&path)?;
        let out = Self::initialise(conn, path.clone())?;
        tighten_sqlite_sidecars(&path);
        Ok(out)
    }

    /// In-memory log, for tests.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::initialise(conn, PathBuf::from(":memory:"))
    }

    fn initialise(conn: Connection, path: PathBuf) -> Result<Self> {
        // `synchronous = NORMAL` under WAL: a crash can lose the last
        // few commits but cannot corrupt the file. For telemetry that is
        // the right trade — `FULL` would fsync per batch and make the
        // write rate a disk-latency problem, which on an SD-card-backed
        // Pi is the difference between usable and not.
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        conn.execute_batch(SCHEMA_V1)?;
        Self::migrate(&conn)?;
        Ok(Self {
            inner: Mutex::new(conn),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Raw connection handle, for tests that need to corrupt the schema
    /// to exercise write-failure paths.
    #[doc(hidden)]
    pub fn conn_for_test(&self) -> &Mutex<Connection> {
        &self.inner
    }

    /// Add columns introduced after a log file was first created.
    ///
    /// `CREATE TABLE IF NOT EXISTS` is a no-op on an existing table, so
    /// adding a column to `SCHEMA_V1` alone silently leaves every
    /// already-deployed agent on the old shape — and then every INSERT
    /// naming the new column fails, which stops history recording dead
    /// on exactly the hosts that have the most of it. That is not
    /// hypothetical: it happened.
    ///
    /// `ALTER TABLE ... ADD COLUMN` is metadata-only in `SQLite` for a
    /// nullable column with no default, so this is O(1) regardless of
    /// how many rows the log holds.
    fn migrate(conn: &Connection) -> Result<()> {
        // Columns added after the initial schema. Append here — never
        // reorder or remove, since the point is to reconcile with files
        // written by older builds.
        const ADDED: &[(&str, &str)] = &[
            ("local_port", "INTEGER"),
            ("direction", "TEXT"),
            ("local_addr", "TEXT"),
        ];

        let mut present = std::collections::HashSet::new();
        {
            let mut stmt = conn.prepare("PRAGMA table_info(events)")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for name in rows {
                present.insert(name?);
            }
        }
        for (name, ty) in ADDED {
            if !present.contains(*name) {
                conn.execute_batch(&format!("ALTER TABLE events ADD COLUMN {name} {ty};"))?;
            }
        }
        Ok(())
    }

    /// Append a batch of events in one transaction.
    ///
    /// Batched rather than per-event because a transaction commit is the
    /// expensive part: at exec-storm rates, per-event commits dominate
    /// and the writer becomes the bottleneck that drops events.
    pub fn append_batch(&self, events: &[Event]) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO events
                    (ts_unix_ms, kind, pid, ppid, uid, comm, exe_path, args,
                     exit_code, net_family, dst_addr, dst_port, local_port, local_addr,
                     direction, path, file_op, open_flags)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                         ?15, ?16, ?17, ?18)",
            )?;
            for event in events {
                // A fork record is a live attribution hint consumed
                // within milliseconds — the pid it names has usually
                // exec'd or exited before anything could query it — and
                // one row per fork would roughly double this log to
                // store what nothing reads back.
                if matches!(event, Event::Fork(_)) {
                    continue;
                }
                let r = Row::from_event(event);
                stmt.execute(params![
                    r.ts_unix_ms,
                    r.kind,
                    r.pid,
                    r.ppid,
                    r.uid,
                    r.comm,
                    r.exe_path,
                    r.args,
                    r.exit_code,
                    r.net_family,
                    r.dst_addr,
                    r.dst_port,
                    r.local_port,
                    r.local_addr,
                    r.direction,
                    r.path,
                    r.file_op,
                    r.open_flags,
                ])?;
            }
        }
        tx.commit()?;
        Ok(events.len())
    }

    /// Append pre-encoded [`RawEventRow`] observations (for example mirrored
    /// edge-host batches on a trusted bridge) in a single transaction.
    pub fn append_raw_rows(&self, rows: &[RawEventRow]) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO events
                    (ts_unix_ms, kind, pid, ppid, uid, comm, exe_path, args,
                     exit_code, net_family, dst_addr, dst_port, local_port, local_addr,
                     direction, path, file_op, open_flags)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                         ?15, ?16, ?17, ?18)",
            )?;
            for r in rows {
                stmt.execute(params![
                    r.ts_unix_ms,
                    r.kind,
                    r.pid,
                    r.ppid,
                    r.uid,
                    r.comm,
                    r.exe_path,
                    r.args,
                    r.exit_code,
                    r.net_family,
                    r.dst_addr,
                    r.dst_port,
                    r.local_port,
                    r.local_addr,
                    r.direction,
                    r.path,
                    r.file_op,
                    r.open_flags,
                ])?;
            }
        }
        tx.commit()?;
        Ok(rows.len())
    }

    /// Enforce `retention`, dropping oldest-first. Returns how many rows
    /// were reclaimed.
    ///
    /// Runs on a timer rather than per-insert: a `DELETE` on every append
    /// would double the write cost and defeat the batching above.
    pub fn prune(&self, retention: Retention) -> Result<u64> {
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let tx = conn.unchecked_transaction()?;
        let mut removed = 0u64;

        if retention.max_age_secs > 0 {
            let now_ms = now_unix_ms();
            let cutoff = now_ms.saturating_sub(retention.max_age_secs.saturating_mul(1000));
            let n = tx.execute(
                "DELETE FROM events WHERE ts_unix_ms < ?1",
                params![i64::try_from(cutoff).unwrap_or(i64::MAX)],
            )?;
            removed += n as u64;
        }

        if retention.max_rows > 0 {
            // Delete by `seq` rather than by timestamp: `seq` is the true
            // append order, and clock steps (NTP, a VM resuming) can make
            // `ts_unix_ms` non-monotonic. Trimming by time under a
            // backwards step would delete the wrong rows.
            let n = tx.execute(
                "DELETE FROM events WHERE seq <= (
                     SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?1
                 )",
                params![i64::try_from(retention.max_rows).unwrap_or(i64::MAX)],
            )?;
            removed += n as u64;
        }

        tx.commit()?;
        Ok(removed)
    }

    /// Current contents, for the coverage-telemetry SQL view.
    pub fn stats(&self) -> Result<Stats> {
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let rows: u64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| {
            r.get::<_, i64>(0).map(|v| u64::try_from(v).unwrap_or(0))
        })?;
        let (oldest, newest): (Option<i64>, Option<i64>) = conn.query_row(
            "SELECT MIN(ts_unix_ms), MAX(ts_unix_ms) FROM events",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        // `sqlite_sequence` only has a row once something has been
        // inserted, so a fresh log legitimately has no entry.
        let highest_seq: u64 = conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'events'",
                [],
                |r| r.get::<_, i64>(0).map(|v| u64::try_from(v).unwrap_or(0)),
            )
            .optional()?
            .unwrap_or(0);
        Ok(Stats {
            rows,
            oldest_ts_unix_ms: oldest.map(|v| u64::try_from(v).unwrap_or(0)),
            newest_ts_unix_ms: newest.map(|v| u64::try_from(v).unwrap_or(0)),
            highest_seq,
        })
    }

    /// Does this log's history reach back to `ts_unix_ms`?
    ///
    /// This is the guard that separates *"I did not make that
    /// connection"* from *"I would not have recorded it either way"* —
    /// two answers a correlating peer must never confuse, because the
    /// first raises an alert and the second is worthless.
    ///
    /// Without it, every freshly-installed agent denies every
    /// connection made before it was installed, and every agent whose
    /// retention has trimmed the window denies whatever fell off the
    /// end. Those denials are indistinguishable from the real finding,
    /// and there would be enough of them to teach an operator to ignore
    /// the alert entirely.
    ///
    /// The oldest row of *any* kind is the proxy, not the oldest
    /// connect row: a log holding an exec from before the window proves
    /// the recorder was alive then, whereas a host can legitimately go
    /// hours without an outbound connection. It cannot detect a sensor
    /// that was running but blind to connects specifically (the eBPF
    /// version-skew failure) — nothing in the log can.
    ///
    /// Cheap: `MIN` over the `ts_unix_ms` index, unlike [`Self::stats`],
    /// which counts rows.
    ///
    /// # Errors
    ///
    /// Propagates `SQLite` failures. An empty log returns `false` — it
    /// covers nothing.
    pub fn covers_since(&self, ts_unix_ms: u64) -> Result<bool> {
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let oldest: Option<i64> =
            conn.query_row("SELECT MIN(ts_unix_ms) FROM events", [], |r| r.get(0))?;
        Ok(match oldest {
            Some(oldest) => u64::try_from(oldest).unwrap_or(0) <= ts_unix_ms,
            None => false,
        })
    }

    /// Find an outbound connection this host made to `addr:port` within
    /// a time window.
    ///
    /// This answers the one question a peer is allowed to ask: *"did you
    /// connect to me?"*. The caller is expected to have already checked
    /// that `addr` belongs to the asker — see the responder — because
    /// the privacy property depends on it: a peer only learns about
    /// traffic it was already party to, since it observed the inbound
    /// side itself.
    ///
    /// Matched on (address, port, time) rather than a full 4-tuple
    /// because `local_port` is 0 for outbound events: the kernel has not
    /// assigned a source port at `TCP_CLOSE -> TCP_SYN_SENT`. A 4-tuple
    /// match would look more precise and never fire.
    pub fn find_outbound_to(
        &self,
        addr: &str,
        port: u16,
        window_start_unix_ms: u64,
        window_end_unix_ms: u64,
    ) -> Result<Option<ConnectionMatch>> {
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let found = conn
            .query_row(
                "SELECT ts_unix_ms, pid, comm, exe_path FROM events
                 WHERE kind = ?1 AND direction = 'out'
                   AND dst_addr = ?2 AND dst_port = ?3
                   AND ts_unix_ms BETWEEN ?4 AND ?5
                 ORDER BY seq DESC LIMIT 1",
                params![
                    KIND_CONNECT,
                    addr,
                    i64::from(port),
                    i64::try_from(window_start_unix_ms).unwrap_or(0),
                    i64::try_from(window_end_unix_ms).unwrap_or(i64::MAX),
                ],
                |row| {
                    Ok(ConnectionMatch {
                        ts_unix_ms: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        pid: u32::try_from(row.get::<_, i64>(1).unwrap_or(0)).unwrap_or(0),
                        comm: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        exe_path: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    })
                },
            )
            .optional()?;
        Ok(found)
    }

    /// What this host can honestly say about `exe` touching `path`.
    ///
    /// Three answers, not two. The distinction is the whole point: a
    /// host that cannot attribute file opens to a binary must not say
    /// "that does not happen here", because it does not know. That is
    /// the same rule `covers_since` applies to the time window, applied
    /// to attribution.
    ///
    /// # Errors
    /// Propagates `SQLite` failures.
    pub fn file_access_evidence(
        &self,
        exe: &str,
        // Other paths this host holds the same program at, tried after
        // the exact one. Empty means "exact match only".
        also_exe: &[&str],
        path: &str,
        is_read: bool,
        window_start_unix_ms: u64,
        window_end_unix_ms: u64,
    ) -> Result<AccessEvidence> {
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let op = if is_read { "read" } else { "write" };
        let start = i64::try_from(window_start_unix_ms).unwrap_or(0);
        let end = i64::try_from(window_end_unix_ms).unwrap_or(i64::MAX);

        // Exact exe path first, then any of `also_exe` — the other
        // paths this host has for the *same program*.
        //
        // Matching only the exact path asks "does your copy of this
        // software, installed exactly where mine is, touch this file".
        // Two hosts running the same daemon from different prefixes, or
        // one where the binary moved between releases, answer no to a
        // question they could have answered yes to. The asker supplies
        // the alternatives; this side does not guess.
        let mut candidates: Vec<&str> = vec![exe];
        candidates.extend(also_exe.iter().copied());
        let mut seen: Option<i64> = None;
        for candidate in &candidates {
            seen = conn
                .query_row(
                    "SELECT 1 FROM events
                     WHERE kind = ?1 AND exe_path = ?2 AND path = ?3 AND file_op = ?4
                       AND ts_unix_ms BETWEEN ?5 AND ?6
                     LIMIT 1",
                    params![KIND_FILE_ACCESS, candidate, path, op, start, end],
                    |row| row.get(0),
                )
                .optional()?;
            if seen.is_some() {
                break;
            }
        }
        if seen.is_some() {
            return Ok(AccessEvidence::Seen);
        }

        // Can this host attribute accesses *at all* in this window? If
        // it has attributed none, its silence says nothing about the
        // question — an agent that started after every daemon it would
        // need to name is exactly that case, and it is the common one.
        let any: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM events
                 WHERE kind = ?1 AND ts_unix_ms BETWEEN ?2 AND ?3 LIMIT 1",
                params![KIND_FILE_ACCESS, start, end],
                |row| row.get(0),
            )
            .optional()?;
        Ok(if any.is_some() {
            AccessEvidence::NotSeen
        } else {
            AccessEvidence::CannotAttribute
        })
    }

    /// How often this host has done the same thing, over everything it
    /// still retains.
    ///
    /// `None` when it has no record of it at all.
    ///
    /// # Why the window is deliberately absent
    ///
    /// [`Self::file_access_evidence`] answers "did you see this *in my
    /// window*", which is the right question for a connection and the
    /// wrong one for a habit. Package upgrades, log rotation, backup
    /// jobs and certificate renewals are all staggered across a fleet
    /// on purpose — systemd randomises timer delays precisely so hosts
    /// do not act in lockstep — so a peer that does exactly the same
    /// thing every day answers "not in your window" and the asker reads
    /// a denial.
    ///
    /// Measured on otter1: 12 file.access rounds, 0 corroborated, 13
    /// denied. The denials were scheduling, not evidence.
    ///
    /// # Errors
    /// Propagates `SQLite` failures.
    pub fn file_access_habit(
        &self,
        exe: &str,
        also_exe: &[&str],
        path: &str,
        is_read: bool,
    ) -> Result<Option<AccessHabit>> {
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let op = if is_read { "read" } else { "write" };
        let mut candidates: Vec<&str> = vec![exe];
        candidates.extend(also_exe.iter().copied());
        for candidate in &candidates {
            let row: Option<(i64, Option<i64>)> = conn
                .query_row(
                    "SELECT COUNT(*), MAX(ts_unix_ms) FROM events
                     WHERE kind = ?1 AND exe_path = ?2 AND path = ?3 AND file_op = ?4",
                    params![KIND_FILE_ACCESS, candidate, path, op],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((count, Some(last))) = row
                && count > 0
            {
                return Ok(Some(AccessHabit {
                    count: u64::try_from(count).unwrap_or(u64::MAX),
                    last_unix_ms: u64::try_from(last).unwrap_or(0),
                }));
            }
        }
        Ok(None)
    }

    /// Record an access that matched a watch rule and whose binary we
    /// resolved.
    ///
    /// # Errors
    /// Propagates `SQLite` failures.
    pub fn record_file_access(
        &self,
        pid: u32,
        comm: &str,
        exe: &str,
        path: &str,
        is_read: bool,
        ts: SystemTime,
    ) -> Result<()> {
        let ts_ms = i64::try_from(
            ts.duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(i64::MAX);
        let conn = self.inner.lock().expect("event log mutex poisoned");
        conn.execute(
            "INSERT INTO events (ts_unix_ms, kind, pid, comm, exe_path, path, file_op)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                ts_ms,
                KIND_FILE_ACCESS,
                i64::from(pid),
                comm,
                exe,
                path,
                if is_read { "read" } else { "write" },
            ],
        )?;
        Ok(())
    }

    /// Return up to `limit` (clamped to `1..=12`) recent events since
    /// `since_unix_ms` involving `pid` (as actor or parent) or `ppid` (as actor),
    /// ordered chronologically (oldest → newest).
    ///
    /// Uses `idx_events_ts` so a bounded 60-second window stays cheap even on
    /// busy hosts and Raspberry Pis.
    pub fn recent_process_window(
        &self,
        pid: u32,
        parent_pid: Option<u32>,
        since_unix_ms: u64,
        limit: usize,
    ) -> Result<Vec<RecentEventSummary>> {
        let clamped_limit = i64::try_from(limit.clamp(1, 12)).unwrap_or(12);
        let since_i64 = i64::try_from(since_unix_ms).unwrap_or(i64::MAX);
        let actor_id = i64::from(pid);
        let parent_filter = parent_pid.filter(|&p| p > 0).map(i64::from);
        let conn = self.inner.lock().expect("event log mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT ts_unix_ms, kind, pid, ppid, comm, exe_path, args,
                    direction, dst_addr, dst_port, path, file_op, exit_code
             FROM events
             WHERE ts_unix_ms >= ?1
               AND (pid = ?2 OR ppid = ?2 OR (?3 IS NOT NULL AND pid = ?3))
             ORDER BY seq DESC
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(
                params![since_i64, actor_id, parent_filter, clamped_limit],
                |r| {
                    let ts_raw: i64 = r.get(0)?;
                    let kind: String = r.get(1)?;
                    let row_actor: Option<i64> = r.get(2)?;
                    let row_parent: Option<i64> = r.get(3)?;
                    let comm: Option<String> = r.get(4)?;
                    let exe_path: Option<String> = r.get(5)?;
                    let args: Option<String> = r.get(6)?;
                    let direction: Option<String> = r.get(7)?;
                    let dst_addr: Option<String> = r.get(8)?;
                    let dst_port: Option<i64> = r.get(9)?;
                    let path: Option<String> = r.get(10)?;
                    let file_op: Option<String> = r.get(11)?;
                    let exit_code: Option<i64> = r.get(12)?;

                    let detail = format_recent_detail(
                        &kind,
                        exe_path.as_deref(),
                        args.as_deref(),
                        direction.as_deref(),
                        dst_addr.as_deref(),
                        dst_port,
                        path.as_deref(),
                        file_op.as_deref(),
                        exit_code,
                    );
                    Ok(RecentEventSummary {
                        ts_unix_ms: u64::try_from(ts_raw).unwrap_or(0),
                        kind,
                        pid: row_actor.and_then(|v| u32::try_from(v).ok()),
                        ppid: row_parent.and_then(|v| u32::try_from(v).ok()),
                        comm,
                        detail,
                    })
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut out = rows;
        out.reverse();
        Ok(out)
    }

    /// Checkpoint the WAL into the main file.
    ///
    /// This is about bounding WAL growth, *not* visibility: a read-only
    /// attach does see un-checkpointed rows, because the reader shares
    /// the `-shm` index with the writer (same uid — the agent queries
    /// its own log in-process). `tests/attach_probe.rs` pins that
    /// behaviour, since the opposite would make the checkpoint interval
    /// a query-lag window.
    ///
    /// Without periodic checkpoints a busy agent's WAL grows unbounded
    /// between restarts, which is its own disk-exhaustion bug.
    pub fn checkpoint(&self) -> Result<()> {
        let conn = self.inner.lock().expect("event log mutex poisoned");
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
        Ok(())
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

#[allow(clippy::too_many_arguments)]
fn format_recent_detail(
    kind: &str,
    exe_path: Option<&str>,
    args: Option<&str>,
    direction: Option<&str>,
    dst_addr: Option<&str>,
    dst_port: Option<i64>,
    path: Option<&str>,
    file_op: Option<&str>,
    exit_code: Option<i64>,
) -> String {
    match kind {
        KIND_EXEC => {
            let exe = exe_path.unwrap_or("<unknown>");
            if let Some(a) = args.filter(|a| !a.is_empty()) {
                format!("{exe} {}", truncate_chars(a, 80))
            } else {
                exe.to_string()
            }
        }
        KIND_CONNECT => {
            let dir = direction.unwrap_or("?");
            let addr = dst_addr.unwrap_or("?");
            let port = dst_port.unwrap_or(0);
            format!("{dir} {addr}:{port}")
        }
        KIND_FILE_OPEN | KIND_FILE_ACCESS | KIND_FILE_CHANGE => {
            let op = file_op.unwrap_or("access");
            let p = path.unwrap_or("?");
            format!("{op} {}", truncate_chars(p, 96))
        }
        KIND_PTRACE => path.unwrap_or("ptrace").to_string(),
        KIND_MODULE_LOAD => path.or(exe_path).unwrap_or("module").to_string(),
        KIND_EXIT => format!("code={}", exit_code.unwrap_or(0)),
        _ => path.or(exe_path).unwrap_or("").to_string(),
    }
}

/// Flattened column values for one event.
struct Row {
    ts_unix_ms: i64,
    kind: &'static str,
    pid: Option<i64>,
    ppid: Option<i64>,
    uid: Option<i64>,
    comm: Option<String>,
    exe_path: Option<String>,
    args: Option<String>,
    exit_code: Option<i64>,
    net_family: Option<&'static str>,
    dst_addr: Option<String>,
    dst_port: Option<i64>,
    local_port: Option<i64>,
    local_addr: Option<String>,
    direction: Option<&'static str>,
    path: Option<String>,
    file_op: Option<&'static str>,
    open_flags: Option<i64>,
}

impl Row {
    #[allow(clippy::too_many_lines)] // one match arm per Event variant
    fn from_event(event: &Event) -> Self {
        let ts = system_time_to_unix_ms(event.timestamp());
        let mut r = Self {
            ts_unix_ms: ts,
            kind: KIND_EXEC,
            pid: None,
            ppid: None,
            uid: None,
            comm: None,
            exe_path: None,
            args: None,
            exit_code: None,
            net_family: None,
            dst_addr: None,
            dst_port: None,
            local_port: None,
            local_addr: None,
            direction: None,
            path: None,
            file_op: None,
            open_flags: None,
        };
        match event {
            // Never reached: filtered in `append_batch` before this is
            // called. Kept exhaustive so a new event type fails the
            // build here rather than silently writing an empty row.
            Event::Fork(_) => {}
            Event::ProcessExec(e) => {
                r.kind = KIND_EXEC;
                r.pid = Some(i64::from(e.pid));
                r.ppid = Some(i64::from(e.ppid));
                r.uid = Some(i64::from(e.uid));
                r.comm = Some(e.comm.clone());
                r.exe_path = e.exe_path.as_ref().map(|p| p.display().to_string());
                // Shell-ish joining, not a faithful re-quote: this column
                // is for reading and `LIKE` matching, and callers that
                // need exact argv should not round-trip through it.
                r.args = Some(e.args.join(" "));
            }
            Event::ProcessExit(e) => {
                r.kind = KIND_EXIT;
                r.pid = Some(i64::from(e.pid));
                r.exit_code = Some(i64::from(e.exit_code));
            }
            Event::NetworkConnect(e) => {
                r.kind = KIND_CONNECT;
                r.pid = Some(i64::from(e.pid));
                if !e.comm.is_empty() {
                    r.comm = Some(e.comm.clone());
                }
                r.net_family = Some(match e.family {
                    NetFamily::V4 => "v4",
                    NetFamily::V6 => "v6",
                });
                r.dst_addr = Some(e.daddr.to_string());
                r.dst_port = Some(i64::from(e.dport));
                r.local_port = Some(i64::from(e.local_port));
                r.local_addr = Some(e.local_addr.to_string());
                r.direction = Some(e.direction.label());
            }
            Event::FileOpen(e) => {
                r.kind = KIND_FILE_OPEN;
                r.pid = Some(i64::from(e.pid));
                r.comm = Some(e.comm.clone());
                // A truncated path is marked in the row itself rather
                // than silently stored short: an investigator matching
                // on a prefix needs to know the tail is missing.
                r.path = Some(if e.truncated {
                    format!("{}\u{2026}", e.path.display())
                } else {
                    e.path.display().to_string()
                });
                r.open_flags = Some(i64::from(e.flags));
            }
            Event::Ptrace(e) => {
                r.kind = KIND_PTRACE;
                r.pid = Some(i64::from(e.pid));
                r.comm = Some(e.comm.clone());
                // The target goes in `ppid`: it is the other process in
                // the relationship, which is what that column already
                // means for an exec.
                r.ppid = Some(i64::from(e.target_pid));
                r.open_flags = Some(i64::from(e.request));
            }
            Event::ModuleLoad(e) => {
                r.kind = KIND_MODULE_LOAD;
                r.pid = Some(i64::from(e.pid));
                r.comm = Some(e.comm.clone());
                // The module name goes in `path`: it is what an operator
                // greps for, and a module has no path the kernel reports.
                r.path = Some(e.name.clone());
                // Taints in `open_flags` rather than a new column — a
                // bitmask is a bitmask, and the alternative is widening
                // a table that is already mostly NULLs.
                r.open_flags = Some(i64::from(e.taints));
            }
            Event::FileChange(e) => {
                r.kind = KIND_FILE_CHANGE;
                r.path = Some(e.path.display().to_string());
                r.file_op = Some(match e.op {
                    FileOp::Modify => "modify",
                    FileOp::Attrib => "attrib",
                    FileOp::Delete => "delete",
                    FileOp::Move => "move",
                    FileOp::Create => "create",
                });
            }
            Event::FileMut(e) => {
                r.kind = match e.op {
                    bowery_events::FileMutOp::Rename => "file_rename",
                    bowery_events::FileMutOp::Unlink => "file_unlink",
                    bowery_events::FileMutOp::ChmodSetid => "file_chmod",
                };
                r.pid = Some(i64::from(e.pid));
                r.comm = Some(e.comm.clone());
                r.path = Some(if e.truncated {
                    format!("{}\u{2026}", e.path.display())
                } else {
                    e.path.display().to_string()
                });
                r.file_op = Some(e.op.label());
                r.open_flags = Some(i64::from(e.mode));
            }
        }
        r
    }
}

fn system_time_to_unix_ms(ts: SystemTime) -> i64 {
    ts.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::time::Duration;

    use bowery_events::{FileChange, NetworkConnect, ProcessExec, ProcessExit};

    use super::*;

    fn exec_at(pid: u32, ts: SystemTime) -> Event {
        Event::ProcessExec(ProcessExec {
            pid,
            ppid: 1,
            parent_comm: String::new(),
            uid: 0,
            comm: "sh".into(),
            exe_path: Some(PathBuf::from("/bin/sh")),
            args: vec!["-c".into(), "id".into()],
            ts,
        })
    }

    #[test]
    fn every_event_kind_round_trips_into_its_columns() {
        let log = EventLog::open_in_memory().unwrap();
        let now = SystemTime::now();
        let n = log
            .append_batch(&[
                exec_at(100, now),
                Event::ProcessExit(ProcessExit {
                    pid: 100,
                    exit_code: 3,
                    ts: now,
                }),
                Event::NetworkConnect(NetworkConnect {
                    pid: 100,
                    comm: String::new(),
                    family: NetFamily::V4,
                    daddr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
                    local_addr: "0.0.0.0".parse().unwrap(),
                    dport: 4444,
                    local_port: 51000,
                    direction: bowery_events::NetDirection::Outbound,
                    ts: now,
                }),
                Event::FileChange(FileChange {
                    path: PathBuf::from("/etc/passwd"),
                    op: FileOp::Modify,
                    ts: now,
                }),
            ])
            .unwrap();
        assert_eq!(n, 4);

        let conn = log.inner.lock().unwrap();
        // The exec's fields.
        let (kind, comm, exe, args): (String, String, String, String) = conn
            .query_row(
                "SELECT kind, comm, exe_path, args FROM events WHERE pid = 100 AND kind = 'exec'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            (kind.as_str(), comm.as_str(), exe.as_str()),
            ("exec", "sh", "/bin/sh")
        );
        assert_eq!(args, "-c id");

        // The connect — the signal that used to be collected and dropped.
        let (addr, port): (String, i64) = conn
            .query_row(
                "SELECT dst_addr, dst_port FROM events WHERE kind = 'connect'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((addr.as_str(), port), ("10.0.0.7", 4444));

        let exit_code: i64 = conn
            .query_row(
                "SELECT exit_code FROM events WHERE kind = 'exit'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exit_code, 3);

        let (path, op): (String, String) = conn
            .query_row(
                "SELECT path, file_op FROM events WHERE kind = 'file_change'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((path.as_str(), op.as_str()), ("/etc/passwd", "modify"));
    }

    #[test]
    fn retention_by_age_drops_only_what_is_older_than_the_cutoff() {
        let log = EventLog::open_in_memory().unwrap();
        let now = SystemTime::now();
        let old = now - Duration::from_hours(1);
        log.append_batch(&[exec_at(1, old), exec_at(2, now)])
            .unwrap();

        let removed = log
            .prune(Retention {
                max_age_secs: 60,
                max_rows: 0,
            })
            .unwrap();
        assert_eq!(removed, 1, "only the hour-old row is past a 60s cutoff");
        let stats = log.stats().unwrap();
        assert_eq!(stats.rows, 1);
    }

    #[test]
    fn retention_by_rows_keeps_the_newest_and_trims_by_seq() {
        let log = EventLog::open_in_memory().unwrap();
        let now = SystemTime::now();
        let events: Vec<Event> = (0..10).map(|i| exec_at(i, now)).collect();
        log.append_batch(&events).unwrap();

        let removed = log
            .prune(Retention {
                max_age_secs: 0,
                max_rows: 4,
            })
            .unwrap();
        assert_eq!(removed, 6);

        let conn = log.inner.lock().unwrap();
        let kept: Vec<i64> = conn
            .prepare("SELECT pid FROM events ORDER BY seq")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(kept, vec![6, 7, 8, 9], "the newest 4 survive");
    }

    /// A backwards clock step (NTP correction, VM resume) must not make
    /// the size-based pruner delete the wrong rows — which is why it
    /// trims by `seq`, not by timestamp.
    #[test]
    fn row_retention_is_immune_to_a_backwards_clock_step() {
        let log = EventLog::open_in_memory().unwrap();
        let now = SystemTime::now();
        let future = now + Duration::from_hours(24);
        // Appended first but stamped *later* than the rows that follow.
        log.append_batch(&[exec_at(1, future), exec_at(2, now), exec_at(3, now)])
            .unwrap();

        log.prune(Retention {
            max_age_secs: 0,
            max_rows: 2,
        })
        .unwrap();

        let conn = log.inner.lock().unwrap();
        let kept: Vec<i64> = conn
            .prepare("SELECT pid FROM events ORDER BY seq")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            kept,
            vec![2, 3],
            "trimming follows append order, not the skewed timestamps"
        );
    }

    #[test]
    fn stats_expose_reclaimed_rows_as_a_seq_gap() {
        let log = EventLog::open_in_memory().unwrap();
        let now = SystemTime::now();
        log.append_batch(&(0..5).map(|i| exec_at(i, now)).collect::<Vec<_>>())
            .unwrap();
        log.prune(Retention {
            max_age_secs: 0,
            max_rows: 2,
        })
        .unwrap();

        let stats = log.stats().unwrap();
        assert_eq!(stats.rows, 2);
        assert_eq!(
            stats.highest_seq, 5,
            "seq must not be reused after a prune, so the gap stays visible"
        );
        assert!(stats.oldest_ts_unix_ms.is_some());
    }

    #[test]
    fn empty_log_reports_empty_stats_without_erroring() {
        let log = EventLog::open_in_memory().unwrap();
        let stats = log.stats().unwrap();
        assert_eq!(stats, Stats::default());
        assert_eq!(log.append_batch(&[]).unwrap(), 0);
        assert_eq!(log.prune(Retention::default()).unwrap(), 0);
    }

    #[test]
    fn reopening_a_file_backed_log_keeps_prior_rows() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("events.db");
        {
            let log = EventLog::open(&path).unwrap();
            log.append_batch(&[exec_at(42, SystemTime::now())]).unwrap();
            log.checkpoint().unwrap();
        }
        let log = EventLog::open(&path).unwrap();
        assert_eq!(
            log.stats().unwrap().rows,
            1,
            "history must survive a restart"
        );
    }
}

#[cfg(test)]
mod migration_tests {
    use std::path::PathBuf;
    use std::time::SystemTime;

    use bowery_events::{Event, NetDirection, NetFamily, NetworkConnect, ProcessExec};
    use rusqlite::Connection;

    use super::*;

    /// The pre-migration schema, verbatim: no `local_port`, no
    /// `direction`.
    const SCHEMA_BEFORE: &str = "
    CREATE TABLE IF NOT EXISTS events (
        seq          INTEGER PRIMARY KEY AUTOINCREMENT,
        ts_unix_ms   INTEGER NOT NULL,
        kind         TEXT    NOT NULL,
        pid          INTEGER,
        ppid         INTEGER,
        uid          INTEGER,
        comm         TEXT,
        exe_path     TEXT,
        args         TEXT,
        exit_code    INTEGER,
        net_family   TEXT,
        dst_addr     TEXT,
        dst_port     INTEGER,
        path         TEXT,
        file_op      TEXT,
        open_flags   INTEGER
    );";

    /// Regression for a bug that reached a live host: adding a column to
    /// `SCHEMA_V1` does nothing to an existing file, because
    /// `CREATE TABLE IF NOT EXISTS` is a no-op there. Every subsequent
    /// INSERT then failed, and the agent with the longest history was
    /// the one that stopped recording.
    #[test]
    fn an_old_schema_log_migrates_and_keeps_accepting_writes() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("events.db");

        // A log written by the previous build, with a row already in it.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA_BEFORE).unwrap();
            conn.execute(
                "INSERT INTO events (ts_unix_ms, kind, pid, comm) VALUES (1, 'exec', 7, 'old')",
                [],
            )
            .unwrap();
        }

        let log = EventLog::open(&path).expect("opening an old-schema log must succeed");

        // The write that used to fail.
        log.append_batch(&[Event::NetworkConnect(NetworkConnect {
            pid: 0,
            comm: String::new(),
            family: NetFamily::V4,
            daddr: "10.0.0.42".parse().unwrap(),
            local_addr: "0.0.0.0".parse().unwrap(),
            dport: 54321,
            local_port: 22,
            direction: NetDirection::Inbound,
            ts: SystemTime::now(),
        })])
        .expect("a migrated log must accept rows using the new columns");

        // Pre-existing history survives the migration.
        assert_eq!(log.stats().unwrap().rows, 2, "the old row must not be lost");

        let conn = log.inner.lock().unwrap();
        let (dir_label, lport): (String, i64) = conn
            .query_row(
                "SELECT direction, local_port FROM events WHERE kind = 'connect'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((dir_label.as_str(), lport), ("in", 22));
    }

    /// Migration runs on every open, so it must be a no-op the second
    /// time — `ALTER TABLE ADD COLUMN` errors on a duplicate.
    #[test]
    fn migration_is_idempotent_across_reopens() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("events.db");
        for _ in 0..3 {
            let log = EventLog::open(&path).expect("reopen must not fail");
            log.append_batch(&[Event::ProcessExec(ProcessExec {
                pid: 1,
                ppid: 1,
                parent_comm: String::new(),
                uid: 0,
                comm: "t".into(),
                exe_path: Some(PathBuf::from("/bin/t")),
                args: vec![],
                ts: SystemTime::now(),
            })])
            .unwrap();
        }
        let log = EventLog::open(&path).unwrap();
        assert_eq!(log.stats().unwrap().rows, 3);
    }
}

#[cfg(test)]
mod correlation_tests {
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use bowery_events::{Event, NetDirection, NetFamily, NetworkConnect, ProcessExec};

    use super::*;

    fn at(ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(ms)
    }

    fn outbound(addr: &str, port: u16, ms: u64, comm: &str) -> Event {
        Event::NetworkConnect(NetworkConnect {
            pid: 4242,
            comm: comm.to_string(),
            family: NetFamily::V4,
            daddr: addr.parse().unwrap(),
            local_addr: "0.0.0.0".parse().unwrap(),
            dport: port,
            local_port: 0, // as the kernel reports it at SYN_SENT
            direction: NetDirection::Outbound,
            ts: at(ms),
        })
    }

    #[test]
    fn a_matching_outbound_connection_is_found_with_its_process() {
        let log = EventLog::open_in_memory().unwrap();
        log.append_batch(&[outbound("10.0.0.5", 22, 1_000_000, "ssh")])
            .unwrap();

        let m = log
            .find_outbound_to("10.0.0.5", 22, 999_000, 1_001_000)
            .unwrap()
            .expect("the connection we just recorded must be findable");
        assert_eq!(m.comm, "ssh", "attribution is the whole point of asking");
        assert_eq!(m.pid, 4242);
    }

    /// Every one of these is a way to wrongly claim "yes, that was me" —
    /// which would launder an intrusion as legitimate traffic.
    #[test]
    fn near_misses_do_not_match() {
        let log = EventLog::open_in_memory().unwrap();
        log.append_batch(&[outbound("10.0.0.5", 22, 1_000_000, "ssh")])
            .unwrap();

        assert!(
            log.find_outbound_to("10.0.0.6", 22, 999_000, 1_001_000)
                .unwrap()
                .is_none(),
            "a different host must not match"
        );
        assert!(
            log.find_outbound_to("10.0.0.5", 443, 999_000, 1_001_000)
                .unwrap()
                .is_none(),
            "a different port must not match"
        );
        assert!(
            log.find_outbound_to("10.0.0.5", 22, 2_000_000, 2_001_000)
                .unwrap()
                .is_none(),
            "outside the window must not match"
        );
    }

    /// An inbound record must never satisfy "did *you* connect to me?".
    /// Both hosts see the same connection; only one of them dialled it,
    /// and answering yes from the accept side would let two victims
    /// alibi each other.
    #[test]
    fn an_inbound_record_never_answers_an_outbound_question() {
        let log = EventLog::open_in_memory().unwrap();
        log.append_batch(&[Event::NetworkConnect(NetworkConnect {
            pid: 0,
            comm: String::new(),
            family: NetFamily::V4,
            daddr: "10.0.0.5".parse().unwrap(),
            local_addr: "0.0.0.0".parse().unwrap(),
            dport: 22,
            local_port: 22,
            direction: NetDirection::Inbound,
            ts: at(1_000_000),
        })])
        .unwrap();

        assert!(
            log.find_outbound_to("10.0.0.5", 22, 999_000, 1_001_000)
                .unwrap()
                .is_none(),
            "direction must be part of the match"
        );
    }

    // -----------------------------------------------------------------
    // Attributed accesses: the three-state evidence
    // -----------------------------------------------------------------

    fn window() -> (u64, u64) {
        (0, u64::MAX / 2)
    }

    fn record_access(log: &EventLog, exe: &str, path: &str, is_read: bool, ts: SystemTime) {
        log.record_file_access(1234, "sshd", exe, path, is_read, ts)
            .unwrap();
    }

    #[test]
    fn an_attributed_access_is_seen() {
        let log = EventLog::open_in_memory().unwrap();
        record_access(
            &log,
            "/usr/sbin/sshd",
            "/etc/shadow",
            true,
            SystemTime::now(),
        );
        let (s, e) = window();
        assert_eq!(
            log.file_access_evidence("/usr/sbin/sshd", &[], "/etc/shadow", true, s, e)
                .unwrap(),
            AccessEvidence::Seen
        );
    }

    /// The bug that made the whole `file.access` kind useless: a host
    /// that has attributed nothing must REFUSE, not deny.
    ///
    /// Every long-running daemon — sshd, cron, systemd — started before
    /// the agent, so nothing attributes their opens. On a live fleet
    /// that was every round: 24 asked, 0 corroborated, because peers
    /// were answering "I do not see that" about something they simply
    /// could not see.
    #[test]
    fn a_host_that_has_attributed_nothing_cannot_answer() {
        let log = EventLog::open_in_memory().unwrap();
        // Plenty of history, no attributed accesses.
        log.append_batch(&[Event::ProcessExec(ProcessExec {
            pid: 1,
            ppid: 0,
            parent_comm: String::new(),
            uid: 0,
            comm: "init".into(),
            exe_path: Some(PathBuf::from("/sbin/init")),
            args: Vec::new(),
            ts: SystemTime::now(),
        })])
        .unwrap();
        let (s, e) = window();
        assert_eq!(
            log.file_access_evidence("/usr/sbin/sshd", &[], "/etc/shadow", true, s, e)
                .unwrap(),
            AccessEvidence::CannotAttribute,
            "silence from a host that cannot attribute is not evidence"
        );
    }

    /// The same program installed somewhere else must still count.
    ///
    /// Matching only the exact exe path asks "does your copy, at
    /// exactly my path, touch this file". Two hosts running the same
    /// daemon from different prefixes answer no to a question they
    /// could have answered yes to — the same shape as comparing binary
    /// hashes across architectures, one level down.
    #[test]
    fn an_alternative_path_for_the_same_program_corroborates() {
        let log = EventLog::open_in_memory().unwrap();
        record_access(
            &log,
            "/usr/local/sbin/sshd",
            "/etc/shadow",
            true,
            SystemTime::now(),
        );
        let (s, e) = window();

        assert_eq!(
            log.file_access_evidence("/usr/sbin/sshd", &[], "/etc/shadow", true, s, e)
                .unwrap(),
            AccessEvidence::NotSeen,
            "exact-path matching cannot see the other prefix"
        );
        assert_eq!(
            log.file_access_evidence(
                "/usr/sbin/sshd",
                &["/usr/local/sbin/sshd"],
                "/etc/shadow",
                true,
                s,
                e
            )
            .unwrap(),
            AccessEvidence::Seen,
            "the same program at another path is still the same program"
        );
    }

    /// The alternatives widen nothing else: a different file, or the
    /// other access direction, must still not match.
    #[test]
    fn alternative_paths_do_not_widen_the_question() {
        let log = EventLog::open_in_memory().unwrap();
        record_access(
            &log,
            "/usr/local/sbin/sshd",
            "/etc/shadow",
            true,
            SystemTime::now(),
        );
        let (s, e) = window();
        let also = ["/usr/local/sbin/sshd"];

        assert_eq!(
            log.file_access_evidence("/usr/sbin/sshd", &also, "/etc/gshadow", true, s, e)
                .unwrap(),
            AccessEvidence::NotSeen,
            "a different file must not corroborate"
        );
        assert_eq!(
            log.file_access_evidence("/usr/sbin/sshd", &also, "/etc/shadow", false, s, e)
                .unwrap(),
            AccessEvidence::NotSeen,
            "a write must not be answered with a read"
        );
    }

    /// ...but a host that *does* attribute accesses and lacks this one
    /// is genuinely saying no.
    #[test]
    fn a_host_that_attributes_others_but_not_this_one_denies() {
        let log = EventLog::open_in_memory().unwrap();
        record_access(
            &log,
            "/usr/bin/sudo",
            "/etc/sudoers",
            true,
            SystemTime::now(),
        );
        let (s, e) = window();
        assert_eq!(
            log.file_access_evidence("/usr/sbin/sshd", &[], "/etc/shadow", true, s, e)
                .unwrap(),
            AccessEvidence::NotSeen
        );
    }

    /// A read must not answer a question about a write.
    #[test]
    fn direction_is_part_of_the_question() {
        let log = EventLog::open_in_memory().unwrap();
        record_access(
            &log,
            "/usr/sbin/sshd",
            "/etc/shadow",
            true,
            SystemTime::now(),
        );
        let (s, e) = window();
        assert_eq!(
            log.file_access_evidence("/usr/sbin/sshd", &[], "/etc/shadow", false, s, e)
                .unwrap(),
            AccessEvidence::NotSeen
        );
    }

    /// A different binary touching the same file is a different fact —
    /// this is what stops a peer explaining away credential theft
    /// because its own sshd reads shadow too.
    #[test]
    fn a_different_exe_does_not_corroborate() {
        let log = EventLog::open_in_memory().unwrap();
        record_access(
            &log,
            "/usr/sbin/sshd",
            "/etc/shadow",
            true,
            SystemTime::now(),
        );
        let (s, e) = window();
        assert_eq!(
            log.file_access_evidence("/tmp/harvest", &[], "/etc/shadow", true, s, e)
                .unwrap(),
            AccessEvidence::NotSeen
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_enforces_owner_only_permissions_and_rejects_symlinks() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("state");
        let db = sub.join("events.db");
        // Simulate a world-readable file left behind by an older release.
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(&db, b"").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();

        let _log = EventLog::open(&db).unwrap();
        let mode = std::fs::symlink_metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "events.db must be tightened to 0600");
        let wal = sub.join("events.db-wal");
        if wal.exists() {
            let wal_mode = std::fs::symlink_metadata(&wal)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(wal_mode, 0o600, "events.db-wal must be 0600");
        }

        let link = sub.join("events-link.db");
        std::os::unix::fs::symlink(&db, &link).unwrap();
        assert!(
            EventLog::open(&link).is_err(),
            "opening EventLog through a symlink must fail closed"
        );
    }

    #[test]
    fn recent_process_window_filters_orders_and_caps() {
        let log = EventLog::open_in_memory().unwrap();
        // Empty log returns empty vec cleanly.
        assert!(
            log.recent_process_window(100, Some(50), 0, 8)
                .unwrap()
                .is_empty()
        );

        let now = 1_700_000_060_000_i64;
        let rows = vec![
            // Outside window (older than since)
            RawEventRow {
                ts_unix_ms: now - 120_000,
                kind: KIND_EXEC.into(),
                pid: Some(100),
                ppid: Some(50),
                comm: Some("sh".into()),
                exe_path: Some("/bin/sh".into()),
                args: Some("-c old".into()),
                ..Default::default()
            },
            // Unrelated pid
            RawEventRow {
                ts_unix_ms: now - 10_000,
                kind: KIND_EXEC.into(),
                pid: Some(999),
                ppid: Some(1),
                comm: Some("cron".into()),
                exe_path: Some("/usr/sbin/cron".into()),
                ..Default::default()
            },
            // Parent exec (matched via ppid)
            RawEventRow {
                ts_unix_ms: now - 20_000,
                kind: KIND_EXEC.into(),
                pid: Some(50),
                ppid: Some(1),
                comm: Some("nginx".into()),
                exe_path: Some("/usr/sbin/nginx".into()),
                ..Default::default()
            },
            // Target pid exec with long args (truncated)
            RawEventRow {
                ts_unix_ms: now - 12_000,
                kind: KIND_EXEC.into(),
                pid: Some(100),
                ppid: Some(50),
                comm: Some("curl".into()),
                exe_path: Some("/usr/bin/curl".into()),
                args: Some(format!("https://evil.example/{}", "a".repeat(120))),
                ..Default::default()
            },
            // Target pid outbound connect
            RawEventRow {
                ts_unix_ms: now - 5_000,
                kind: KIND_CONNECT.into(),
                pid: Some(100),
                comm: Some("curl".into()),
                direction: Some("outbound".into()),
                dst_addr: Some("203.0.113.5".into()),
                dst_port: Some(443),
                ..Default::default()
            },
            // Child spawned by target pid (matched via ppid == 100)
            RawEventRow {
                ts_unix_ms: now - 2_000,
                kind: KIND_FILE_OPEN.into(),
                pid: Some(101),
                ppid: Some(100),
                comm: Some("cat".into()),
                file_op: Some("read".into()),
                path: Some("/home/user/.aws/credentials".into()),
                ..Default::default()
            },
        ];
        log.append_raw_rows(&rows).unwrap();

        let window = log
            .recent_process_window(100, Some(50), (now - 60_000).cast_unsigned(), 10)
            .unwrap();
        assert_eq!(window.len(), 4);
        assert_eq!(window[0].kind, KIND_EXEC);
        assert_eq!(window[0].pid, Some(50));
        assert!(window[1].detail.contains('…'), "long args must truncate");
        assert_eq!(window[2].kind, KIND_CONNECT);
        assert_eq!(window[2].detail, "outbound 203.0.113.5:443");
        assert_eq!(window[3].kind, KIND_FILE_OPEN);
        assert_eq!(window[3].pid, Some(101));

        let line = window[2].format_for_prompt(now.cast_unsigned());
        assert_eq!(
            line,
            "[t-5s] connect pid=100 (curl) outbound 203.0.113.5:443"
        );

        // Capping returns the newest `limit` rows, still in chronological order.
        let capped = log
            .recent_process_window(100, Some(50), (now - 60_000).cast_unsigned(), 2)
            .unwrap();
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].kind, KIND_CONNECT);
        assert_eq!(capped[1].kind, KIND_FILE_OPEN);
    }
}

fn create_private_dir_all(path: &Path) -> std::io::Result<()> {
    bowery_platform::ensure_private_dir(path)
}

fn ensure_private_db_file(path: &Path) -> std::io::Result<()> {
    bowery_platform::touch_private_file(path)
}

fn tighten_sqlite_sidecars(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        let candidate = PathBuf::from(p);
        if let Ok(md) = std::fs::symlink_metadata(&candidate)
            && !bowery_platform::is_symlink_or_reparse(&md)
            && md.is_file()
        {
            let _ = bowery_platform::set_private_file_permissions(&candidate);
        }
    }
}
