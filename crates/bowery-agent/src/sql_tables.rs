//! Phase-9 bonus tables — agent-state-aware SQL views that
//! `bowery-tables` can't carry directly because it has no
//! dependency on the agent crate.
//!
//! Each table impl holds an `Arc` to the agent state it observes
//! (`KnownNeighbors`, `Baseline`, `AlertInbox`, audit-log path)
//! and re-reads it on every query. That trade-off — no caching,
//! re-walk per query — is the same as the rest of the Phase-9
//! tables; agents have small state so the per-query cost is
//! microseconds.
//!
//! These tables are deliberately Bowery-specific: they expose the
//! agent's own awareness of the mesh (peers it has pinned, alerts
//! it has emitted, the audit-log envelope chain) — exactly the
//! questions a generic host-state SQL surface can't answer.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use bowery_baseline::Baseline;
use bowery_mesh::{PeerInfo, PeerLocation};
use bowery_tables::{BoweryTable, TableError};
use bowery_whisper::known_neighbors::KnownNeighbors;
use rusqlite::{Connection, params};
use tokio::sync::watch;
use tracing::warn;

use base64::prelude::Engine as _;
use bowery_whisper::FingerprintResolver as _;

use crate::inbox::AlertInbox;
use crate::monitor::{MonitorRules, file_op_label, severity_label};
use crate::yara_store::YaraStore;

// ---------------------------------------------------------------------------
// bowery_peers — fingerprints currently pinned in KnownNeighbors.
// ---------------------------------------------------------------------------

/// `bowery_peers` table — one row per pinned peer in the agent's
/// `KnownNeighbors` store. Operators use this to ask the relay
/// "who could you fan a query out to?" without dialing the mesh
/// gossip layer directly.
#[derive(Debug)]
pub struct BoweryPeersTable {
    kn: Arc<KnownNeighbors>,
}

impl BoweryPeersTable {
    pub fn new(kn: Arc<KnownNeighbors>) -> Self {
        Self { kn }
    }
}

impl BoweryTable for BoweryPeersTable {
    fn name(&self) -> &'static str {
        "bowery_peers"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_peers (
                fingerprint_hex TEXT
            );",
        )?;
        let mut stmt = conn.prepare("INSERT INTO bowery_peers (fingerprint_hex) VALUES (?1)")?;
        for fp in self.kn.fingerprints() {
            stmt.execute(params![fp.to_string()])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_monitor_rules — the operator's configured file + process rules.
// ---------------------------------------------------------------------------

/// `bowery_monitor_rules` table — one row per operator-configured
/// monitoring rule, so an operator can ask an agent "what are you
/// actually watching?" over SQL instead of reading its config file
/// (and can fan that question across the fleet with `--fanout`).
///
/// `kind` is `file` or `process`. `pattern` is the watched path for a
/// file rule, or the `key=value` matchers (joined by ` AND `) for a
/// process rule. `ops` is the comma-separated change classes for a
/// file rule and empty for a process rule.
#[derive(Debug)]
pub struct BoweryMonitorRulesTable {
    rules: Arc<MonitorRules>,
}

impl BoweryMonitorRulesTable {
    pub fn new(rules: Arc<MonitorRules>) -> Self {
        Self { rules }
    }
}

impl BoweryTable for BoweryMonitorRulesTable {
    fn name(&self) -> &'static str {
        "bowery_monitor_rules"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_monitor_rules (
                kind      TEXT,
                rule_id   TEXT,
                pattern   TEXT,
                ops       TEXT,
                severity  TEXT
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_monitor_rules (kind, rule_id, pattern, ops, severity)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for r in self.rules.file_rules() {
            let ops = r
                .ops
                .iter()
                .map(|o| file_op_label(*o))
                .collect::<Vec<_>>()
                .join(",");
            stmt.execute(params![
                "file",
                r.id,
                r.path.display().to_string(),
                ops,
                severity_label(r.severity),
            ])?;
        }
        for r in self.rules.process_rules() {
            let mut parts: Vec<String> = Vec::new();
            if let Some(v) = &r.exe_prefix {
                parts.push(format!("exe_prefix={v}"));
            }
            if let Some(v) = &r.comm {
                parts.push(format!("comm={v}"));
            }
            if let Some(v) = &r.arg_substr {
                parts.push(format!("arg_substr={v}"));
            }
            stmt.execute(params![
                "process",
                r.id,
                parts.join(" AND "),
                "",
                severity_label(r.severity),
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_yara_rules — operator-distributed YARA rules this agent holds.
// ---------------------------------------------------------------------------

/// `bowery_yara_rules` table — one row per YARA rule this agent has
/// stored, whether pushed directly by an operator or received by mesh
/// propagation.
///
/// Fleet use: `SELECT rule_id FROM bowery_yara_rules` with `--fanout`
/// answers "did my rule actually reach every agent?" — the practical way
/// to confirm a distribution converged.
#[derive(Debug)]
pub struct BoweryYaraRulesTable {
    store: Arc<YaraStore>,
}

impl BoweryYaraRulesTable {
    pub fn new(store: Arc<YaraStore>) -> Self {
        Self { store }
    }
}

impl BoweryTable for BoweryYaraRulesTable {
    fn name(&self) -> &'static str {
        "bowery_yara_rules"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_yara_rules (
                rule_id            TEXT,
                bytes              INTEGER,
                received_unix      INTEGER,
                source_operator_fp TEXT,
                request_id         TEXT
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_yara_rules
                (rule_id, bytes, received_unix, source_operator_fp, request_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for r in self.store.list() {
            stmt.execute(params![
                r.rule_id,
                i64::try_from(r.bytes_len).unwrap_or(i64::MAX),
                i64::try_from(r.received_unix).unwrap_or(i64::MAX),
                r.source_operator_fp,
                r.request_id,
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_location — this agent's own discovered/configured location.
// ---------------------------------------------------------------------------

/// `bowery_location` table — zero or one row containing this agent's
/// own self-discovered (or operator-configured) geographic location
/// advertised to the mesh via `KEY_LOCATION`.
#[derive(Debug)]
pub struct BoweryLocationTable {
    location_rx: watch::Receiver<Option<PeerLocation>>,
}

impl BoweryLocationTable {
    pub fn new(location_rx: watch::Receiver<Option<PeerLocation>>) -> Self {
        Self { location_rx }
    }
}

impl BoweryTable for BoweryLocationTable {
    fn name(&self) -> &'static str {
        "bowery_location"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_location (
                lat    REAL,
                lon    REAL,
                label  TEXT,
                source TEXT
            );",
        )?;
        if let Some(loc) = self.location_rx.borrow().as_ref() {
            conn.execute(
                "INSERT INTO bowery_location (lat, lon, label, source) VALUES (?1, ?2, ?3, ?4)",
                params![loc.lat, loc.lon, loc.label, loc.source],
            )?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_mesh_peers — everything the agent has DISCOVERED over the
// chitchat mesh, whether or not it has been pinned.
// ---------------------------------------------------------------------------

/// `bowery_mesh_peers` table — one row per live peer the agent
/// currently sees in the gossip mesh. This is the *discovery* view,
/// distinct from `bowery_peers` (the *pinned* set): a peer shows up
/// here as soon as gossip carries its state, and the `pinned` column
/// says whether it also made it into `KnownNeighbors`.
///
/// Diagnostic use: to check whether agent A can reach agent B over
/// the mesh, query this on A — if B's fingerprint appears, gossip is
/// flowing A↔B. A peer that's `pinned = 0` was discovered *after* the
/// bootstrap window closed (so A sees it but won't trust it for
/// fan-out); an empty table means A has discovered no peers at all
/// (no seeds, wrong `advertise_addr`, or the mesh port isn't
/// reachable).
#[derive(Debug)]
pub struct BoweryMeshPeersTable {
    peers_rx: watch::Receiver<Vec<PeerInfo>>,
    kn: Arc<KnownNeighbors>,
    /// `None` leaves `grant_state` as `unchecked` — used by callers that
    /// have no operator key set to verify against.
    enrollment: Option<GrantCheck>,
}

impl BoweryMeshPeersTable {
    pub fn new(peers_rx: watch::Receiver<Vec<PeerInfo>>, kn: Arc<KnownNeighbors>) -> Self {
        Self {
            peers_rx,
            kn,
            enrollment: None,
        }
    }

    /// Enable grant evaluation for the `grant_state` column.
    #[must_use]
    pub fn with_enrollment(mut self, check: GrantCheck) -> Self {
        self.enrollment = Some(check);
        self
    }
}

impl BoweryTable for BoweryMeshPeersTable {
    fn name(&self) -> &'static str {
        "bowery_mesh_peers"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_mesh_peers (
                fingerprint_hex   TEXT,
                whisper_addr      TEXT,
                agent_version     TEXT,
                platform          TEXT,
                -- 1 when this peer runs our platform, so its answers
                -- about our binaries can mean something. 0 when it runs
                -- another architecture or is too old to say which.
                -- Not a health signal: an incomparable peer is working
                -- perfectly and simply cannot speak to our hashes.
                comparable        INTEGER,
                pinned            INTEGER,
                has_role_vector   INTEGER,
                has_bloom_advert  INTEGER,
                grant_state       TEXT,
                location_lat      REAL,
                location_lon      REAL,
                location_label    TEXT,
                location_source   TEXT
            );",
        )?;
        // Snapshot the pinned set once so we don't re-lock KnownNeighbors
        // per row. The mesh peer list is a cheap watch-channel borrow.
        let pinned = self.kn.fingerprints();
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_mesh_peers
                (fingerprint_hex, whisper_addr, agent_version, platform, comparable, pinned,
                 has_role_vector, has_bloom_advert, grant_state,
                 location_lat, location_lon, location_label, location_source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        for peer in self.peers_rx.borrow().iter() {
            let is_pinned = i64::from(pinned.contains(&peer.fingerprint));
            let has_role = i64::from(peer.role_vector.is_some());
            let has_bloom = i64::from(peer.bloom_advert.is_some());
            let loc = peer.location.as_ref();
            stmt.execute(params![
                peer.fingerprint.to_string(),
                peer.whisper_addr.to_string(),
                peer.agent_version,
                peer.platform,
                i64::from(
                    !peer.platform.is_empty() && peer.platform == bowery_proto::platform_key(),
                ),
                is_pinned,
                has_role,
                has_bloom,
                grant_state(peer, self.enrollment.as_ref()),
                loc.map(|l| l.lat),
                loc.map(|l| l.lon),
                loc.map(|l| l.label.as_str()),
                loc.map(|l| l.source.as_str()),
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_baseline_binaries — every binary the agent's baseline observed.
// ---------------------------------------------------------------------------

/// `bowery_baseline_binaries` table — one row per distinct
/// SHA-256 in the agent's baseline store, with first/last-seen
/// timestamps and the cumulative observation count. The baseline
/// is the agent's local memory of "have I seen this before?";
/// surfacing it as SQL lets operators ask "which binaries have I
/// only seen on this one host?" by joining across fan-out.
#[derive(Debug)]
pub struct BoweryBaselineBinariesTable {
    baseline: Arc<Baseline>,
}

impl BoweryBaselineBinariesTable {
    pub fn new(baseline: Arc<Baseline>) -> Self {
        Self { baseline }
    }
}

impl BoweryTable for BoweryBaselineBinariesTable {
    fn name(&self) -> &'static str {
        "bowery_baseline_binaries"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_baseline_binaries (
                sha256_hex      TEXT,
                first_seen_unix INTEGER,
                last_seen_unix  INTEGER,
                seen_count      INTEGER,
                -- Descriptor columns. NULL for any hash first seen
                -- before descriptors existed, or recorded while the
                -- package index was still loading. NULL is 'not
                -- recorded', never 'not packaged'.
                exe_path        TEXT,
                size_bytes      INTEGER,
                pkg             TEXT,
                platform        TEXT
            );",
        )?;
        // SECURITY-AUDIT-PHASE9 F-9: snapshot the binaries first so
        // the baseline mutex isn't held during our per-row INSERTs.
        // Snapshot errors fall back to "no rows" rather than failing
        // the whole query — same best-effort policy as everywhere
        // else in `bowery-tables`.
        let snapshot = self.baseline.snapshot_binaries().unwrap_or_default();
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_baseline_binaries
                (sha256_hex, first_seen_unix, last_seen_unix, seen_count,
                 exe_path, size_bytes, pkg, platform)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for rec in &snapshot {
            let sha_hex = hex_lower(&rec.sha256);
            let first = unix_secs(rec.first_seen);
            let last = unix_secs(rec.last_seen);
            let count = i64::try_from(rec.seen_count).unwrap_or(i64::MAX);
            let d = self.baseline.descriptor(&rec.sha256).ok().flatten();
            let _ = stmt.execute(params![
                sha_hex,
                first,
                last,
                count,
                d.as_ref().and_then(|d| d.exe_path.clone()),
                d.as_ref()
                    .and_then(|d| d.size_bytes)
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                d.as_ref().and_then(|d| d.pkg.clone()),
                d.as_ref().and_then(|d| d.platform.clone()),
            ]);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_alerts — alerts currently in the agent's inbox.
// ---------------------------------------------------------------------------

/// `bowery_alerts` table — one row per alert in the agent's
/// inbox, identical schema to the [`bowery_proto::Alert`] message
/// the operator's `bowery alerts tail` would receive. Surfaces
/// the inbox over SQL so operators can run queries like "every
/// alert with suspicion >= 0.95 across the fleet" via fan-out.
#[derive(Debug)]
pub struct BoweryAlertsTable {
    inbox: Arc<AlertInbox>,
}

impl BoweryAlertsTable {
    pub fn new(inbox: Arc<AlertInbox>) -> Self {
        Self { inbox }
    }
}

impl BoweryTable for BoweryAlertsTable {
    fn name(&self) -> &'static str {
        "bowery_alerts"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_alerts (
                originator_fp_hex TEXT,
                episode_id        TEXT,
                -- Which detection fired. Previously recoverable only by
                -- parsing it back out of `episode_id`, which encodes it
                -- for file findings and not for exec ones.
                rule_id           TEXT,
                exe_sha256_hex    TEXT,
                exe_path          TEXT,
                suspicion         REAL,
                rationale         TEXT,
                ts_unix_ms        INTEGER,
                backend           TEXT,
                confirmed         INTEGER,
                peers_asked       INTEGER,
                peers_unseen      INTEGER,
                peers_seen        INTEGER,
                peers_refused     INTEGER,
                peers_incomparable INTEGER,
                peers_familiar    INTEGER,
                -- What the local model said, when one judged this
                -- alert. Empty for the overwhelming majority: the LLM
                -- stage sees only exec episodes above the invocation
                -- threshold, so file findings and watchdog alerts
                -- reach the operator without inference having run.
                model_explanation TEXT
            );",
        )?;
        let (alerts, _) = self.inbox.read_since(0, usize::MAX);
        let alerts = collapse_superseded(alerts);
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_alerts (originator_fp_hex, episode_id, rule_id,
                                         exe_sha256_hex, exe_path, suspicion, rationale,
                                         ts_unix_ms, backend, confirmed, peers_asked,
                                         peers_unseen, peers_seen, peers_refused,
                                         peers_incomparable, peers_familiar,
                                         model_explanation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )?;
        for a in alerts {
            let originator_hex = hex_lower(&a.originator_fp);
            let ts: i64 = i64::try_from(a.ts_unix_ms).unwrap_or(i64::MAX);
            stmt.execute(params![
                originator_hex,
                a.episode_id,
                a.rule_id,
                a.exe_sha256_hex,
                a.exe_path,
                f64::from(a.suspicion),
                a.rationale,
                ts,
                a.backend,
                // Absent confirmation renders as NULL rather than 0 so
                // "no whisper round ran" is distinguishable from "the
                // round ran and did not confirm".
                a.confirmation.map(|c| i64::from(c.confirmed)),
                a.confirmation.map(|c| i64::from(c.peers_asked)),
                a.confirmation.map(|c| i64::from(c.peers_unseen)),
                a.confirmation.map(|c| i64::from(c.peers_seen)),
                // Answered, but declined to say — a reachable peer that
                // would not (or honestly could not) speak to it. Held
                // apart from peers_seen/unseen because it is neither.
                a.confirmation.map(|c| i64::from(c.peers_refused)),
                a.confirmation.map(|c| i64::from(c.peers_incomparable)),
                a.confirmation.map(|c| i64::from(c.peers_familiar)),
                a.model_explanation,
            ])?;
        }
        Ok(())
    }
}

/// One row per episode, keeping the alert that superseded the others.
///
/// An episode can produce several alerts: the initial one, an
/// LLM-refined one, and a quorum-confirmed one. The later ones
/// **supersede** rather than accompany the first — the inbox has no
/// update path, so a refinement arrives as a new alert rather than an
/// edit. The console and `bowery notify` have always collapsed them;
/// this view did not, so a fleet query counted the same finding two or
/// three times and an operator comparing the two surfaces got different
/// numbers for the same inbox.
///
/// Order is preserved and the newest wins: the inbox reads oldest-first,
/// so a later entry always supersedes an earlier one. The surviving row
/// keeps the *original* position so a query ordered by insertion still
/// reads as a timeline.
///
/// An empty `episode_id` is never an identity. Alerts that carry no
/// episode are distinct findings that happen to share a blank field, and
/// treating that as a key would collapse all of them into one row.
fn collapse_superseded(alerts: Vec<bowery_proto::Alert>) -> Vec<bowery_proto::Alert> {
    let mut out: Vec<bowery_proto::Alert> = Vec::with_capacity(alerts.len());
    for a in alerts {
        match out
            .iter_mut()
            .find(|e| !a.episode_id.is_empty() && e.episode_id == a.episode_id)
        {
            Some(slot) => *slot = a,
            None => out.push(a),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// bowery_detections — how often has each rule actually fired?
// ---------------------------------------------------------------------------

/// `bowery_detections` — one row per rule the agent knows how to fire,
/// **including the ones that never have**.
///
/// The question this answers had to be answered six times in one day by
/// grepping journals across three hosts, and twice it was nearly missed
/// because a journal only holds whatever window it holds — an agent
/// restarted five minutes ago looks exactly like one whose rule has
/// never worked.
///
/// Both defect shapes are visible here and almost nowhere else. A rule
/// stuck at zero is one that cannot fire: `file.access` ran 24 rounds
/// and corroborated nothing because its responder could not attribute
/// an access to a binary for any long-running daemon. A rule with an
/// implausibly large count is one firing on the wrong thing: the
/// uid-transition rule hit 78 times in a day because it exempted the
/// executed binary rather than the parent, so every `sudo <command>`
/// read as an escalation.
///
/// Fleet-wide with `--fanout`, which is where it earns its keep:
///
/// ```sql
/// SELECT rule_id, SUM(fired) FROM bowery_detections
/// GROUP BY rule_id ORDER BY 2
/// ```
///
/// `since_unix_ms` is on every row on purpose. Counts reset when the
/// agent restarts, and a zero means nothing without the window it was
/// measured over.
#[derive(Debug)]
pub struct BoweryDetectionsTable {
    stats: Arc<crate::detection_stats::DetectionStats>,
    baseline: Arc<Baseline>,
}

impl BoweryDetectionsTable {
    pub fn new(
        stats: Arc<crate::detection_stats::DetectionStats>,
        baseline: Arc<Baseline>,
    ) -> Self {
        Self { stats, baseline }
    }
}

impl BoweryTable for BoweryDetectionsTable {
    fn name(&self) -> &'static str {
        "bowery_detections"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_detections (
                rule_id            TEXT,
                fired              INTEGER,
                fired_since_install INTEGER,
                last_fired_unix_ms INTEGER,
                since_unix_ms      INTEGER
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_detections
                (rule_id, fired, fired_since_install, last_fired_unix_ms, since_unix_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let since = i64::try_from(self.stats.since_unix_ms()).unwrap_or(i64::MAX);
        // Durable totals, which is the number that answers "has this
        // ever fired here" rather than "since the last restart". The
        // in-memory count is kept alongside rather than replaced: a rule
        // that fired long ago and has gone quiet since is a different
        // fact from one firing now.
        let durable: std::collections::HashMap<String, u64> = self
            .baseline
            .detection_counts()
            .unwrap_or_default()
            .into_iter()
            .map(|(id, n, _)| (id, n))
            .collect();
        // Durable + *unflushed*, never durable + `fired`: the periodic
        // flush has already written part of this session's count to the
        // baseline, and `fired` still includes it.
        let unflushed = self.stats.unflushed();
        for (rule_id, stat) in self.stats.snapshot() {
            let total = durable.get(rule_id).copied().unwrap_or(0)
                + unflushed.get(rule_id).copied().unwrap_or(0);
            stmt.execute(params![
                rule_id,
                i64::try_from(stat.fired).unwrap_or(i64::MAX),
                i64::try_from(total).unwrap_or(i64::MAX),
                // NULL, not 0: "never fired" and "fired at the epoch"
                // are different facts, and only one of them is real.
                stat.last_unix_ms
                    .map(|ms| i64::try_from(ms).unwrap_or(i64::MAX)),
                since,
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_silences — what an operator has chosen not to be told about
// ---------------------------------------------------------------------------

/// `bowery_silences` — every operator-signed silence this agent honours,
/// and how many alerts each has actually swallowed.
///
/// This view is not a convenience. Silencing is the only feature here
/// whose effect is to create absence, and absence is precisely what this
/// project refuses to leave unexplained: without a row saying "this
/// silence suppressed 40,000 alerts", a muted fleet and a quiet one look
/// identical from the outside.
///
/// So `matched` is the column to read. A silence with a large count is
/// either doing its job or covering far more than its author intended,
/// and only an operator can tell which — but they can only tell at all
/// if the number is here.
///
/// ```sql
/// SELECT id, rule_id, weight, matched, reason FROM bowery_silences
///   ORDER BY matched DESC
/// ```
#[derive(Debug)]
pub struct BowerySilencesTable {
    silences: Option<Arc<crate::silence_store::SilenceStore>>,
}

impl BowerySilencesTable {
    #[must_use]
    pub fn new(silences: Option<Arc<crate::silence_store::SilenceStore>>) -> Self {
        Self { silences }
    }
}

impl BoweryTable for BowerySilencesTable {
    fn name(&self) -> &'static str {
        "bowery_silences"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_silences (
                id                   TEXT,
                rule_id              TEXT,
                exe_sha256_hex       TEXT,
                exe_path             TEXT,
                host_fp_hex          TEXT,
                -- 0.0 silences outright; 1.0 changes no score and only
                -- counts. Anything between damps.
                weight               REAL,
                reason               TEXT,
                operator_fp_hex      TEXT,
                issued_unix_ms       INTEGER,
                expires_unix_ms      INTEGER,
                -- How many alerts this has damped or withheld. The
                -- reason this view exists.
                matched              INTEGER,
                -- NULL when it has never matched, which is a different
                -- fact from matching at the epoch.
                last_matched_unix_ms INTEGER
            );",
        )?;
        let Some(store) = self.silences.as_ref() else {
            return Ok(());
        };
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_silences (id, rule_id, exe_sha256_hex, exe_path,
                                          host_fp_hex, weight, reason, operator_fp_hex,
                                          issued_unix_ms, expires_unix_ms, matched,
                                          last_matched_unix_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for r in store.rows() {
            stmt.execute(params![
                r.id,
                r.rule_id,
                r.exe_sha256_hex,
                r.exe_path,
                r.host_fp_hex,
                f64::from(r.weight),
                r.reason,
                r.operator_fp_hex,
                i64::try_from(r.issued_unix_ms).unwrap_or(i64::MAX),
                i64::try_from(r.expires_unix_ms).unwrap_or(i64::MAX),
                i64::try_from(r.matched).unwrap_or(i64::MAX),
                r.last_matched_unix_ms
                    .map(|t| i64::try_from(t).unwrap_or(i64::MAX)),
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_probe_status — is the kernel sensor actually watching?
// ---------------------------------------------------------------------------

/// `bowery_probe_status` — one row per kernel probe, plus whether the
/// sensor is running at all.
///
/// Exists because two agents on a live fleet ran for days observing
/// nothing: no BPF object, a silent fall back to the no-op source, one
/// log line at startup. They kept gossiping, answering SQL, and voting
/// in whisper quorums the whole time. `bowery_eventlog_status` said
/// `recording=1` — truthfully, since the writer was fine — and it was
/// the absence of rows, noticed by accident, that gave it away.
///
/// The failure this closes is that *nothing downstream can tell "quiet"
/// from "blind"*. Query it fleet-wide with `--fanout`:
///
/// ```sql
/// SELECT probe, attached, emitted, kernel_drops FROM bowery_probe_status
/// ```
#[derive(Debug)]
pub struct BoweryProbeStatusTable {
    /// `None` when the agent has no health-reporting source, which is
    /// itself the finding: it is not watching.
    health: Option<Arc<bowery_events::source::ProbeHealth>>,
}

impl BoweryProbeStatusTable {
    #[must_use]
    pub fn new(health: Option<Arc<bowery_events::source::ProbeHealth>>) -> Self {
        Self { health }
    }
}

impl BoweryTable for BoweryProbeStatusTable {
    fn name(&self) -> &'static str {
        "bowery_probe_status"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_probe_status (
                probe              TEXT,
                watching           INTEGER,
                attached           INTEGER,
                emitted            INTEGER,
                parse_failed       INTEGER,
                kernel_drops       INTEGER,
                last_event_unix_ms INTEGER,
                stopped_reason     TEXT,
                -- Which kernel object is actually loaded. The agent and
                -- the object install separately, and a new agent beside
                -- a stale one reports every probe attached and healthy
                -- while missing whatever the newer object added. Diffing
                -- this across the fleet answers whether a deploy landed,
                -- without inferring it from a version string that only
                -- speaks for the binary.
                object_path        TEXT,
                object_sha256      TEXT
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_probe_status (probe, watching, attached, emitted,
                                              parse_failed, kernel_drops,
                                              last_event_unix_ms, stopped_reason,
                                              object_path, object_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;

        let Some(health) = self.health.as_ref() else {
            // One explicit row rather than an empty table. An empty
            // result reads as "no probes configured"; this reads as
            // "this host is not watching", which is the truth and is
            // what an operator needs to see.
            stmt.execute(params![
                "(none)",
                0_i64,
                0_i64,
                0_i64,
                0_i64,
                Option::<i64>::None,
                Option::<i64>::None,
                "no kernel event source — agent is not observing",
                Option::<String>::None,
                Option::<String>::None,
            ])?;
            return Ok(());
        };

        let watching = i64::from(health.is_watching());
        let stopped = health.stopped_reason();
        let object = health.object();
        for p in health.snapshot() {
            stmt.execute(params![
                p.name,
                watching,
                i64::from(p.attached),
                i64::try_from(p.emitted).unwrap_or(i64::MAX),
                i64::try_from(p.parse_failed).unwrap_or(i64::MAX),
                // NULL, not 0, when the loaded object predates the
                // counter: "no drops" and "cannot tell" are the whole
                // distinction this table exists to draw.
                p.kernel_drops.map(|d| i64::try_from(d).unwrap_or(i64::MAX)),
                p.last_event_unix_ms
                    .map(|t| i64::try_from(t).unwrap_or(i64::MAX)),
                stopped.clone(),
                object.as_ref().map(|o| o.path.clone()),
                object.as_ref().map(|o| o.sha256.clone()),
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_audit — the response engine's signed audit-log envelopes.
// ---------------------------------------------------------------------------

/// `bowery_audit` table — one row per line in the agent's audit
/// log (when [`response.audit_log_path`](crate::config::ResponseConfig)
/// is configured). Each row carries the fields an operator would
/// otherwise have to grep + jq out of the JSONL file:
///
/// - `seq` — Phase-8 hash-chain sequence number
/// - `ts_unix_ms` — wall clock at action attempt
/// - `episode_id` — analyzer episode the action belongs to
/// - `action_id` — `kill_process` / `block_exec` / etc.
/// - `outcome_kind` — `executed` / `dry_run` / `suppressed_*`
///
/// Parsing is best-effort: malformed lines are skipped silently.
/// `audit_log_path` not configured → table queryable but empty.
#[derive(Debug)]
pub struct BoweryAuditTable {
    log_path: Option<PathBuf>,
}

impl BoweryAuditTable {
    pub fn new(log_path: Option<PathBuf>) -> Self {
        Self { log_path }
    }
}

/// Hard cap on the audit log bytes any single query will read.
/// SECURITY-AUDIT-PHASE9 F-12: prior implementation called
/// `fs::read_to_string` with no cap, so an audit log grown to
/// many MB-to-GB would OOM the agent on every query (and was
/// reachable via fanout — one operator query × N peers).
///
/// 64 MiB is well above any realistic short-term operator-question
/// volume; longer-horizon forensics should be done with `bowery
/// audit verify` against the file directly, not via SQL.
const MAX_AUDIT_BYTES: u64 = 64 * 1024 * 1024;

impl BoweryTable for BoweryAuditTable {
    fn name(&self) -> &'static str {
        "bowery_audit"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        use std::io::{BufRead, BufReader, Read};

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_audit (
                seq          INTEGER,
                ts_unix_ms   INTEGER,
                episode_id   TEXT,
                action_id    TEXT,
                outcome_kind TEXT
            );",
        )?;
        let Some(path) = self.log_path.as_ref() else {
            return Ok(());
        };
        let Ok(file) = std::fs::File::open(path) else {
            return Ok(());
        };
        // Cap the reader at MAX_AUDIT_BYTES so an operator query
        // can't read a multi-GB audit log into memory. The line
        // straddling the cap will hit EOF mid-record and json-parse
        // fail — silently skipped, same as any malformed line.
        let reader = BufReader::new(file.take(MAX_AUDIT_BYTES));
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_audit (seq, ts_unix_ms, episode_id, action_id, outcome_kind)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for line in reader.lines() {
            // I/O errors during a streaming read mean the file is
            // changing under us or we hit our byte cap mid-line —
            // either way, stop cleanly. The rows we already
            // inserted are still queryable.
            let Ok(line) = line else {
                break;
            };
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let seq = value.get("seq").and_then(serde_json::Value::as_i64);
            let ts = value.get("ts_unix_ms").and_then(serde_json::Value::as_i64);
            let episode = value
                .get("episode_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            let action = value
                .get("action_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            // outcome can be a string or an object {kind, ...}; try both.
            let outcome_kind = match value.get("outcome") {
                Some(serde_json::Value::String(s)) => Some(s.clone()),
                Some(serde_json::Value::Object(map)) => map
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
                _ => value
                    .get("outcome_kind")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
            };
            stmt.execute(params![seq, ts, episode, action, outcome_kind])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unix_secs(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// How this agent would judge a peer's membership grant *right now*.
///
/// This is the pre-flight for switching `enrollment` from `tofu` to
/// `grant`: flipping the policy while any peer reads anything other than
/// `valid` partitions the mesh, because those peers stop being pinnable.
/// Reported as text rather than a boolean so the reason is actionable —
/// `absent` means the peer hasn't been issued a grant, while
/// `invalid: …` means it has one that this agent rejects.
fn grant_state(peer: &PeerInfo, enrollment: Option<&GrantCheck>) -> String {
    let Some(check) = enrollment else {
        return "unchecked".to_string();
    };
    let Some(encoded) = peer.membership_grant.as_deref() else {
        return "absent".to_string();
    };
    let Ok(raw) = base64::prelude::BASE64_STANDARD.decode(encoded.as_bytes()) else {
        return "invalid: not base64".to_string();
    };
    let Ok(grant) = <bowery_proto::MembershipGrant as prost::Message>::decode(raw.as_slice())
    else {
        return "invalid: undecodable".to_string();
    };
    let operators = check.operators.clone();
    let resolve = move |fp: &bowery_crypto::Fingerprint| operators.resolve(fp);
    match bowery_whisper::mesh_trust::verify_grant(
        &grant,
        &peer.fingerprint,
        &check.cluster_id,
        &resolve,
        SystemTime::now(),
    ) {
        Ok(()) => "valid".to_string(),
        Err(e) => format!("invalid: {e}"),
    }
}

/// The subset of enrollment state the SQL view needs to judge a grant.
#[derive(Debug)]
pub struct GrantCheck {
    pub cluster_id: String,
    pub operators: Arc<bowery_whisper::StaticResolver>,
}

// ---------------------------------------------------------------------------
// bowery_net_destinations — every endpoint this host has contacted.
// ---------------------------------------------------------------------------

/// `bowery_net_destinations` — one row per endpoint this agent has ever
/// made an outbound connection to, with a count and first/last seen.
///
/// Under `--fanout` this is the **fleet-wide connection graph**, which
/// is what makes lateral movement visible at all: the two halves of a
/// hop live on different hosts, and neither is remarkable alone.
///
/// ```sql
/// -- who in the fleet has ever talked to this endpoint?
/// SELECT _agent_name, seen_count, first_seen_unix
/// FROM bowery_net_destinations WHERE dst_key = '10.0.0.5:22';
///
/// -- endpoints exactly one host has ever contacted
/// SELECT dst_key, COUNT(*) AS hosts FROM bowery_net_destinations
/// GROUP BY dst_key HAVING hosts = 1;
/// ```
#[derive(Debug)]
pub struct BoweryNetDestinationsTable {
    baseline: Arc<Baseline>,
}

impl BoweryNetDestinationsTable {
    pub fn new(baseline: Arc<Baseline>) -> Self {
        Self { baseline }
    }
}

impl BoweryTable for BoweryNetDestinationsTable {
    fn name(&self) -> &'static str {
        "bowery_net_destinations"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_net_destinations (
                dst_key         TEXT,
                addr            TEXT,
                port            INTEGER,
                first_seen_unix INTEGER,
                last_seen_unix  INTEGER,
                seen_count      INTEGER
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_net_destinations
                (dst_key, addr, port, first_seen_unix, last_seen_unix, seen_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        // Snapshot first so the baseline mutex isn't held across our
        // INSERTs (SECURITY-AUDIT-PHASE9 F-9); a snapshot error falls
        // back to no rows, the same best-effort policy as every other
        // table here.
        let snapshot = self
            .baseline
            .snapshot_net_destinations()
            .unwrap_or_default();
        for r in &snapshot {
            let _ = stmt.execute(params![
                r.dst_key,
                r.addr,
                i64::from(r.port),
                unix_secs(r.first_seen),
                unix_secs(r.last_seen),
                i64::try_from(r.seen_count).unwrap_or(i64::MAX),
            ]);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_revocations — identities an operator has ejected from the mesh.
// ---------------------------------------------------------------------------

/// `bowery_revocations` — one row per revoked agent identity.
///
/// Fleet-wide with `--fanout`, this answers the question that actually
/// matters after ejecting a compromised host: *did the revocation
/// reach everyone?* An agent that never received it still trusts the
/// revoked peer.
#[derive(Debug)]
pub struct BoweryRevocationsTable {
    store: Arc<bowery_whisper::mesh_trust::RevocationStore>,
}

impl BoweryRevocationsTable {
    pub fn new(store: Arc<bowery_whisper::mesh_trust::RevocationStore>) -> Self {
        Self { store }
    }
}

impl BoweryTable for BoweryRevocationsTable {
    fn name(&self) -> &'static str {
        "bowery_revocations"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_revocations (
                fingerprint_hex   TEXT,
                issued_unix_ms    INTEGER,
                reason            TEXT,
                operator_fp_hex   TEXT
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_revocations
                (fingerprint_hex, issued_unix_ms, reason, operator_fp_hex)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        for e in self.store.entries() {
            stmt.execute(params![
                e.fingerprint,
                i64::try_from(e.issued_unix_ms).unwrap_or(i64::MAX),
                e.reason,
                e.operator_fp,
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_response_state — active exec/network blocks and host quarantine.
// ---------------------------------------------------------------------------

/// `bowery_response_state` — live view of active containment rules currently
/// enforced on this agent (`comm`, `inode`, `connect`, or `quarantine`).
#[derive(Debug)]
pub struct BoweryResponseStateTable {
    state: crate::response_state::ResponseStateHandle,
}

impl BoweryResponseStateTable {
    pub fn new(state: crate::response_state::ResponseStateHandle) -> Self {
        Self { state }
    }
}

impl BoweryTable for BoweryResponseStateTable {
    fn name(&self) -> &'static str {
        "bowery_response_state"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_response_state (
                kind            TEXT,
                target          TEXT,
                episode_id      TEXT,
                expires_unix_ms INTEGER,
                source          TEXT
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_response_state
                (kind, target, episode_id, expires_unix_ms, source)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for entry in self.state.snapshot() {
            let exp: Option<i64> = entry
                .expires_unix_ms
                .map(|ms| i64::try_from(ms).unwrap_or(i64::MAX));
            stmt.execute(params![
                entry.kind,
                entry.target,
                entry.episode_id,
                exp,
                entry.source,
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_peer_attestations — witnessed integrity & audit tips per peer.
// ---------------------------------------------------------------------------

/// `bowery_peer_attestations` — latest verified runtime attestation and
/// challenge status witnessed for each peer.
#[derive(Debug)]
pub struct BoweryPeerAttestationsTable {
    witness: Arc<std::sync::Mutex<bowery_analysis::attestation::AttestationWitness>>,
}

impl BoweryPeerAttestationsTable {
    pub fn new(
        witness: Arc<std::sync::Mutex<bowery_analysis::attestation::AttestationWitness>>,
    ) -> Self {
        Self { witness }
    }
}

impl BoweryTable for BoweryPeerAttestationsTable {
    fn name(&self) -> &'static str {
        "bowery_peer_attestations"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_peer_attestations (
                peer_fp_hex                     TEXT,
                reported_unix_ms                INTEGER,
                agent_exe_sha256_hex            TEXT,
                bpf_obj_sha256_hex              TEXT,
                probes_expected                 INTEGER,
                probes_attached                 INTEGER,
                event_log_seq                   INTEGER,
                audit_log_seq                   INTEGER,
                audit_tip_sha256_hex            TEXT,
                binary_modified_on_disk         INTEGER,
                consecutive_challenge_failures  INTEGER
            );",
        )?;
        let rows = self
            .witness
            .lock()
            .map(|w| w.snapshot_rows())
            .unwrap_or_default();
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_peer_attestations
                (peer_fp_hex, reported_unix_ms, agent_exe_sha256_hex, bpf_obj_sha256_hex,
                 probes_expected, probes_attached, event_log_seq, audit_log_seq,
                 audit_tip_sha256_hex, binary_modified_on_disk, consecutive_challenge_failures)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        for r in rows {
            stmt.execute(params![
                r.peer_fp_hex,
                i64::try_from(r.reported_unix_ms).unwrap_or(i64::MAX),
                r.agent_exe_sha256_hex,
                r.bpf_obj_sha256_hex,
                i64::from(r.probes_expected),
                i64::from(r.probes_attached),
                i64::try_from(r.event_log_seq).unwrap_or(i64::MAX),
                i64::try_from(r.audit_log_seq).unwrap_or(i64::MAX),
                r.audit_tip_sha256_hex,
                i64::from(r.binary_modified_on_disk),
                i64::from(r.consecutive_challenge_failures),
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_herd_blocks — active quorum-signed herd-immunity artifact blocks.
// ---------------------------------------------------------------------------

/// `bowery_herd_blocks` — active verified artifact blocks received from (or
/// broadcast to) the mesh via herd immunity.
#[derive(Debug)]
pub struct BoweryHerdBlocksTable {
    store: crate::herd::HerdBlockStore,
}

impl BoweryHerdBlocksTable {
    pub fn new(store: crate::herd::HerdBlockStore) -> Self {
        Self { store }
    }
}

impl BoweryTable for BoweryHerdBlocksTable {
    fn name(&self) -> &'static str {
        "bowery_herd_blocks"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_herd_blocks (
                artifact_sha256_hex TEXT,
                originator_fp_hex   TEXT,
                rule_id             TEXT,
                episode_id          TEXT,
                witness_count       INTEGER,
                issued_unix_ms      INTEGER,
                expires_unix_ms     INTEGER,
                enforced            INTEGER
            );",
        )?;
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_herd_blocks
                (artifact_sha256_hex, originator_fp_hex, rule_id, episode_id,
                 witness_count, issued_unix_ms, expires_unix_ms, enforced)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for b in self.store.snapshot() {
            stmt.execute(params![
                b.artifact_sha256_hex,
                b.originator_fp_hex,
                b.rule_id,
                b.episode_id,
                i64::try_from(b.witness_count).unwrap_or(i64::MAX),
                i64::try_from(b.issued_unix_ms).unwrap_or(i64::MAX),
                i64::try_from(b.expires_unix_ms).unwrap_or(i64::MAX),
                i64::from(b.enforced),
            ])?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_corroboration_status — why the mesh rounds produced nothing.
// ---------------------------------------------------------------------------

/// `bowery_corroboration_status` — one row per claim kind.
///
/// `bowery_detections` reports how often each rule fired, and for the
/// corroboration kinds the answer is usually zero. Zero is ambiguous in
/// the way this codebase keeps paying for: nothing suspicious happened,
/// or every claim was discarded before anyone was asked.
///
/// Measured over six hours on the reference fleet: 87 claims raised for
/// `net.inbound_connect`, 87 dropped because the connecting host was a
/// workstation no mesh peer can answer for, and a detection count of
/// `0`. The engine was working perfectly and had nothing it could ask,
/// and there was no way to tell that from a quiet network.
///
/// The same role `bowery_probe_status` plays for the sensors.
#[derive(Debug)]
pub struct BoweryCorroborationStatusTable {
    stats: Option<Arc<crate::corroboration::stats::CorroborationStats>>,
}

impl BoweryCorroborationStatusTable {
    #[must_use]
    pub fn new(stats: Option<Arc<crate::corroboration::stats::CorroborationStats>>) -> Self {
        Self { stats }
    }
}

impl BoweryTable for BoweryCorroborationStatusTable {
    fn name(&self) -> &'static str {
        "bowery_corroboration_status"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_corroboration_status (
                kind         TEXT,
                raised       INTEGER,
                -- Dropped because no pinned peer could speak to it. On a
                -- host whose inbound connections come from outside the
                -- mesh this is nearly all of them, and it is not a fault.
                no_audience  INTEGER,
                deduped      INTEGER,
                shed         INTEGER,
                rounds       INTEGER,
                corroborated INTEGER,
                denied       INTEGER,
                refused      INTEGER,
                no_reply     INTEGER,
                -- Not in your window, but I do this routinely.
                -- Neither a sighting nor a denial; without a column of
                -- its own, a round that heard it looks exactly like a
                -- round that heard nothing.
                habitual     INTEGER
            );",
        )?;
        let Some(stats) = self.stats.as_ref() else {
            return Ok(());
        };
        let mut stmt = conn.prepare(
            "INSERT INTO bowery_corroboration_status
                (kind, raised, no_audience, deduped, shed, rounds,
                 corroborated, denied, refused, no_reply, habitual)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        for (kind, c) in stats.snapshot() {
            let _ = stmt.execute(params![
                kind,
                i64::try_from(c.raised).unwrap_or(i64::MAX),
                i64::try_from(c.no_audience).unwrap_or(i64::MAX),
                i64::try_from(c.deduped).unwrap_or(i64::MAX),
                i64::try_from(c.shed).unwrap_or(i64::MAX),
                i64::try_from(c.rounds).unwrap_or(i64::MAX),
                i64::try_from(c.corroborated).unwrap_or(i64::MAX),
                i64::try_from(c.denied).unwrap_or(i64::MAX),
                i64::try_from(c.refused).unwrap_or(i64::MAX),
                i64::try_from(c.no_reply).unwrap_or(i64::MAX),
                i64::try_from(c.habitual).unwrap_or(i64::MAX),
            ]);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_events — the append-only local history.
// ---------------------------------------------------------------------------

/// `bowery_events` — one row per observed host event, in append order.
///
/// This is the table that turns "an alert fired at 14:32" into "here is
/// what the host was doing at 14:32", and it is the only place
/// `ProcessExit` / `NetworkConnect` / `FileOpen` are retained at all —
/// the analyzer has no scoring path for them, so before this they were
/// collected by the eBPF loader and discarded.
///
/// Unlike every other table here, this one does **not** copy its rows
/// into the query connection. The event log is already a `SQLite` file,
/// so it is `ATTACH`ed read-only and exposed as a view: queries run
/// against its real indexes, and a multi-million-row history costs
/// nothing to register. Materialising it the way `bowery_peers` does
/// would mean copying the entire log on every query.
///
/// The attach is read-only (`mode=ro`) as defence in depth. The
/// SELECT-only authorizer already rejects writes at query time, but
/// `register` runs *before* that authorizer is installed, so the file
/// itself is what enforces it here.
#[derive(Debug)]
pub struct BoweryEventsTable {
    log: Option<Arc<bowery_eventlog::EventLog>>,
}

/// Columns mirrored from the event log's own schema, so the view is a
/// straight passthrough and the two can't drift into different names.
const EVENTS_COLUMNS: &str = "seq, ts_unix_ms, kind, pid, ppid, uid, comm, exe_path, args, \
                              exit_code, net_family, dst_addr, dst_port, local_port, local_addr, direction, \
                              path, file_op, open_flags";

const EVENTS_EMPTY_DDL: &str = "CREATE TABLE IF NOT EXISTS bowery_events (
    seq          INTEGER,
    ts_unix_ms   INTEGER,
    kind         TEXT,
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
);";

impl BoweryEventsTable {
    pub fn new(log: Option<Arc<bowery_eventlog::EventLog>>) -> Self {
        Self { log }
    }

    /// Path to attach, or `None` when there is nothing attachable.
    ///
    /// An in-memory log belongs to another connection and cannot be
    /// reached from here; that is a real limitation of `path =
    /// ":memory:"`, and `bowery_eventlog_status.queryable` reports it
    /// rather than leaving an operator to wonder why history is empty.
    fn attachable_path(&self) -> Option<PathBuf> {
        let log = self.log.as_ref()?;
        let path = log.path();
        if path.as_os_str() == ":memory:" {
            return None;
        }
        path.is_file().then(|| path.to_path_buf())
    }
}

impl BoweryTable for BoweryEventsTable {
    fn name(&self) -> &'static str {
        "bowery_events"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        let Some(path) = self.attachable_path() else {
            // Register the shape even with no data behind it, so a query
            // written against a recording host doesn't error out against
            // one that isn't recording — it just returns no rows.
            conn.execute_batch(EVENTS_EMPTY_DDL)?;
            return Ok(());
        };
        let uri = format!("file:{}?mode=ro", path.display());
        if let Err(e) = conn.execute("ATTACH DATABASE ?1 AS bowery_eventlog_db", params![uri]) {
            // Degrade to the empty shape rather than failing the whole
            // query: one unreadable history file must not take down
            // every other table in the same statement.
            warn!(error = %e, path = %path.display(), "event log attach failed; bowery_events will be empty");
            conn.execute_batch(EVENTS_EMPTY_DDL)?;
            return Ok(());
        }
        // A TEMP view, not a plain one: SQLite refuses to let a view in
        // `main` reference an attached database ("view ... cannot
        // reference objects in database ..."), and the `temp` schema is
        // the documented exemption. It also resolves first for an
        // unqualified `bowery_events`, which is how operators write it.
        conn.execute_batch(&format!(
            "CREATE TEMP VIEW IF NOT EXISTS bowery_events AS
             SELECT {EVENTS_COLUMNS} FROM bowery_eventlog_db.events;"
        ))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_edge_events — off-host mirrored high-signal events on a bridge.
// ---------------------------------------------------------------------------

/// `bowery_edge_events` — unified SQL view over `<edge_logs_dir>/<edge_fp>.db`
/// `SQLite` files written by a `[bridge]` agent, remaining queryable even after
/// an untrusted edge host has been disconnected, revoked, or destroyed.
#[derive(Debug)]
pub struct BoweryEdgeEventsTable {
    edge_logs_dir: Option<PathBuf>,
}

const MAX_MIRRORED_ROWS_PER_EDGE: i64 = 10_000;

impl BoweryEdgeEventsTable {
    #[must_use]
    pub fn new(edge_logs_dir: Option<PathBuf>) -> Self {
        Self { edge_logs_dir }
    }
}

impl BoweryTable for BoweryEdgeEventsTable {
    fn name(&self) -> &'static str {
        "bowery_edge_events"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_edge_events (
                edge_fp      TEXT,
                seq          INTEGER,
                ts_unix_ms   INTEGER,
                kind         TEXT,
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
            );",
        )?;

        let Some(dir) = self.edge_logs_dir.as_ref() else {
            return Ok(());
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Ok(());
        };
        let mut db_files: Vec<(String, PathBuf)> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let path = e.path();
                if path.extension().and_then(|x| x.to_str()) != Some("db") {
                    return None;
                }
                let stem = path.file_stem()?.to_str()?.to_string();
                if stem.len() != 64 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                Some((stem, path))
            })
            .collect();
        db_files.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut ins = conn.prepare(
            "INSERT INTO bowery_edge_events (
                edge_fp, seq, ts_unix_ms, kind, pid, ppid, uid, comm, exe_path, args,
                exit_code, net_family, dst_addr, dst_port, local_port, local_addr,
                direction, path, file_op, open_flags
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                       ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        )?;

        for (edge_fp, db_path) in db_files {
            let Ok(src) = rusqlite::Connection::open_with_flags(
                &db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) else {
                continue;
            };
            let Ok(mut sel) = src.prepare(&format!(
                "SELECT {EVENTS_COLUMNS} FROM events ORDER BY seq DESC LIMIT ?1"
            )) else {
                continue;
            };
            let Ok(mut rows) = sel.query(params![MAX_MIRRORED_ROWS_PER_EDGE]) else {
                continue;
            };
            while let Ok(Some(r)) = rows.next() {
                let _ = ins.execute(params![
                    &edge_fp,
                    r.get::<_, Option<i64>>(0).unwrap_or(None),
                    r.get::<_, Option<i64>>(1).unwrap_or(None),
                    r.get::<_, Option<String>>(2).unwrap_or(None),
                    r.get::<_, Option<i64>>(3).unwrap_or(None),
                    r.get::<_, Option<i64>>(4).unwrap_or(None),
                    r.get::<_, Option<i64>>(5).unwrap_or(None),
                    r.get::<_, Option<String>>(6).unwrap_or(None),
                    r.get::<_, Option<String>>(7).unwrap_or(None),
                    r.get::<_, Option<String>>(8).unwrap_or(None),
                    r.get::<_, Option<i64>>(9).unwrap_or(None),
                    r.get::<_, Option<String>>(10).unwrap_or(None),
                    r.get::<_, Option<String>>(11).unwrap_or(None),
                    r.get::<_, Option<i64>>(12).unwrap_or(None),
                    r.get::<_, Option<i64>>(13).unwrap_or(None),
                    r.get::<_, Option<String>>(14).unwrap_or(None),
                    r.get::<_, Option<String>>(15).unwrap_or(None),
                    r.get::<_, Option<String>>(16).unwrap_or(None),
                    r.get::<_, Option<String>>(17).unwrap_or(None),
                    r.get::<_, Option<i64>>(18).unwrap_or(None),
                ]);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_eventlog_status — coverage telemetry for the history itself.
// ---------------------------------------------------------------------------

/// `bowery_eventlog_status` — is this host actually recording?
///
/// A silent sensor is the EDR failure that matters most: an empty
/// `bowery_events` looks identical whether the host was quiet or stopped
/// recording an hour ago. This table makes the difference queryable, and
/// fleet-wide with `--fanout`:
///
/// ```sql
/// SELECT _agent_name, recording, queryable, dropped, newest_ts_unix_ms
/// FROM bowery_eventlog_status
/// ```
///
/// `dropped` is the count of events shed because the writer queue was
/// full — a non-zero value means the history has holes, and roughly
/// where.
#[derive(Debug)]
pub struct BoweryEventLogStatusTable {
    log: Option<Arc<bowery_eventlog::EventLog>>,
    dropped: Option<Arc<std::sync::atomic::AtomicU64>>,
    health: Option<Arc<crate::eventlog_writer::WriteHealth>>,
}

impl BoweryEventLogStatusTable {
    pub fn new(
        log: Option<Arc<bowery_eventlog::EventLog>>,
        dropped: Option<Arc<std::sync::atomic::AtomicU64>>,
    ) -> Self {
        Self {
            log,
            dropped,
            health: None,
        }
    }

    /// Attach write-failure reporting. Without it the view can say
    /// "recording" while every write is failing — which is exactly what
    /// happened, and exactly what this table exists to prevent.
    #[must_use]
    pub(crate) fn with_health(mut self, health: Arc<crate::eventlog_writer::WriteHealth>) -> Self {
        self.health = Some(health);
        self
    }
}

impl BoweryTable for BoweryEventLogStatusTable {
    fn name(&self) -> &'static str {
        "bowery_eventlog_status"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_eventlog_status (
                recording          INTEGER,
                queryable          INTEGER,
                path               TEXT,
                rows               INTEGER,
                oldest_ts_unix_ms  INTEGER,
                newest_ts_unix_ms  INTEGER,
                highest_seq        INTEGER,
                dropped            INTEGER,
                write_failed       INTEGER,
                last_error         TEXT
            );",
        )?;

        let dropped = self
            .dropped
            .as_ref()
            .map_or(0, |d| d.load(std::sync::atomic::Ordering::Relaxed));
        let (write_failed, last_error) = self.health.as_ref().map_or((0, None), |h| {
            (
                h.failed.load(std::sync::atomic::Ordering::Relaxed),
                h.last_error.lock().ok().and_then(|g| g.clone()),
            )
        });

        let (recording, queryable, path, stats) = match &self.log {
            Some(log) => {
                let p = log.path().to_path_buf();
                // Queryable and recording are genuinely different: an
                // in-memory log records fine but no query connection can
                // reach it.
                let queryable = p.as_os_str() != ":memory:" && p.is_file();
                (true, queryable, p.display().to_string(), log.stats().ok())
            }
            None => (false, false, String::new(), None),
        };
        let stats = stats.unwrap_or_default();

        conn.execute(
            "INSERT INTO bowery_eventlog_status
                (recording, queryable, path, rows, oldest_ts_unix_ms,
                 newest_ts_unix_ms, highest_seq, dropped, write_failed, last_error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                i64::from(recording),
                i64::from(queryable),
                path,
                i64::try_from(stats.rows).unwrap_or(i64::MAX),
                stats
                    .oldest_ts_unix_ms
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                stats
                    .newest_ts_unix_ms
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                i64::try_from(stats.highest_seq).unwrap_or(i64::MAX),
                i64::try_from(dropped).unwrap_or(i64::MAX),
                i64::try_from(write_failed).unwrap_or(i64::MAX),
                last_error,
            ],
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bowery_honeytokens — deployed honeytoken lures (blinded; zero raw secrets).
// ---------------------------------------------------------------------------

/// `bowery_honeytokens` — one row per deployed honeytoken lure on this host.
///
/// Exposes lure placement, current rotation epoch, domain-separated blinded
/// token hash (`token_blind_hash`), active containment posture
/// (`response_mode`), whether `lsm/file_open` is attached (`kernel_lsm`),
/// optional local canary listener address (`canary_addr`), rotation schedule,
/// and cumulative hit telemetry — with **zero** raw secret values so fleet
/// fan-out queries never disclose active decoys.
#[derive(Debug)]
pub struct BoweryHoneytokensTable {
    manager: Option<Arc<crate::honeytokens::HoneytokenManager>>,
    baseline: Arc<Baseline>,
}

impl BoweryHoneytokensTable {
    #[must_use]
    pub fn new(
        manager: Option<Arc<crate::honeytokens::HoneytokenManager>>,
        baseline: Arc<Baseline>,
    ) -> Self {
        Self { manager, baseline }
    }
}

impl BoweryTable for BoweryHoneytokensTable {
    fn name(&self) -> &'static str {
        "bowery_honeytokens"
    }

    fn register(&self, conn: &Connection) -> Result<(), TableError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bowery_honeytokens (
                lure_id               TEXT,
                template              TEXT,
                path                  TEXT,
                epoch                 INTEGER,
                token_blind_hash      TEXT,
                response_mode         TEXT,
                kernel_lsm            INTEGER,
                canary_addr           TEXT,
                rotated_unix_ms       INTEGER,
                next_rotation_unix_ms INTEGER,
                hits                  INTEGER,
                last_hit_unix_ms      INTEGER,
                status                TEXT
            );",
        )?;

        let mut stmt = conn.prepare(
            "INSERT INTO bowery_honeytokens (
                lure_id, template, path, epoch, token_blind_hash, response_mode,
                kernel_lsm, canary_addr, rotated_unix_ms, next_rotation_unix_ms,
                hits, last_hit_unix_ms, status
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;

        if let Some(ref mgr) = self.manager {
            for row in mgr.snapshot_rows() {
                stmt.execute(params![
                    row.lure_id,
                    row.template,
                    row.path,
                    i64::try_from(row.epoch).unwrap_or(i64::MAX),
                    row.token_blind_hash,
                    row.response_mode,
                    i64::from(row.kernel_lsm),
                    row.canary_addr,
                    i64::try_from(row.rotated_unix_ms).unwrap_or(i64::MAX),
                    i64::try_from(row.next_rotation_unix_ms).unwrap_or(i64::MAX),
                    i64::try_from(row.hits).unwrap_or(i64::MAX),
                    row.last_hit_unix_ms
                        .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                    row.status,
                ])?;
            }
        } else if let Ok(persisted) = self.baseline.snapshot_honeytoken_lures() {
            for rec in persisted {
                stmt.execute(params![
                    rec.lure_id,
                    rec.template,
                    rec.path,
                    i64::try_from(rec.epoch).unwrap_or(i64::MAX),
                    rec.primary_blind_hash,
                    "disabled",
                    0i64,
                    "",
                    i64::try_from(rec.rotated_unix_ms).unwrap_or(i64::MAX),
                    i64::try_from(rec.next_rotation_unix_ms).unwrap_or(i64::MAX),
                    i64::try_from(rec.hits).unwrap_or(i64::MAX),
                    rec.last_hit_unix_ms
                        .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                    "disabled",
                ])?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod corroboration_status_tests {
    use super::*;
    use crate::corroboration::stats::CorroborationStats;

    fn query(table: &BoweryCorroborationStatusTable, sql: &str) -> Vec<Vec<String>> {
        let conn = Connection::open_in_memory().expect("sqlite");
        table
            .register(&conn)
            .expect("register must bind every column");
        let mut stmt = conn.prepare(sql).expect("prepare");
        let n = stmt.column_count();
        stmt.query_map([], |r| {
            (0..n)
                .map(|i| {
                    r.get::<_, rusqlite::types::Value>(i)
                        .map(|v| format!("{v:?}"))
                })
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .expect("query")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("rows")
    }

    /// The shape seen on the fleet, made answerable.
    ///
    /// 87 claims raised for `net.inbound_connect`, 87 dropped for want
    /// of anyone to ask, and `bowery_detections` reading 0. Without
    /// this view an operator cannot tell that from a quiet network.
    #[test]
    fn a_starved_kind_is_distinguishable_from_a_quiet_one() {
        let stats = Arc::new(CorroborationStats::new());
        for _ in 0..87 {
            stats.raised("net.inbound_connect");
            stats.no_audience("net.inbound_connect");
        }
        stats.raised("file.access");
        stats.round("file.access", 1, 0, 0, 2, 4);

        let table = BoweryCorroborationStatusTable::new(Some(stats));
        let rows = query(
            &table,
            "SELECT kind, raised, no_audience, rounds, habitual \
             FROM bowery_corroboration_status ORDER BY kind",
        );
        assert_eq!(rows.len(), 2, "one row per kind");
        assert!(rows[0][0].contains("file.access"), "{rows:?}");
        assert!(
            rows[0][3].contains('1'),
            "file.access ran a round: {rows:?}"
        );
        assert!(rows[1][0].contains("net.inbound_connect"), "{rows:?}");
        assert!(rows[1][1].contains("87"), "raised: {rows:?}");
        assert!(rows[1][2].contains("87"), "no_audience: {rows:?}");
        // The bucket that had no column. On otter1 eight rounds ran,
        // every one with an audience, and the counted outcomes summed
        // to one — the rest were habitual and invisible, because this
        // table is where a round explains itself and it had nowhere to
        // say so.
        assert!(
            rows[0][4].contains('4'),
            "habitual must be counted: {rows:?}"
        );
        assert!(
            rows[1][3].contains('0'),
            "and no round was ever run: {rows:?}"
        );
    }

    /// An agent with corroboration disabled has no counters, and an
    /// empty table is the honest rendering — not zeros, which would
    /// claim the engine ran and found nothing.
    #[test]
    fn an_engine_that_never_started_reports_no_rows() {
        let table = BoweryCorroborationStatusTable::new(None);
        let rows = query(&table, "SELECT kind FROM bowery_corroboration_status");
        assert!(rows.is_empty());
    }
}

#[cfg(test)]
mod mesh_peers_tests {
    use std::time::Duration;

    use super::*;

    /// Registering the table with at least one peer present.
    ///
    /// The reason this test exists: `bowery_mesh_peers` gained two
    /// columns and the INSERT's placeholder list was not extended with
    /// them — nine columns, seven `?`s. That compiles, because `SQLite`
    /// only binds at run time, and every existing test registered the
    /// table with an *empty* peer list, so the INSERT never executed
    /// and nothing failed. It would have surfaced as a broken view on a
    /// live agent and nowhere else.
    #[test]
    fn the_view_populates_with_a_peer_present() {
        let peer = bowery_mesh::PeerInfo {
            fingerprint: bowery_crypto::Fingerprint::from_bytes([7u8; 32]),
            verifying_key: bowery_crypto::Identity::from_seed([7u8; 32]).verifying_key(),
            whisper_addr: "127.0.0.1:9902".parse().unwrap(),
            agent_version: "0.2.0+abcdef1".into(),
            platform: bowery_proto::platform_key(),
            role_vector: None,
            bloom_advert: None,
            membership_grant: None,
            log_report: None,
            attestation: None,
            location: PeerLocation::new(25.8, -80.2, "Miami, US", "tailscale"),
        };
        let (_tx, rx) = watch::channel(vec![peer]);
        let dir = tempfile::tempdir().unwrap();
        let kn = Arc::new(
            KnownNeighbors::open(dir.path().join("kn.json"), Duration::from_mins(1)).unwrap(),
        );
        let table = BoweryMeshPeersTable::new(rx, kn);

        let conn = Connection::open_in_memory().expect("sqlite");
        table
            .register(&conn)
            .expect("register must bind every column");

        #[allow(clippy::type_complexity)]
        let (version, platform, comparable, lat, lon, label, source): (
            String,
            String,
            i64,
            Option<f64>,
            Option<f64>,
            Option<String>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT agent_version, platform, comparable, \
                        location_lat, location_lon, location_label, location_source \
                 FROM bowery_mesh_peers",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .expect("the row must be readable");
        assert_eq!(version, "0.2.0+abcdef1");
        assert_eq!(platform, bowery_proto::platform_key());
        assert_eq!(comparable, 1, "a peer on our own platform is comparable");
        assert!((lat.unwrap() - 25.8).abs() < 1e-9);
        assert!((lon.unwrap() - (-80.2)).abs() < 1e-9);
        assert_eq!(label.as_deref(), Some("Miami, US"));
        assert_eq!(source.as_deref(), Some("tailscale"));
    }

    #[test]
    fn bowery_location_table_reports_none_and_some() {
        let (tx, rx) = watch::channel(None);
        let conn = Connection::open_in_memory().expect("sqlite");
        BoweryLocationTable::new(rx.clone())
            .register(&conn)
            .expect("register empty");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM bowery_location", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);

        tx.send_replace(PeerLocation::new(48.9, 2.4, "Paris, FR", "timezone"));
        let conn2 = Connection::open_in_memory().expect("sqlite");
        BoweryLocationTable::new(rx)
            .register(&conn2)
            .expect("register populated");
        let (lat, lon, label, source): (f64, f64, String, String) = conn2
            .query_row(
                "SELECT lat, lon, label, source FROM bowery_location",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert!((lat - 48.9).abs() < 1e-9);
        assert!((lon - 2.4).abs() < 1e-9);
        assert_eq!(label, "Paris, FR");
        assert_eq!(source, "timezone");
    }

    /// A peer on another architecture is reachable, healthy, and unable
    /// to speak to our binaries. That has to be visible *before* an
    /// incident, which is the whole reason this column exists.
    #[test]
    fn a_cross_platform_peer_reads_as_not_comparable() {
        let mut peer = bowery_mesh::PeerInfo {
            fingerprint: bowery_crypto::Fingerprint::from_bytes([8u8; 32]),
            verifying_key: bowery_crypto::Identity::from_seed([8u8; 32]).verifying_key(),
            whisper_addr: "127.0.0.1:9903".parse().unwrap(),
            agent_version: "0.2.0+abcdef1".into(),
            platform: "s390x/linux".into(),
            role_vector: None,
            bloom_advert: None,
            membership_grant: None,
            log_report: None,
            attestation: None,
            location: None,
        };
        let (_tx, rx) = watch::channel(vec![peer.clone()]);
        let dir = tempfile::tempdir().unwrap();
        let kn = Arc::new(
            KnownNeighbors::open(dir.path().join("kn.json"), Duration::from_mins(1)).unwrap(),
        );
        let conn = Connection::open_in_memory().expect("sqlite");
        BoweryMeshPeersTable::new(rx, kn.clone())
            .register(&conn)
            .expect("register");
        let comparable: i64 = conn
            .query_row("SELECT comparable FROM bowery_mesh_peers", [], |r| r.get(0))
            .unwrap();
        assert_eq!(comparable, 0, "another architecture cannot compare");

        // A peer too old to publish a platform is unknown, and unknown
        // is treated as incomparable rather than assumed compatible.
        peer.platform = String::new();
        let (_tx2, rx2) = watch::channel(vec![peer]);
        let conn2 = Connection::open_in_memory().expect("sqlite");
        BoweryMeshPeersTable::new(rx2, kn)
            .register(&conn2)
            .expect("register");
        let unknown: i64 = conn2
            .query_row("SELECT comparable FROM bowery_mesh_peers", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            unknown, 0,
            "an unstated platform must not read as compatible"
        );
    }
}

#[cfg(test)]
mod probe_status_tests {
    use super::*;
    use bowery_events::source::{PROBE_EXEC, ProbeHealth};

    fn query(table: &BoweryProbeStatusTable, sql: &str) -> Vec<Vec<String>> {
        let conn = Connection::open_in_memory().expect("sqlite");
        table.register(&conn).expect("register");
        let mut stmt = conn.prepare(sql).expect("prepare");
        let n = stmt.column_count();
        stmt.query_map([], |r| {
            Ok((0..n)
                .map(|i| {
                    r.get::<_, Option<String>>(i)
                        .unwrap_or_default()
                        .unwrap_or_default()
                })
                .collect())
        })
        .expect("query")
        .collect::<Result<Vec<_>, _>>()
        .expect("rows")
    }

    /// The object's identity is queryable by name.
    ///
    /// It exists because this fleet ran a new agent against a stale
    /// kernel object: every probe reported attached and healthy while
    /// the newest one was simply absent. Nothing in the agent's version
    /// string speaks for the object, so an operator has to be able to
    /// diff the object itself across hosts.
    #[test]
    fn reports_which_kernel_object_is_loaded() {
        let health = Arc::new(ProbeHealth::new());
        health.mark_attached(PROBE_EXEC);
        health.set_object(
            std::path::Path::new("/usr/local/lib/bowery/bowery-ebpf"),
            b"abc",
        );

        let rows = query(
            &BoweryProbeStatusTable::new(Some(health)),
            "SELECT object_path, object_sha256 FROM bowery_probe_status LIMIT 1",
        );
        assert_eq!(rows[0][0], "/usr/local/lib/bowery/bowery-ebpf");
        // SHA-256 of "abc".
        assert_eq!(
            rows[0][1],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// A sensor that loaded nothing reports nothing, rather than a
    /// stale or invented hash.
    #[test]
    fn an_object_that_was_never_loaded_reads_as_absent() {
        let health = Arc::new(ProbeHealth::new());
        health.mark_attached(PROBE_EXEC);
        let rows = query(
            &BoweryProbeStatusTable::new(Some(health)),
            "SELECT object_sha256 FROM bowery_probe_status LIMIT 1",
        );
        assert_eq!(rows[0][0], "", "unknown must not read as a value");
    }

    /// And a host with no source at all still answers the question.
    #[test]
    fn no_source_at_all_still_returns_a_row() {
        let rows = query(
            &BoweryProbeStatusTable::new(None),
            "SELECT probe, CAST(watching AS TEXT), object_sha256 FROM bowery_probe_status",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][1], "0", "not watching is the finding");
    }
}

#[cfg(test)]
mod alerts_view_tests {
    use super::*;
    use bowery_proto::{Alert, AlertConfirmation};
    use std::time::Duration;

    /// Every confirmation column the operator docs promise, queried by
    /// name.
    ///
    /// This view had no coverage at all, and the columns are an
    /// operator-facing contract: a rename or a forgotten binding
    /// surfaces as `no such column` in someone's console at the moment
    /// they are chasing an alert, not in CI. Selecting them explicitly
    /// (rather than `SELECT *`) is the point — that is how a real query
    /// fails.
    #[tokio::test]
    async fn exposes_every_confirmation_column() {
        let inbox = Arc::new(AlertInbox::new(16, Duration::from_hours(1)));
        let _ = inbox.append(Alert {
            model_explanation: String::new(),
            originator_fp: vec![0xab; 32],
            rule_id: "cred.read_netrc".into(),
            episode_id: "corr-net.inbound_connect-deadbeef".into(),
            exe_sha256_hex: String::new(),
            exe_path: String::new(),
            suspicion: 0.85,
            rationale: "inbound connection from 10.0.0.2 to 10.0.0.1:22".into(),
            suggested_actions: Vec::new(),
            // Must be recent: the inbox evicts by retention, so a
            // fixed past timestamp yields an empty view.
            ts_unix_ms: crate::inbox::current_unix_ms(),
            backend: "test".into(),
            confirmation: Some(AlertConfirmation {
                peers_asked: 4,
                peers_unseen: 1,
                peers_seen: 0,
                peers_no_reply: 2,
                peers_refused: 1,
                peers_incomparable: 0,
                peers_familiar: 0,
                quorum: 1,
                confirmed: true,
            }),
            context: Vec::new(),
        });

        let sql = bowery_sql::Sql::new().with_extra_table(Arc::new(BoweryAlertsTable::new(inbox)));
        let rows = sql
            .query(
                "SELECT episode_id, confirmed, peers_asked, peers_unseen, peers_seen,
                        peers_refused, rationale
                 FROM bowery_alerts WHERE episode_id LIKE 'corr-%'",
                Duration::from_secs(5),
            )
            .await
            .expect("the documented query must run");

        assert_eq!(rows.len(), 1);
        let got = |name: &str| {
            rows[0].columns.iter().find(|(c, _)| c == name).map_or_else(
                || panic!("column {name} missing"),
                |(_, v)| format!("{v:?}"),
            )
        };
        assert!(got("confirmed").contains('1'), "{}", got("confirmed"));
        assert!(got("peers_unseen").contains('1'));
        assert!(got("peers_refused").contains('1'));
        assert!(got("peers_asked").contains('4'));
    }

    /// An alert with no whisper round leaves the confirmation columns
    /// NULL, so "nobody was asked" stays distinguishable from "asked,
    /// and nobody agreed".
    #[tokio::test]
    async fn an_unwhispered_alert_has_null_confirmation_columns() {
        let inbox = Arc::new(AlertInbox::new(16, Duration::from_hours(1)));
        let _ = inbox.append(Alert {
            model_explanation: String::new(),
            originator_fp: vec![0xcd; 32],
            rule_id: "cred.read_netrc".into(),
            episode_id: "ep-plain".into(),
            exe_sha256_hex: String::new(),
            exe_path: "/bin/true".into(),
            suspicion: 0.5,
            rationale: "x".into(),
            suggested_actions: Vec::new(),
            ts_unix_ms: crate::inbox::current_unix_ms(),
            backend: "test".into(),
            confirmation: None,
            context: Vec::new(),
        });
        let sql = bowery_sql::Sql::new().with_extra_table(Arc::new(BoweryAlertsTable::new(inbox)));
        let rows = sql
            .query(
                "SELECT episode_id FROM bowery_alerts WHERE peers_refused IS NULL",
                Duration::from_secs(5),
            )
            .await
            .expect("query");
        assert_eq!(rows.len(), 1, "absent confirmation must render as NULL");
    }

    /// One row per episode, not one per alert.
    ///
    /// An episode produces several alerts as it is refined — the
    /// pre-filter one, then the LLM's, then a quorum-confirmed one — and
    /// each supersedes the last rather than accompanying it. The console
    /// and `bowery notify` have always collapsed them; this view did not,
    /// so the live fleet reported `/usr/bin/bowery` twice for a single
    /// finding and an operator comparing the two surfaces got different
    /// counts for the same inbox.
    #[tokio::test]
    async fn a_superseded_alert_does_not_get_its_own_row() {
        let inbox = Arc::new(AlertInbox::new(16, Duration::from_hours(1)));
        let base = |rationale: &str, suspicion: f32| Alert {
            model_explanation: String::new(),
            originator_fp: vec![0x11; 32],
            rule_id: "cred.read_netrc".into(),
            episode_id: "ep-27234-refined".into(),
            exe_sha256_hex: "ea7ac6f7".into(),
            exe_path: "/usr/bin/bowery".into(),
            suspicion,
            rationale: rationale.into(),
            suggested_actions: Vec::new(),
            ts_unix_ms: crate::inbox::current_unix_ms(),
            backend: "test".into(),
            confirmation: None,
            context: Vec::new(),
        };
        let _ = inbox.append(base("pre-filter score above threshold", 1.0));
        let _ = inbox.append(base("the model looked and found nothing", 0.2));

        let sql = bowery_sql::Sql::new().with_extra_table(Arc::new(BoweryAlertsTable::new(inbox)));
        let rows = sql
            .query(
                "SELECT rationale FROM bowery_alerts WHERE episode_id = 'ep-27234-refined'",
                Duration::from_secs(5),
            )
            .await
            .expect("query");
        assert_eq!(rows.len(), 1, "two alerts for one episode must be one row");
        // And the surviving row is the refinement, not the thing it
        // replaced — keeping the older one would report a verdict that
        // has already been overturned.
        assert!(
            format!("{:?}", rows[0].columns).contains("found nothing"),
            "the newest alert must win: {:?}",
            rows[0].columns
        );
    }

    /// A blank episode is not an identity.
    ///
    /// Alerts carrying no episode are distinct findings that happen to
    /// share an empty field; keying on it would collapse every one of
    /// them into a single row and hide all but the last.
    #[tokio::test]
    async fn alerts_without_an_episode_never_collapse() {
        let inbox = Arc::new(AlertInbox::new(16, Duration::from_hours(1)));
        for path in ["/tmp/a", "/tmp/b", "/tmp/c"] {
            let _ = inbox.append(Alert {
                model_explanation: String::new(),
                originator_fp: vec![0x22; 32],
                rule_id: "cred.read_netrc".into(),
                episode_id: String::new(),
                exe_sha256_hex: String::new(),
                exe_path: path.into(),
                suspicion: 0.9,
                rationale: "x".into(),
                suggested_actions: Vec::new(),
                ts_unix_ms: crate::inbox::current_unix_ms(),
                backend: "test".into(),
                confirmation: None,
                context: Vec::new(),
            });
        }
        let sql = bowery_sql::Sql::new().with_extra_table(Arc::new(BoweryAlertsTable::new(inbox)));
        let rows = sql
            .query(
                "SELECT exe_path FROM bowery_alerts WHERE episode_id = ''",
                Duration::from_secs(5),
            )
            .await
            .expect("query");
        assert_eq!(rows.len(), 3);
    }
}
