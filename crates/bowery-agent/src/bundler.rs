//! Bounded cross-alert incident bundler.
//!
//! Correlates bursts of alerts sharing a process (`pid:<n>`) or executable
//! (`exe:<path>`) inside a 60-second sliding window. When at least
//! [`MIN_EPISODES`] distinct episodes spanning at least [`MIN_DISTINCT_RULES`]
//! distinct rules fire for the same key, emits one deterministic
//! [`IncidentBundle`] (`rule_id = "incident.bundle"`).
//!
//! Works identically with or without a local LLM: the deterministic bundle
//! alert is always emitted into `AlertInbox`, and when an LLM backend is
//! configured the caller additionally submits one summary pass so the
//! operator gets a single coherent narrative instead of N isolated lines.
//!
//! Memory is strictly bounded (`MAX_KEYS`, `MAX_ENTRIES_PER_KEY`) with zero
//! background threads so Raspberry Pi and constrained edge hosts pay no
//! measurable overhead.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Rule identifier stamped on correlated multi-alert incident bundles.
pub const BUNDLE_RULE_ID: &str = "incident.bundle";

/// Correlation sliding window.
pub const WINDOW: Duration = Duration::from_mins(1);
/// Minimum distinct episodes required before emitting a bundle.
pub const MIN_EPISODES: usize = 3;
/// Minimum distinct rule ids required so a noisy single rule never bundles.
pub const MIN_DISTINCT_RULES: usize = 2;
/// Per-key cooldown after emitting a bundle.
pub const COOLDOWN: Duration = Duration::from_mins(1);
/// Hard cap on tracked correlation keys.
const MAX_KEYS: usize = 256;
/// Hard cap on retained member observations per key.
const MAX_ENTRIES_PER_KEY: usize = 16;

/// One alert fed into [`AlertBundler::observe`].
#[derive(Debug, Clone)]
pub(crate) struct BundleObservation {
    pub episode_id: String,
    pub rule_id: String,
    pub suspicion: f32,
    pub summary: String,
    pub pid: Option<u32>,
    pub exe_path: Option<String>,
    pub ts: Instant,
}

impl BundleObservation {
    fn correlation_key(&self) -> Option<String> {
        if let Some(pid) = self.pid.filter(|&p| p > 0) {
            return Some(format!("pid:{pid}"));
        }
        self.exe_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(|p| format!("exe:{p}"))
    }
}

/// Correlated incident summary emitted once a key crosses the bundle bar.
#[derive(Debug, Clone)]
pub(crate) struct IncidentBundle {
    pub key: String,
    pub episode_id: String,
    pub max_suspicion: f32,
    pub rules: Vec<String>,
    pub member_episodes: Vec<String>,
    pub summaries: Vec<String>,
    pub pid: Option<u32>,
    pub exe_path: Option<String>,
}

struct Entry {
    episode_id: String,
    rule_id: String,
    suspicion: f32,
    summary: String,
    pid: Option<u32>,
    exe_path: Option<String>,
    ts: Instant,
}

struct KeyBucket {
    entries: VecDeque<Entry>,
    last_updated: Instant,
    last_bundled: Option<Instant>,
}

#[derive(Default)]
struct Inner {
    buckets: HashMap<String, KeyBucket>,
    seq: u64,
}

/// Thread-safe, memory-bounded cross-alert correlator.
#[derive(Debug, Default)]
pub(crate) struct AlertBundler {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("keys", &self.buckets.len())
            .field("seq", &self.seq)
            .finish()
    }
}

impl AlertBundler {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Record an emitted alert and return an [`IncidentBundle`] if its
    /// correlation key just crossed the multi-rule burst threshold.
    pub(crate) fn observe(&self, obs: BundleObservation) -> Option<IncidentBundle> {
        // Never self-bundle or drag zero-FP honeytoken tripwires into bundles.
        if obs.rule_id == BUNDLE_RULE_ID || obs.rule_id.starts_with("honeytoken.") {
            return None;
        }
        let key = obs.correlation_key()?;
        let now = obs.ts;

        let mut g = self.inner.lock().expect("bundler mutex poisoned");
        // Opportunistically drop stale buckets and keep total keys bounded.
        g.buckets
            .retain(|_, b| now.saturating_duration_since(b.last_updated) <= WINDOW + COOLDOWN);
        if !g.buckets.contains_key(&key)
            && g.buckets.len() >= MAX_KEYS
            && let Some(oldest_key) = g
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last_updated)
                .map(|(k, _)| k.clone())
        {
            g.buckets.remove(&oldest_key);
        }

        let bucket = g.buckets.entry(key.clone()).or_insert_with(|| KeyBucket {
            entries: VecDeque::with_capacity(MAX_ENTRIES_PER_KEY.min(8)),
            last_updated: now,
            last_bundled: None,
        });
        bucket.last_updated = now;

        while let Some(front) = bucket.entries.front() {
            if now.saturating_duration_since(front.ts) > WINDOW {
                bucket.entries.pop_front();
            } else {
                break;
            }
        }

        if bucket
            .entries
            .iter()
            .any(|e| e.episode_id == obs.episode_id)
        {
            return None;
        }
        if bucket.entries.len() >= MAX_ENTRIES_PER_KEY {
            bucket.entries.pop_front();
        }
        bucket.entries.push_back(Entry {
            episode_id: obs.episode_id,
            rule_id: obs.rule_id,
            suspicion: obs.suspicion,
            summary: obs.summary,
            pid: obs.pid,
            exe_path: obs.exe_path,
            ts: now,
        });

        if bucket
            .last_bundled
            .is_some_and(|t| now.saturating_duration_since(t) < COOLDOWN)
        {
            return None;
        }

        let distinct_episodes: HashSet<&str> = bucket
            .entries
            .iter()
            .map(|e| e.episode_id.as_str())
            .collect();
        if distinct_episodes.len() < MIN_EPISODES {
            return None;
        }

        let mut rules: Vec<String> = bucket.entries.iter().map(|e| e.rule_id.clone()).collect();
        rules.sort();
        rules.dedup();
        if rules.len() < MIN_DISTINCT_RULES {
            return None;
        }

        let max_suspicion = bucket
            .entries
            .iter()
            .map(|e| e.suspicion)
            .fold(0.0_f32, f32::max);
        let member_episodes: Vec<String> = bucket
            .entries
            .iter()
            .map(|e| e.episode_id.clone())
            .collect();
        let summaries: Vec<String> = bucket
            .entries
            .iter()
            .map(|e| format!("{}: {}", e.rule_id, e.summary))
            .collect();
        let pid = bucket.entries.iter().rev().find_map(|e| e.pid);
        let exe_path = bucket.entries.iter().rev().find_map(|e| e.exe_path.clone());
        bucket.last_bundled = Some(now);
        g.seq += 1;
        Some(IncidentBundle {
            key,
            episode_id: format!("bundle-{}", g.seq),
            max_suspicion,
            rules,
            member_episodes,
            summaries,
            pid,
            exe_path,
        })
    }

    #[cfg(test)]
    fn tracked_keys(&self) -> usize {
        self.inner
            .lock()
            .expect("bundler mutex poisoned")
            .buckets
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(
        ep: &str,
        rule: &str,
        suspicion: f32,
        pid: Option<u32>,
        ts: Instant,
    ) -> BundleObservation {
        BundleObservation {
            episode_id: ep.to_string(),
            rule_id: rule.to_string(),
            suspicion,
            summary: format!("hit for {rule}"),
            pid,
            exe_path: Some("/tmp/dropper".to_string()),
            ts,
        }
    }

    #[test]
    fn single_rule_repeated_never_bundles() {
        let b = AlertBundler::new();
        let t0 = Instant::now();
        for i in 0..5 {
            assert!(
                b.observe(obs(
                    &format!("ep-{i}"),
                    "cred.read_aws",
                    0.9,
                    Some(42),
                    t0 + Duration::from_secs(i)
                ))
                .is_none()
            );
        }
    }

    #[test]
    fn two_alerts_do_not_trigger_bundle() {
        let b = AlertBundler::new();
        let t0 = Instant::now();
        assert!(
            b.observe(obs("ep-1", "exec.tmp", 0.7, Some(42), t0))
                .is_none()
        );
        assert!(
            b.observe(obs(
                "ep-2",
                "cred.read_aws",
                0.9,
                Some(42),
                t0 + Duration::from_secs(5)
            ))
            .is_none()
        );
    }

    #[test]
    fn three_alerts_across_two_rules_emit_one_bundle_and_respect_cooldown() {
        let b = AlertBundler::new();
        let t0 = Instant::now();
        assert!(
            b.observe(obs("ep-1", "exec.tmp", 0.7, Some(42), t0))
                .is_none()
        );
        assert!(
            b.observe(obs(
                "ep-2",
                "cred.read_aws",
                0.9,
                Some(42),
                t0 + Duration::from_secs(4)
            ))
            .is_none()
        );
        let bundle = b
            .observe(obs(
                "ep-3",
                "net.c2_beacon",
                0.85,
                Some(42),
                t0 + Duration::from_secs(10),
            ))
            .expect("must emit bundle");
        assert_eq!(bundle.key, "pid:42");
        assert!((bundle.max_suspicion - 0.9).abs() < 1e-6);
        assert_eq!(
            bundle.rules,
            vec!["cred.read_aws", "exec.tmp", "net.c2_beacon"]
        );
        assert_eq!(bundle.member_episodes, vec!["ep-1", "ep-2", "ep-3"]);

        // Inside cooldown — suppressed.
        assert!(
            b.observe(obs(
                "ep-4",
                "ptrace.inject",
                0.95,
                Some(42),
                t0 + Duration::from_secs(20)
            ))
            .is_none()
        );
    }

    #[test]
    fn expired_entries_age_out() {
        let b = AlertBundler::new();
        let t0 = Instant::now();
        assert!(
            b.observe(obs("ep-1", "exec.tmp", 0.7, Some(42), t0))
                .is_none()
        );
        assert!(
            b.observe(obs(
                "ep-2",
                "cred.read_aws",
                0.9,
                Some(42),
                t0 + Duration::from_secs(2)
            ))
            .is_none()
        );
        assert!(
            b.observe(obs(
                "ep-3",
                "net.c2_beacon",
                0.85,
                Some(42),
                t0 + Duration::from_secs(75)
            ))
            .is_none(),
            "old entries past 60s window must not bundle"
        );
    }

    #[test]
    fn honeytoken_and_bundle_rules_are_ignored() {
        let b = AlertBundler::new();
        let t0 = Instant::now();
        assert!(
            b.observe(obs("ep-1", "honeytoken.file_read", 1.0, Some(7), t0))
                .is_none()
        );
        assert!(
            b.observe(obs("ep-2", BUNDLE_RULE_ID, 0.9, Some(7), t0))
                .is_none()
        );
        assert!(
            b.observe(obs("ep-3", "cred.read_aws", 0.9, Some(7), t0))
                .is_none()
        );
    }

    #[test]
    fn bounded_keys_under_churn() {
        let b = AlertBundler::new();
        let t0 = Instant::now();
        for pid in 1..=500_u32 {
            let _ = b.observe(obs(&format!("ep-{pid}"), "exec.tmp", 0.7, Some(pid), t0));
        }
        assert!(b.tracked_keys() <= MAX_KEYS);
    }
}
