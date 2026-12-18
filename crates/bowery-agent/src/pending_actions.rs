//! Actions held back until the neighbourhood agrees.
//!
//! `DESIGN.md` has specified from the start that a hard action requires
//! either standing operator authorization *or* k-of-n peer agreement.
//! The quorum signal has existed and been trustworthy for a while; the
//! response engine never saw it. This is the wire between them.
//!
//! # Why an action cannot simply be gated in the engine
//!
//! The two facts arrive at different times. An action is decided the
//! moment a verdict is produced, when the alert still carries
//! `confirmation: None` — the whisper round has only just been fired.
//! Confirmation lands later, in `finish_round`, as a superseding alert.
//!
//! An engine asked "is this corroborated?" at decision time would
//! therefore always answer no, and a policy requiring corroboration
//! would deny everything forever. So the action is **parked** instead,
//! and released when — and only when — the round confirms.
//!
//! # What must not happen
//!
//! **A parked action must never fire late.** If the round stalls, the
//! process it was about is long gone and the pid may belong to something
//! else entirely; killing it then is worse than not killing it at all.
//! Hence a TTL, checked on release rather than trusted to a sweeper.
//!
//! **Not confirming must drop the action, and say so.** Silence here
//! would be indistinguishable from an action that ran, in the one log an
//! operator consults to find out what this agent did. Every parked
//! action leaves the store with a recorded reason.
//!
//! **An episode that never runs a round must expire, not wait.** A
//! verdict below the whisper threshold fires no round at all, so nothing
//! will ever release it. The TTL is what makes that terminate, and the
//! expiry is reported rather than swept silently.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bowery_response::Action;

/// How long an action waits for its round before it is abandoned.
///
/// A whisper round is seconds; this is generous for a slow one and far
/// short of the point where acting on a stale pid becomes dangerous.
pub const DEFAULT_TTL: Duration = Duration::from_mins(2);

/// Why an action left the store without being executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// The round completed and the neighbourhood did not confirm.
    NotCorroborated,
    /// The round completed and nothing could be compared — every peer
    /// that answered runs a different platform.
    ///
    /// Distinct from [`Self::NotCorroborated`] for the same reason that
    /// module records a reason at all: "the fleet disagreed with you"
    /// and "the fleet was never able to look" are different facts about
    /// an action that did not happen, and an operator reading the audit
    /// trail to find out why is owed the second one.
    NotComparable,
    /// No confirmation arrived in time — usually because the episode
    /// never triggered a round at all.
    Expired,
}

impl Dropped {
    /// Operator-facing reason, recorded in the audit trail.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotCorroborated => "held for corroboration; the neighbourhood did not confirm",
            Self::NotComparable => {
                "held for corroboration; no peer could compare (different platform)"
            }
            Self::Expired => "held for corroboration; no whisper round confirmed it in time",
        }
    }
}

/// An action leaving the store, and what happened to it.
///
/// Carried on a channel rather than executed in place: `finish_round`
/// runs on the whisper task, which must not be blocked by a kill or a
/// BPF map write, and the audit trail is written by the same task that
/// writes every other one.
#[derive(Debug)]
pub struct Release {
    pub episode_id: String,
    pub action: Action,
    /// `None` means execute it; `Some` says why it is being abandoned.
    pub dropped: Option<Dropped>,
}

struct Parked {
    actions: Vec<Action>,
    at: Instant,
}

#[derive(Clone, Copy)]
struct CompletedRound {
    dropped: Option<Dropped>,
    at: Instant,
}

#[derive(Default)]
struct PendingState {
    parked: HashMap<String, Parked>,
    completed: HashMap<String, CompletedRound>,
}

/// Outcome of attempting to park actions when the whisper round may have
/// already finished before LLM inference completed.
#[derive(Debug, PartialEq, Eq)]
pub enum ParkOutcome {
    /// Round is still in flight (or never started); actions are held.
    Parked,
    /// Round already confirmed within TTL; execute immediately.
    Confirmed(Vec<Action>),
    /// Round already rejected (or aged past TTL); suppress and record `Dropped`.
    Rejected(Vec<Action>, Dropped),
}

/// Actions waiting on a quorum, keyed by episode.
#[derive(Default)]
pub struct PendingActions {
    inner: std::sync::Mutex<PendingState>,
    ttl: Duration,
    max_tracked: usize,
}

impl std::fmt::Debug for PendingActions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingActions")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl PendingActions {
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: std::sync::Mutex::new(PendingState::default()),
            ttl,
            // Episodes awaiting a round are transient; this bounds a
            // pathological burst rather than a real workload.
            max_tracked: 1024,
        }
    }

    /// Hold `actions` until the round for `episode_id` confirms, or
    /// resolve immediately if `finish_round` already completed before
    /// LLM inference returned.
    pub fn park_or_resolve(
        &self,
        episode_id: &str,
        actions: Vec<Action>,
        now: Instant,
    ) -> ParkOutcome {
        if actions.is_empty() {
            return ParkOutcome::Parked;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return ParkOutcome::Rejected(actions, Dropped::Expired);
        };
        if let Some(&done) = guard.completed.get(episode_id) {
            if now.saturating_duration_since(done.at) > self.ttl {
                guard.completed.remove(episode_id);
                return ParkOutcome::Rejected(actions, Dropped::Expired);
            }
            return match done.dropped {
                None => ParkOutcome::Confirmed(actions),
                Some(why) => ParkOutcome::Rejected(actions, why),
            };
        }
        if guard.parked.len() >= self.max_tracked
            && let Some(oldest) = guard
                .parked
                .iter()
                .min_by_key(|(_, p)| p.at)
                .map(|(k, _)| k.clone())
        {
            guard.parked.remove(&oldest);
        }
        guard
            .parked
            .entry(episode_id.to_string())
            .or_insert_with(|| Parked {
                actions: Vec::new(),
                at: now,
            })
            .actions
            .extend(actions);
        ParkOutcome::Parked
    }

    /// Hold `actions` until the round for `episode_id` confirms.
    pub fn park(&self, episode_id: &str, actions: Vec<Action>, now: Instant) {
        let _ = self.park_or_resolve(episode_id, actions, now);
    }

    /// Record that the round for `episode_id` confirmed, returning any
    /// actions that were already parked (within TTL) and remembering the
    /// confirmation for actions whose LLM inference is still in flight.
    pub fn confirm(&self, episode_id: &str, now: Instant) -> Vec<Action> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        Self::remember_round(&mut guard, self.max_tracked, episode_id, None, now);
        let Some(parked) = guard.parked.remove(episode_id) else {
            return Vec::new();
        };
        if now.saturating_duration_since(parked.at) > self.ttl {
            return Vec::new();
        }
        parked.actions
    }

    /// Record that the round for `episode_id` failed to confirm,
    /// returning any already-parked actions and remembering `why` for
    /// actions whose LLM inference completes afterwards.
    pub fn reject(&self, episode_id: &str, why: Dropped, now: Instant) -> Vec<Action> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        Self::remember_round(&mut guard, self.max_tracked, episode_id, Some(why), now);
        guard
            .parked
            .remove(episode_id)
            .map(|p| p.actions)
            .unwrap_or_default()
    }

    fn remember_round(
        guard: &mut PendingState,
        max_tracked: usize,
        episode_id: &str,
        dropped: Option<Dropped>,
        now: Instant,
    ) {
        if max_tracked > 0
            && guard.completed.len() >= max_tracked
            && let Some(oldest) = guard
                .completed
                .iter()
                .min_by_key(|(_, c)| c.at)
                .map(|(k, _)| k.clone())
        {
            guard.completed.remove(&oldest);
        }
        guard
            .completed
            .insert(episode_id.to_string(), CompletedRound { dropped, at: now });
    }

    /// The round confirmed: hand back what was held.
    ///
    /// Returns empty when nothing was parked, or when what was parked
    /// has aged past the TTL — a stale action must not fire late, and
    /// the pid it names may belong to something else by now.
    pub fn release(&self, episode_id: &str, now: Instant) -> Vec<Action> {
        self.confirm(episode_id, now)
    }

    /// The round completed without confirming: discard and report.
    pub fn discard(&self, episode_id: &str) -> Vec<Action> {
        self.reject(episode_id, Dropped::NotCorroborated, Instant::now())
    }

    /// Everything that has waited too long, removed and returned so the
    /// caller can record why each was abandoned.
    ///
    /// Reported rather than swept silently: an action that was decided
    /// and never carried out is exactly what an operator reading the
    /// audit trail needs to know about.
    pub fn take_expired(&self, now: Instant) -> Vec<(String, Vec<Action>)> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let ttl = self.ttl;
        guard
            .completed
            .retain(|_, c| now.saturating_duration_since(c.at) <= ttl);
        let stale: Vec<String> = guard
            .parked
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.at) > ttl)
            .map(|(k, _)| k.clone())
            .collect();
        stale
            .into_iter()
            .filter_map(|k| guard.parked.remove(&k).map(|p| (k, p.actions)))
            .collect()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.parked.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kill(episode: &str) -> Action {
        Action::kill_process(4242, episode)
    }

    fn store() -> PendingActions {
        PendingActions::new(DEFAULT_TTL)
    }

    #[test]
    fn a_confirmed_round_releases_what_it_was_holding() {
        let s = store();
        let t = Instant::now();
        s.park("ep-1", vec![kill("ep-1")], t);
        let released = s.release("ep-1", t + Duration::from_secs(3));
        assert_eq!(released.len(), 1);
        // ...and only once.
        assert!(s.release("ep-1", t + Duration::from_secs(4)).is_empty());
    }

    /// The safety property that decides whether this is usable at all:
    /// a stale action must not fire late. By then the process is long
    /// gone and the pid may belong to something else entirely.
    #[test]
    fn a_stale_action_is_never_released() {
        let s = PendingActions::new(Duration::from_mins(2));
        let t = Instant::now();
        s.park("ep-1", vec![kill("ep-1")], t);
        assert!(
            s.release("ep-1", t + Duration::from_secs(2 * 60 + 1))
                .is_empty(),
            "an action older than the TTL must not be handed back"
        );
    }

    #[test]
    fn a_round_that_does_not_confirm_discards_and_hands_back_for_reporting() {
        let s = store();
        let t = Instant::now();
        s.park("ep-1", vec![kill("ep-1")], t);
        let dropped = s.discard("ep-1");
        assert_eq!(dropped.len(), 1, "the caller must be able to record it");
        assert_eq!(s.len(), 0);
    }

    /// An episode below the whisper threshold fires no round, so nothing
    /// will ever release it. The TTL is what makes that terminate, and
    /// the expiry is returned so it can be recorded rather than swept
    /// silently.
    #[test]
    fn an_episode_that_never_runs_a_round_expires_and_is_reported() {
        let s = PendingActions::new(Duration::from_mins(2));
        let t = Instant::now();
        s.park("ep-quiet", vec![kill("ep-quiet")], t);
        assert!(s.take_expired(t + Duration::from_secs(10)).is_empty());
        let expired = s.take_expired(t + Duration::from_secs(2 * 60 + 1));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, "ep-quiet");
        assert_eq!(expired[0].1.len(), 1);
        assert_eq!(s.len(), 0, "expiry removes it");
    }

    #[test]
    fn parking_nothing_stores_nothing() {
        let s = store();
        s.park("ep-1", Vec::new(), Instant::now());
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn several_actions_for_one_episode_are_all_held() {
        let s = store();
        let t = Instant::now();
        s.park("ep-1", vec![kill("ep-1")], t);
        s.park(
            "ep-1",
            vec![Action::BlockExec {
                comm: "evil".into(),
                episode_id: "ep-1".into(),
            }],
            t,
        );
        assert_eq!(s.release("ep-1", t + Duration::from_secs(1)).len(), 2);
    }

    #[test]
    fn an_unknown_episode_releases_nothing() {
        let s = store();
        assert!(s.release("never-parked", Instant::now()).is_empty());
    }

    /// A burst must not be able to push a legitimate action out of the
    /// store, so the *oldest* is evicted rather than the incoming one.
    #[test]
    fn the_store_is_bounded_and_evicts_the_oldest() {
        let s = store();
        let t = Instant::now();
        for i in 0..2000 {
            s.park(
                &format!("ep-{i}"),
                vec![kill("x")],
                t + Duration::from_millis(i),
            );
        }
        assert!(s.len() <= 1024);
        // The most recent survived.
        assert_eq!(
            s.release("ep-1999", t + Duration::from_secs(2)).len(),
            1,
            "the newest park must not be the one evicted"
        );
    }

    #[test]
    fn each_drop_reason_says_what_happened() {
        assert!(
            Dropped::NotCorroborated
                .reason()
                .contains("did not confirm")
        );
        assert!(Dropped::Expired.reason().contains("in time"));
    }

    #[test]
    fn round_completing_before_llm_inference_resolves_immediately_without_deadlock() {
        let s = store();
        let t = Instant::now();

        // Whisper round finishes FIRST, then LLM verdict arrives with two actions.
        assert!(s.confirm("ep-confirm-first", t).is_empty());
        assert_eq!(
            s.park_or_resolve(
                "ep-confirm-first",
                vec![kill("ep-confirm-first")],
                t + Duration::from_secs(2)
            ),
            ParkOutcome::Confirmed(vec![kill("ep-confirm-first")])
        );

        // Unconfirmed round finishing FIRST rejects late-arriving actions immediately.
        assert!(
            s.reject("ep-reject-first", Dropped::NotComparable, t)
                .is_empty()
        );
        assert_eq!(
            s.park_or_resolve(
                "ep-reject-first",
                vec![kill("ep-reject-first")],
                t + Duration::from_secs(2)
            ),
            ParkOutcome::Rejected(vec![kill("ep-reject-first")], Dropped::NotComparable)
        );
    }
}
