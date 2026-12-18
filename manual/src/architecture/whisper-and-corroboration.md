# Whisper Q&A & Cross-Host Corroboration

A single endpoint sensor is structurally blind to fleet-wide context: it cannot know whether an unfamiliar binary is a routine utility across its siblings or a targeted implant, nor can it know whether an inbound TCP connection from a peer was genuinely initiated by a legitimate process on that peer.

The Bowery closes both gaps over mTLS-pinned QUIC bidirectional streams via two protocols in `crates/bowery-whisper` and `crates/bowery-agent`:
1. **Whisper Q&A (`whisper.qa`)** — prevalence & cross-architecture program recognition for unfamiliar binaries.
2. **Generic Cross-Host Corroboration (`whisper.corroboration`)** — extensible, kind-tagged evidence verification across hosts (`net.inbound_connect` and `file.access`).

---

## 1. Whisper Q&A: Fleet Binary Prevalence & Fuzzy Recognition

When a `ProcessExec` event produces a deterministic pre-filter suspicion `>= [whisper.qa] threshold` (default `0.6`) and has a resolved SHA-256 hash, the agent initiates a Whisper Q&A round with up to `fanout` (`5`) cosine-similar pinned peers (`timeout = 5s`, `max_concurrent_rounds = 4`).

### 1.1 Two-Tier Privacy Fingerprints & Bloom Adverts (`fingerprint.rs`)

Agents avoid broadcasting raw SHA-256 hashes of every local binary over unauthenticated gossip:
- **Tier-2 Fingerprint**: Full 32-byte `SHA-256` of the binary, kept local or sent only inside authenticated, recipient-bound QUIC `Question` envelopes during a triggered round.
- **Tier-1 Fingerprint (`Tier1Fingerprint([u8; 8])`)**: First 8 bytes of `SHA-256("bowery/whisper/tier1/v1" || tier2_sha256[32])`.
  An intentionally collidable 64-bit hint inserted into each node's double-hashed `BloomFilter` (`[bloom] bit_count = 65536` [8 KiB], `k = 6`, `publish_interval = 60s`, ~1% false-positive rate at ~6,800 binaries) and gossiped as `BloomAdvert` with a monotonic epoch.

> **Security Gate — Why the Bloom Filter Stands Down Under Quorum Confirmation**:
> When `[whisper.qa] quorum > 0` (the default, `2`), the asker **deliberately disables** Bloom-negative dial skipping:
> 1. *Inverted polarity*: Quorum confirmation counts peers that have **never** seen the binary (`peers_unseen`). Skipping peers whose Bloom filter says "not present" would skip the exact witnesses needed to reach quorum!
> 2. *Unauthenticated gossip resistance*: `BloomAdvert` travels over unauthenticated UDP/9901. Building quorum verdicts exclusively from live, mTLS-pinned, Ed25519-signed `Answer` envelopes prevents a network attacker from forging gossip adverts to manufacture or suppress confirmations.
> The Bloom pre-filter acts strictly as a dial-skip optimization when `quorum = 0` (pure context gathering).

### 1.2 Responder Standing & Baseline Maturity Refusals (`CoverageBar`)

A peer answering `seen_count = 0` could mean two opposite things:
- *"I actively watch a mature production workload, and your binary does not exist here."* (Strong anomaly signal.)
- *"My eBPF sensor is dead, or I booted 20 minutes ago and have only observed 15 binaries."* (Zero information.)

Before returning `seen_count = 0`, every responder evaluates its local `CoverageBar`:
- `observed_binaries >= [whisper.qa] min_baseline_binaries` (default **`64`**)
- `baseline_age >= [whisper.qa] min_baseline_age` (default **`72h`** from oldest recorded observation)

If `hits == 0` and either bar is unmet, the responder sets `Answer.refused` (`PeerReply::Refused`). Refusals are tallied separately in `peers_refused` and **never satisfy a quorum**. (Positive sightings `hits > 0` always report immediately regardless of baseline age.)

### 1.3 Cross-Architecture Comparability & `Familiar` Program Recognition

In mixed-architecture fleets (e.g., `x86_64/linux` servers alongside `aarch64/linux` Raspberry Pis), the identical program (`/usr/bin/dash`) compiles to completely different ELF binaries with zero overlapping SHA-256 hashes. Counting an `aarch64` peer's `seen_count = 0` on an `x86_64` hash would falsely confirm every distro binary as an anomaly.

Each `Question` therefore carries `(tier2_sha256, asker_platform, pkg, exe_path)`, and the responder checks **both** its executed `Baseline` and its installed `ProvenanceCache` (`dpkg` package index, catching installed utilities never yet executed). The asker classifies each peer reply into six mutually exclusive buckets in strict priority order:

```text
Peer Reply Arrival
  │
  ├─► 1. Answer.refused != ""              ──► peers_refused      (immature/blind sensor; never votes)
  ├─► 2. seen_count > 0                    ──► peers_seen         (exact hash match; argues benign)
  ├─► 3. pkg_match || path_match           ──► peers_familiar     ("same program/package, different build")
  ├─► 4. peer.platform != asker.platform   ──► peers_incomparable (different arch, cannot judge raw hash)
  ├─► 5. comparable && seen_count == 0     ──► peers_unseen       (counts toward confirmation quorum!)
  └─► 6. timeout / transport error         ──► peers_no_reply     (pool invalidated; silence != vote)
```

### 1.4 Verdict Outcomes: Quorum Confirmation vs. Recognition Damping

1. **Quorum Confirmation (`confirmed = true`)**:
   - Reached when `quorum > 0` and `peers_unseen >= quorum` (default `2`).
   - Emits a superseding `Alert` flagged `confirmed = true` (rendered as `✓unseen/asked` in CLI/TUI/Web) and releases any response actions parked in `PendingActions`.
2. **Recognition Damping (`Familiar`)**:
   - When `!confirmed` and `peers_familiar > 0`, emits a superseding recognition alert (`~familiar/asked`) and scales suspicion proportionally:
     ```text
     suspicion_damped = suspicion_orig * (1.0 - 0.6 * (peers_familiar / peers_asked))
     ```
     (up to a maximum 60% reduction, never zeroed).
   - **Provenance Tamper Exemption**: Rules in `TAMPER_RULES` (`integrity.packaged_modified`, `privesc.setid_packaged_modified`) are **strictly exempt** from recognition damping. If an attacker overwrites `/usr/bin/curl` on one host, neighbors do have `curl` (`Familiar`), which proves the *name* is normal while local `dpkg` provenance proves *this binary's bytes were modified*. Prevalence is never permitted to talk over provenance.
3. **LLM Context Injection**:
   - The round completes *before* queueing the exec episode to `bowery-llm`, injecting the full peer breakdown into `AnalysisContext` so local Qwen3 inference reasons with neighborhood evidence.

---

## 2. Generic Cross-Host Corroboration (`whisper.corroboration`)

Unlike binary prevalence, some anomalies are relational claims between two or more hosts. `CorroborationQuery` (`tag 12`) and `CorroborationAnswer` (`tag 13`) implement an untyped, kind-dispatched corroboration engine (`crates/bowery-agent/src/corroboration/`).

### 2.1 Engine Pipeline & The 2-Second `SETTLE` Race Guard

Every claim raised by the detection pipeline passes through four stages before dispatching over QUIC:

1. **Audience Resolution First**: Resolves `Audience::PeerAtAddress(ip)` (matching a pinned peer's `whisper_addr.ip()`) or `Audience::Neighbourhood { limit }`. Claims targeting non-mesh external IPs drop immediately in `O(peers)` time (`bowery_corroboration_status.no_audience`), consuming **zero** deduplication slots.
2. **Deduplication**: `RecentlySeen` suppresses identical `(kind, dedup_key)` claims within `dedup_window = 5m` (`dedup_entries = 4096`), collapsing a TCP port scan into a single round.
3. **Concurrency Cap**: Bounded by `max_concurrent_rounds = 4` (shed-not-queue).
4. **The `SETTLE = 2s` Dispatch Delay**:
   - On live networks, Host B observes an inbound `TCP_ESTABLISHED` event within milliseconds of Host A's outbound `TCP_SYN_SENT`. If Host B asks *"did you connect to me?"* 80ms later, Host A's outbound event may still be in flight across `eBPF RingBuf → async channel → batched SQLite WAL writer` — causing Host A to query `events.db`, find nothing yet committed, and issue a **false `Denied`** (raising a `0.85` alert against itself!).
   - Sleeping `SETTLE` (`2 seconds`) inside the spawned round task before dialing gives the peer's eventlog writer ample time to commit without delaying local pipeline throughput.

### 2.2 Outcomes & `bowery_corroboration_status`

Every answer carries one of five `Corroboration` outcomes:
- `Corroborated` — Peer verified the activity in its own `events.db` within the window and returned attributing evidence.
- `Denied` — Peer's `events.db` covers the entire window (`covers_since(window_start)`) and has **no record** of the event. (The **only** outcome that counts toward `deny_quorum`.)
- `Habitual` — Peer did not perform the action inside the requested time window, but performs it routinely across its retained history (`[times, last_unix_ms]`).
- `Refused` — Peer's history does not reach back to `window_start`, or the query violated the responder's privacy contract.
- `Unspecified` / Timeout — Counted in `no_reply`; never satisfies a quorum.

Operators inspect per-kind health across the fleet via `bowery_corroboration_status`:
```sql
SELECT _agent_name, kind, raised, no_audience, deduped, shed, rounds,
       corroborated, denied, habitual, refused, no_reply
FROM bowery_corroboration_status
```

### 2.3 Registered Kind 1: `net.inbound_connect`

- **Trigger**: Kernel `inet_sock_set_state` observes `DIRECTION_IN` (`TCP_SYN_RECV → TCP_ESTABLISHED`) from remote IP `S` to local `(L_ip, L_port)`. Because inbound SYN-ACK handling runs in softirq context, the kernel provides `pid = 0` on the accepting side; meanwhile, if `S` is a mesh peer whose agent was killed/blinded or whose IP was spoofed, `S` has no outbound record.
- **Query**: Asks `Audience::PeerAtAddress(S)` over `ts ± half_window` (`±5m`, absorbing clock skew up to the envelope's 5-minute tolerance; `dedup_key = "{S}->{L_port}"`).
- **Responder Privacy Contract (`InboundConnectResponder`)**:
  - Verifies that `dst_addr` belongs to the **asking peer** in the responder's own mesh view (`asker_owns`). A compromised peer cannot use `net.inbound_connect` as an oracle to enumerate who else the responder has connected to!
  - Clamps window to `MAX_WINDOW_MS = 10m` and refuses if `!log.covers_since(start)`.
- **Result**:
  - `Corroborated`: Returns `[pid, comm, exe_path, ts_unix_ms]` from the source host's outbound connect log, giving the operator cross-host process attribution without alerting.
  - `Denied` (`deny_quorum = 1`): Fires **`corroborate.net_inbound_connect`** at **`suspicion = 0.85`** — proving either peer `S`'s sensor is blind/tampered or source IP `S` was spoofed on the network.

### 2.4 Registered Kind 2: `file.access` & `Habitual` Staggered-Schedule Damping

- **Trigger**: Raised *after* a local watched-file alert (`file_watch`) is already appended to `AlertInbox` (never delaying single-node or partitioned alerting).
- **Query**: Asks `Audience::Neighbourhood { limit: 3 }` whether `[exe, pkg, path, access=("read"|"write")]` occurs on their hosts (`deny_quorum = 0` — this round can **only** explain and downgrade a finding, never raise a new alert).
- **Responder Privacy Contract (`FileAccessResponder`)**:
  - Refuses unless `path` is itself a path covered by `file_watch::classify` / `classify_read`, preventing arbitrary filesystem-activity probing across peers.
  - Resolves alternate executable paths for `pkg` from `Baseline` so distro layout differences still match.
- **`Corroboration::Habitual` for Staggered Timers**:
  - Systemd timers (`apt-daily-upgrade`, `logrotate`, `certbot`) intentionally randomize execution delays across hosts so fleets do not act in lockstep. Asking *"did you touch `/etc/sudoers` in the last 6 hours?"* gets 3 honest `"no"` answers from peers that ran `unattended-upgrades` yesterday.
  - Before denying, `FileAccessResponder` runs `log.file_access_habit` across its **entire** retained `events.db`. If the binary touches that path on a different schedule, it answers **`Habitual`** with `[times, last_unix_ms]`.
- **Two-Stage Damping & Informed Second LLM Pass**:
  - `Corroborated` inside the window supersedes the episode down to `explained_suspicion = 0.15`.
  - `Habitual` feeds `peers_familiar` into `damp_for_recognition` (bounded proportional reduction, never silencing, and never overriding `TAMPER_RULES`).
  - Whenever at least one peer replied, a **second, peer-informed LLM pass** (`refining_in_place`) runs with all five tally buckets (`corroborated`, `denied`, `habitual`, `refused`, `no_reply`) so `model_explanation` reflects what the neighborhood reported.
