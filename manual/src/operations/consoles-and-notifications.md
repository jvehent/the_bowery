# Interactive Consoles (`bowery-console` & `bowery-web`) & Email Notifications

The Bowery provides three operator workflows built on top of the exact same `bowery-cli` library, `~/.bowery/peers.toml` manifest, and `~/.bowery/alerts.db` local archive:
1. **`bowery-console`** — an 8-pane `ratatui` terminal workspace with single-key forensic pivots and an on-host Gemma 4 SQL copilot.
2. **`bowery-web`** — a loopback-bound, zero-CDN 9-pane browser console rendering live federated mesh graphs and hub-and-spoke whisper verdicts.
3. **`bowery notify`** — a single-shot systemd-timer digest mailer with `multipart/alternative` HTML escaping and optional fail-open VirusTotal screening.

---

## 1. Terminal Console (`bowery-console`)

```bash
bowery-console \
  --operator-key ~/.bowery/operator.key \
  --agent-addr 100.64.0.10:9902 \
  --agent-fp <relay-hex> \
  --agent-pubkey-b64 <relay-b64> \
  [--chat-model ~/.bowery/models/gemma-4-e2b-it-q4_k_m.gguf]
```

### 1.1 The 8 Workspace Panes (Hotkeys `1`–`8`)

| Hotkey & Pane | Function |
|---|---|
| **`[1] Query`** | Interactive SQL REPL against the relay (or fleet). Shows the `bowery tables` schema reference when idle; `:schema <table>` inspects live agent columns. |
| **`[2] Alerts`** | Live-polled view backed by `~/.bowery/alerts.db`. Displays all manifest agents in one time-ordered stream, renders `"N of TOTAL"` filter counts, and supports instant search (`watchdog`, `agent:otter1`, `rule:cred.read_aws`, `min:0.8`, `since:7d`). |
| **`[3] Map`** | 1-hop gossip discovery tree (`◆` pinned vs. `◇` unpinned, version, role-vector/bloom presence). |
| **`[4] Audit`** | Browsable snapshot of `bowery_audit` enforcement / `would_execute` records. |
| **`[5] Peers`** | Browsable `~/.bowery/peers.toml` manifest with full fingerprint/pubkey inspection. |
| **`[6] Doctor`** | Dual readiness check: **LOCAL** kernel/BPF check + **REMOTE** `SELECT 1` round-trip latency. |
| **`[7] Chat`** | Multi-turn natural-language SQL copilot (`Gemma-4-E2B-it`). Drafts schema-grounded SQL into a `DRAFT SQL` box — press **`x`** to execute immediately in `[1] Query`. |
| **`[8] Help`** | In-pane operator handbook (`docs/CONSOLE.md`). |

### 1.2 Navigation, Detail Overlays & Single-Key Forensic Pivots

When the input bar is empty on browsable panes (`1`–`5`):
- `↑` / `↓`, `PgUp` / `PgDn`, `Home` / `End` move the cursor; `r` refreshes; `:` opens the command palette (`:connect`, `:peers add/remove/reload`, `:schema`, `:export`, `:quit`); `Enter` opens an untruncated **Detail Overlay**.
- Inside a Detail Overlay, single-key **Pivots** generate and run follow-up queries automatically:
  - From **Alerts**: `a` → `bowery_audit` for that episode; `b` → `bowery_baseline_binaries` for its SHA-256; `p` → live `processes` running that `exe_path`; `f` → live on-disk `bowery_file_*` metadata & SHA-256.
  - From **Peers / Map**: `n` → alerts raised by that peer; `m` → that peer's `bowery_mesh_peers` status.

---

## 2. Browser Console (`bowery-web`)

```bash
bowery-web \
  --operator-key ~/.bowery/operator.key \
  --agent-addr 100.64.0.10:9902 \
  --agent-fp <relay-hex> \
  --agent-pubkey-b64 <relay-b64> \
  [--cluster-id prod-eu] \
  [--listen 127.0.0.1:8787]
```

### 2.1 Visual Capabilities Beyond the Terminal

1. **Live Federated Mesh Graph**: Queries `bowery_mesh_peers` with `--fanout` to draw every agent's own belief about its neighbors — exposing asymmetric partitions (Peer A sees Peer B, Peer B cannot see Peer A) and rendering hollow nodes for gossip-rumored hosts that never answered for themselves. Resolves 64-hex fingerprints to `~/.bowery/peers.toml` nicknames (`?` if unnamed) with full hex on hover.
2. **Hub-and-Spoke Whisper Round Visualizer & Episode Timeline**: Clicking an alert draws the originating host at the center and every queried peer on a spoke colored by its reply (`unseen`, `seen`, `familiar`/`habitual`, `incomparable`, `refused`, `no_reply`) labeled with the exact sentence returned, alongside every superseding score transition (`1.00 → 0.85 → 0.34`) from `~/.bowery/alerts.db`.
3. **Interactive Table Browser, Field Picker & `[Hunts]` Tab**: Browse all 30 tables, tick columns, add typed filters (`contains`, `=`, `!=`, `>`, `<`), or pick any of the **20 curated hunts**. Hand-editing the SQL textarea raises a *hand-edited* badge and never clobbers custom joins unless Rebuild is clicked.

### 2.2 Loopback Security Boundary & Zero-External-Fetch Hardening

- **Refuses Routable Binds by Default**: `bowery-web` holds your `operator.key` and serves an unauthenticated HTTP UI. Passing `--listen 0.0.0.0:8787` or a LAN IP **aborts at startup** unless `--i-understand-this-is-unauthenticated` is explicitly passed. To reach a remote jumpbox console safely, forward loopback over SSH:
  ```bash
  ssh -L 8787:127.0.0.1:8787 operator@jumpbox
  # Open http://127.0.0.1:8787 locally
  ```
- **Zero CDN, Zero Fonts, Zero `innerHTML`**: Every byte of HTML, CSS, and JS is compiled into the Rust binary (`assets.rs`). Opening an alert works completely offline, leaks zero timing beacons to third-party CDNs, and assigns zero untrusted host strings (`rationale`, `argv`, `exe_path`) to `innerHTML`.

---

## 3. Headless Email Digests (`bowery notify`) & VirusTotal Screening

Alerts sit in each agent's 72-hour RAM inbox until polled. Running `bowery notify` on an always-on operator box via `deploy/notify/bowery-notify.{service,timer}` drains every agent in `peers.toml`, archives **100% of polled alerts** into `~/.bowery/alerts.db` *before* filtering, and mails a single digest when new alerts clear `[filter] min_suspicion` (`0.9`).

### 3.1 Why Agents Never Send Notifications or Call VirusTotal Directly

- **Zero Secrets on Monitored Hosts**: Placing SMTP passwords, Slack webhooks, or VirusTotal API keys on every server gives an attacker who roots *one* node the credentials to spam/blind your alerting channel or burn your quota.
- **No Adversary Tip-Offs**: Attackers monitor VirusTotal for lookups of their custom implants. Running VT hash checks exclusively opt-in on the operator box (`[virustotal] enabled = true` in `notify.toml`, or manual `bowery vt <sha256>`) keeps disclosure under operator control.
- **Strict Fail-Open Suppression Rule**: VirusTotal screening may **only ever suppress on a positive known-clean verdict**. Missing API keys, HTTP 429 quota exhaustion, network outages, or hashes VT has never seen **always fail open and deliver the alert**, counting unknown hashes explicitly in the digest summary.

### 3.2 Hostile-Input Email Hardening

- **Header-Injection Immunity by Construction**: The `Subject:` line is built strictly from `peers.toml` nicknames and integer counts — zero bytes from monitored hosts ever enter an email header.
- **Sanitize-Cap-Then-Escape HTML Ordering**: Sends `multipart/alternative` (78-col hanging-indent plain text + inline-styled zero-external-resource HTML). Host strings are control-stripped and length-capped (`RATIONALE_CAP = 4096`, `CONTEXT_CAP = 1024`, `FIELD_CAP = 512`) **before** HTML entity escaping so truncation can never slice `&amp;` mid-entity, and each alert includes a copy-pasteable `bowery alerts silence <episode-id> --reason CHANGE_ME` template whose unedited placeholder fails shell parsing safely rather than signing an empty justification.
- **Crash-Safe Cursors**: `notify-cursor.json` updates **only** after the SMTP server accepts the message, and `bowery notify` exits non-zero if SMTP fails or if archiving fails across all agents.
