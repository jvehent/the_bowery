# Chapter 15: Interactive Consoles (`bowery-console` & `bowery-web`) & Email Notifications

Command-line one-liners are unbeatable for scripting and quick checks, yet three moments call for a different interface:
1. **Live investigation**, where you want to browse alerts, open an untruncated record, and pivot to that binary's running processes or baseline sightings with a single keystroke (**`bowery-console`**).
2. **Visualizing mesh topology and Whisper verdicts**, where seeing *which peers can see each other* and *what each neighbor actually said on a spoke diagram* turns an abstract quorum count into an instant picture (**`bowery-web`**).
3. **03:00 UTC**, when nobody has a laptop open at all (**`bowery notify`**).

All three tools share your exact same `~/.bowery/operator.key`, `~/.bowery/peers.toml` manifest, and `~/.bowery/alerts.db` local SQLite archive—so switching between terminal, browser, and email never loses context.

---

## 1. Driving `bowery-console` in the Terminal

Launch `bowery-console` pointed at any reachable relay agent in your mesh:

```bash
$ bowery-console \
    --operator-key ~/.bowery/operator.key \
    --agent-addr 100.64.0.10:9902 \
    --agent-fp 25781c94907396bd... \
    --agent-pubkey-b64 <AGENT_ML_DSA_65_PUBKEY_B64> \
    --chat-model ~/.bowery/models/gemma-4-e2b-it-q4_k_m.gguf
```

```text
┌── bowery │ relay=otter1 (100.64.0.10:9902) │ 12 of 4318 archived alerts ─────────────┐
│  [1] Query  [2] Alerts*  [3] Map  [4] Audit  [5] Peers  [6] Doctor  [7] Chat  [8] Help│
│ ┌──────────────────────────────────────────────────────────────────────────────────┐ │
│ │ time (UTC)            agent    conf   susp  rule_id                        exe   │ │
│ │ 2026-12-18T03:12:09Z  api-1    ✓4/4   0.95  lineage.service_spawned_shell  /bin/sh│ │
│ │ 2026-12-18T02:58:41Z  otter1   ~2/2   0.28  cred.read_sudoers              dpkg  │ │
│ └──────────────────────────────────────────────────────────────────────────────────┘ │
│ ┌── filter (empty = browse with ↑/↓, Enter = detail, : = palette) ─────────────────┐ │
│ │ alerts > min:0.25 since:24h_                                                     │ │
│ └──────────────────────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

### Hotkeys & Single-Key Forensic Pivots

Press keys **`1` through `8`** (when the bottom input prompt is empty) to jump across panes:
- **`[1] Query`** — Interactive SQL REPL (shows the `bowery tables` cheat-sheet when idle; type `:schema processes` to inspect live agent columns).
- **`[2] Alerts`** — Searches and live-polls `~/.bowery/alerts.db` across *every* server in your manifest (`agent:api-1`, `rule:honeytoken`, `min:0.8`, `since:7d`). Notice the header always says `"12 of 4318"` so a tight filter never tricks you into thinking your fleet is quiet.
- **`[3] Map`** — Live gossip discovery tree (`◆` pinned vs. `◇` unpinned).
- **`[4] Audit`**, **`[5] Peers`**, **`[6] Doctor`** (runs *both* local kernel checks and remote relay ping latency), and **`[8] Help`**.

Press **`Enter`** on any row in `Query`, `Alerts`, `Map`, `Audit`, or `Peers` to open a full-screen **Detail Overlay** showing every SHA-256, full `argv`, rationale, and peer vote untruncated. From an **Alert Detail Overlay**, single keys pivot straight into follow-up SQL queries:
- Press **`p`** → Lists every currently running process matching that `exe_path`.
- Press **`b`** → Pulls the host's `bowery_baseline_binaries` sighting record for that SHA-256.
- Press **`f`** → Runs `bowery_file_*` on disk right now (does the file still exist? size, mode, owner, current SHA-256).
- Press **`a`** → Opens `bowery_audit` enforcement records for that episode.

### Drafting SQL in Plain English (`[7] Chat` + Gemma 4)

Built with `./scripts/build-console`, pane **`[7] Chat`** embeds a local `Gemma-4-E2B-it` model primed with Bowery's exact 30-table schema. Ask a question in plain English, refine it across turns, and press **`x`** to execute the proposed `DRAFT SQL` directly against your relay:

```text
you  > show processes listening on TCP ports that are NOT owned by root
bot  > SELECT p.pid, p.uid, p.name, l.port, p.exe_path
       FROM listening_ports l
       JOIN process_open_sockets s ON s.inode = l.inode
       JOIN processes p ON p.pid = s.pid
       WHERE l.protocol = 'tcp' AND l.uid != 0;
[Press Esc then 'x' to run in Query pane]
```

---

## 2. Visualizing the Fleet in `bowery-web`

Some things a terminal grid simply cannot draw cleanly. `bowery-web` brings the entire operator workspace—plus a ninth **`[Hunts]`** tab—to your browser with zero external dependencies:

```bash
$ bowery-web \
    --operator-key ~/.bowery/operator.key \
    --agent-addr 100.64.0.10:9902 \
    --agent-fp 25781c94907396bd... \
    --agent-pubkey-b64 <AGENT_ML_DSA_65_PUBKEY_B64> \
    --cluster-id prod-eu
The Bowery — browser console on http://127.0.0.1:8787
```

Three visual tools make `bowery-web` shine during incidents:
1. **Live Federated Mesh Graph**: Instead of showing one relay's opinion of the cluster, `bowery-web` fans `SELECT * FROM bowery_mesh_peers` across *every* node and overlays their directed edges—instantly exposing asymmetric firewall partitions (where `otter1` sees `legolas`, while `legolas` cannot reach `db-1`) and drawing hollow circles for nodes rumored via gossip that failed to answer for themselves. Nodes display friendly nicknames from `peers.toml` (`?` if unnamed) with full hex fingerprints on hover.
2. **Hub-and-Spoke Whisper Round Diagrams**: Click any alert to see the originating host at the hub surrounded by each queried neighbor on a color-coded spoke, labeled with the exact sentence that peer returned alongside the episode's full score history (`1.00 → 0.85 → 0.34`).
3. **Point-and-Click Table Browser & Non-Destructive Field Picker**: Pick any of the 30 tables down the sidebar, tick columns, and add filters to draft SQL—then freely edit the SQL textarea by hand to add custom `JOIN`s (a *hand-edited* badge protects your query from ever being overwritten behind your back).

> **Security Boundary — Why `bowery-web` Refuses `0.0.0.0:8787`:**
> `bowery-web` holds your `operator.key` in RAM and serves an unauthenticated local UI. If you try `--listen 0.0.0.0:8787`, **it refuses to start** rather than exposing fleet SQL and silence-signing authority to your LAN! Running `bowery-web` on a remote jumpbox? Keep `--listen 127.0.0.1:8787` and tunnel over SSH:
>
> ```bash
> ssh -L 8787:127.0.0.1:8787 julien@jumpbox
> ```
>
> Furthermore, **every byte of HTML, CSS, and JavaScript is compiled inside the binary**—zero CDNs, zero Google Fonts, and zero `innerHTML` assignments—so opening an alert works on air-gapped networks and never leaks a timing beacon to third parties.

---

## 3. Waking Up at 03:00 UTC: Headless Email Digests (`bowery notify`)

Why don't Bowery agents just POST alerts directly to a Slack webhook or SMTP relay themselves?

Think through what happens the day one of your fifty servers gets rooted: if every server holds your SMTP password or webhook URL in `/etc/bowery`, **the attacker now holds that credential too**. They can flood your inbox with 50,000 bogus alerts to bury the real one, or read your notification config to learn exactly what wakes you up.

Instead, `bowery notify` runs on **one trusted box you own** (an operator jumpbox or home server), kicked off every few minutes by `deploy/notify/bowery-notify.timer`. It dials every peer in `~/.bowery/peers.toml` over the signed `Subscribe` channel, archives 100% of raw alerts into `~/.bowery/alerts.db`, collapses superseding updates to one clean entry per episode, and emails a single `multipart/alternative` (plain-text + inline-HTML) digest when something clears `[filter] min_suspicion`.

### Testing & Enabling the Systemd Timer

1. Write `~/.bowery/notify.toml` (`0600` — see Chapter 12 Profile D; for Gmail, generate a 16-character App Password and save it in a `0600` `password_file`).
2. Preview your exact text and HTML digest safely without SMTP credentials or advancing cursors:
   ```bash
   $ bowery notify --dry-run --html-out /tmp/digest-preview.html
   ```
3. Install and enable the user/system timer from `deploy/notify/`:
   ```bash
   sudo cp deploy/notify/bowery-notify.{service,timer} /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now bowery-notify.timer
   ```

Every email is hardened against hostile strings coming from a compromised server:
- **Zero header injection**: `Subject:` lines are built strictly from your own `peers.toml` host nicknames and integer counts—attacker-controlled `exe_path` or `argv` bytes never touch mail headers.
- **Zero remote tracking pixels or fonts**: All HTML styles are inline so opening an alert email never triggers an external HTTP fetch.
- **Ready-to-paste triage**: Every alert in the email includes process ancestry, open TCP peers, neighborhood votes, `model says:` (if an LLM ran), and a pre-filled `bowery alerts silence <episode-id> --reason CHANGE_ME` command whose placeholder deliberately fails shell syntax if pasted unedited.

### Optional Operator-Side VirusTotal Screening (`bowery vt`)

Pair package provenance with optional `[virustotal] enabled = true` in `notify.toml` (or manual `bowery vt <sha256>`), and known-clean third-party binaries disappear from your pager—leaving only binaries that are **rare on your fleet, unowned by any OS package, and unknown or flagged across the security industry**.

Two ironclad rules govern VirusTotal in Bowery:
1. **Hash lookups only, operator-side only**: No binary is ever uploaded, and agents never call VT automatically (preventing early tip-offs to adversaries monitoring VT for their own custom implants).
2. **Fail open, always**: VT may *only* suppress an alert when engines return a positive known-clean record. Spent API quotas (`4/min` on free keys), network errors, or hashes VirusTotal has never seen before **always send the alert anyway** and highlight unknown hashes separately in your digest.
