# Chapter 13: Working With the `bowery` CLI

Because The Bowery has no central web backend, your operator workstation is the control plane—and the `bowery` CLI is your everyday Swiss Army knife. Every command you run signs its request with `~/.bowery/operator.key` and pins the target agent's TLS certificate by fingerprint, so an attacker sitting on an untrusted Wi-Fi network or cloud router can neither intercept nor forge your sessions.

This chapter walks through setting up an ergonomic operator environment, reading and archiving alerts, measuring whether a tuning change actually reduced noise, and mastering every subcommand in `bowery`.

---

## 1. Setting Up an Ergonomic Workstation (`~/.bowery/`)

Typing a 64-character hex fingerprint and a base64 public key on every command gets old after approximately three queries. The first thing every Bowery operator does is register their servers in `~/.bowery/peers.toml` and define a short shell helper pointing at their favorite **relay node** (any reachable mesh agent):

```bash
# 1. Register your fleet once in ~/.bowery/peers.toml:
bowery peers add --name otter1  --fp 25781c94907396bd... --pubkey-b64 MCowBQ... --addr 100.64.0.10:9902
bowery peers add --name legolas --fp 4290a9c29f8e36c7... --pubkey-b64 AbCdEf... --addr 100.64.0.11:9902
bowery peers add --name db-1    --fp 9e511c8a3b3c2f00... --pubkey-b64 ZyXwVu... --addr 100.64.0.12:9902

# 2. Add a shell function to ~/.bashrc or ~/.zshrc pointing at your primary relay:
BSQL_RELAY=(
  --operator-key ~/.bowery/operator.key
  --agent-addr 100.64.0.10:9902
  --agent-fp 25781c94907396bd...
  --agent-pubkey-b64 MCowBQ...
)
alias bsql='bowery exec sql "${BSQL_RELAY[@]}" --fanout --format table --sql'
```

Now asking your entire fleet a question is a single readable line:

```bash
$ bsql "SELECT _agent_name, pretty_name FROM os_version"
_agent_name  pretty_name
-----------  --------------------------
otter1       Ubuntu 24.04.1 LTS
legolas      Debian GNU/Linux 12 (bookworm)
db-1         Ubuntu 24.04.1 LTS
```

### What Lives Inside `~/.bowery/`

| Path | Purpose |
|---|---|
| `operator.key` (`0600`) | Your ML-DSA-65 private signing key. Guard it like an SSH root key. |
| `honeytoken-master.seed` (`0600`) | Offline 256-bit `OrgMasterSeed` for deriving per-host decoy seeds. |
| `peers.toml` | Maps 64-hex agent fingerprints to friendly names (`otter1`) and pubkeys so `--fanout` chunks verify automatically. |
| `alerts.db` (`0600`) | Durable SQLite archive filled automatically whenever `bowery notify` or `bowery-console` polls your fleet. |
| `notify.toml` & `notify-cursor.json` | SMTP settings, suspicion filters, VirusTotal toggle, and crash-safe delivery cursors. |
| `models/*.gguf` | Local SHA-256-verified cache for `Qwen3-0.6B` and `Gemma-4-E2B-it`. |

---

## 2. Tailing, Archiving & Measuring Alert Trends

### Why Alert History Lives on *Your* Machine, Not Just the Server

An agent's `AlertInbox` (`bowery_alerts`) is a bounded 72-hour in-memory ring buffer that resets whenever the daemon restarts. That is a deliberate security choice: **a record kept only on the server it accuses is a record that server's attacker can erase**. If someone roots `web-1` on Friday night and restarts `bowery-agent`, its in-memory ring comes up clean.

Whenever `bowery notify` (running every few minutes on a systemd timer) or `bowery-console` polls your fleet, it writes **every alert it drains—before threshold filtering and keeping every superseding score transition**—into `~/.bowery/alerts.db`.

Let's search that archive with `bowery alerts history`:

```bash
# Show newest verdict per episode across all hosts in the last 7 days:
$ bowery alerts history --since 7d

# Filter by substring, host nickname, rule, or quorum confirmation:
$ bowery alerts history shadow --agent otter1 --min-suspicion 0.8
$ bowery alerts history --confirmed

# Watch how an episode's score evolved (e.g., 0.95 pre-filter -> 0.15 after peers corroborated):
$ bowery alerts history ep-8f31a2 --all-versions
```

In `bowery alerts history`, the five-state neighborhood badge tells you at a glance what peers thought:
- **`✓4/5`** — Confirmed! A quorum of comparable peers has **never** seen this artifact.
- **`~2/2`** — Recognized (`Familiar` / `Habitual`): peers run the same package at another build or staggered schedule.
- **`?0/2`** — *"Could not check"*: round ran, and every peer was either a different architecture or under 72h maturity.
- **`·1/3`** — Checked comparable peers without reaching confirmation quorum.
- *(blank)* — No whisper round ran.

### Answering "Did That Tuning Change Actually Help?" (`bowery alerts trend`)

Suppose you deploy a config change or package update on Wednesday to quiet a noisy credential rule. Querying live `bowery_detections.fired` counters won't tell you if it worked, because restarting the agents during Wednesday's deploy reset `fired` to zero!

`bowery alerts trend` computes daily episode rates directly from `~/.bowery/alerts.db`:

```bash
$ bowery alerts trend --since 7d
alerts per rule per day (UTC), 2026-12-12 .. 2026-12-18

                                    12   13   14   15   16   17   18  total
cred.read_shadow                    14   12   15    1    .    .    .     42
baseline.rarity                      3    2    4    1    2    1    1     14
lineage.service_spawned_shell        .    .    .    .    .    1    .      1

all rules                           17   14   19    2    2    2    1     57
```

Look at columns `15..18` on `cred.read_shadow`: `15 → 1 → . → . → .`. You can see the exact day the fix landed—and if `bowery notify` had stopped polling altogether on the 17th, `bowery alerts trend` explicitly calls out unarchived days beneath the footer so a dead poller never masquerades as a quiet week.

---

## 3. Debugging Mesh Fan-Out Live (`--verbose-whisper`)

When a `--fanout` query returns fewer rows than you expected, did every server actually have zero matching rows, or did one peer time out behind a firewall? Add `--verbose-whisper`—it narrates every signed envelope and per-agent row tally to `stderr` while keeping `stdout` clean:

```bash
$ bowery exec sql "${BSQL_RELAY[@]}" --fanout --verbose-whisper --sql "SELECT 1" >/dev/null
[whisper] -> otter1 (100.64.0.10:9902) OperatorCommand::Sql (fanout=true, req=91a4...)
[whisper] <- otter1 SqlChunk rows=1 eof=true (verified direct signature, 6ms)
[whisper] <- legolas SqlChunk rows=1 eof=true (verified direct signature, 19ms)
[whisper] <- db-1 SqlChunk rows=1 eof=true (verified direct signature, 11ms)
[whisper] complete: 3 agent(s) reported, 3 total row(s) in 21ms
```

---

## 4. Complete `bowery` Command Reference

| Command | Key Flags & Usage |
|---|---|
| **`bowery key generate`** | `--out <path>` — Generate a mode-`0600` ML-DSA-65 identity key (refuses to overwrite). |
| **`bowery key fingerprint`** | `<path>` — Print 64-char lowercase hex SHA-256 fingerprint. |
| **`bowery key info`** | `<path>` — Print both hex fingerprint and base64 ML-DSA-65 public key. |
| **`bowery key generate-seal`** | `--out <path>` — Generate a mode-`0600` ML-KEM-768 `SealKey` for an internal `[bridge]`. |
| **`bowery key seal-info`** | `<path>` — Print base64 ML-KEM-768 `SealPublicKey` for `[edge] bridge_seal_pubkey_b64`. |
| **`bowery doctor`** | `[--json]` — Audit kernel version, BTF, `tracefs`, `bpffs`, `BPF-LSM`, and SQL smoke tests. |
| **`bowery peers`** | `add --name <n> --fp <hex> --pubkey-b64 <b64> [--addr host:9902]` · `remove --fp <hex>` · `list` · `check --operator-key <k> [--timeout 5s]`. |
| **`bowery trust grant`** | `--operator-key <k> --agent-fp <hex> [--cluster-id bowery] [--role mesh\|edge] [--valid-for 365d] [--out grant.b64]` (works offline). |
| **`bowery trust revoke`** | `--operator-key <k> --agent-fp <victim_hex> [--cluster-id bowery] [--reason "..."] [--out rev.b64]` — add `--agent-addr <relay> --relay-fp <hex> --relay-pubkey-b64 <b64> [--fanout --ttl 4]` for live push. |
| **`bowery honeytokens`** | `init-master [--out ~/.bowery/honeytoken-master.seed]` · `derive-host-seed [--master <m>] --agent-fp <hex> --out <host.seed>`. |
| **`bowery exec sql`** | `--operator-key <k> --agent-fp <hex> --agent-pubkey-b64 <b64> --sql "SELECT ..."` with either `--agent-addr <host:9902> [--fanout] [--verbose-whisper]` **or** `--via <dropbox:443> --dropbox-fp <hex> --dropbox-pubkey-b64 <b64>` (`--format tsv\|json\|table`, `--timeout 10s`). |
| **`bowery exec yara`** | `--operator-key <k> --agent-addr <host:9902> --agent-fp <hex> --agent-pubkey-b64 <b64> --rules <file.yar> [--target /tmp ...] [--fanout --ttl 4] [--timeout 30s]`. |
| **`bowery tables`** | Print all 30 queryable SQL tables, their column lists, and 23 starter example queries. |
| **`bowery hunts`** | List all 20 curated incident-response hunts, or `--sql <hunt-id> [--set key=val ...]` to render SQL. |
| **`bowery alerts tail`** | `--operator-key <k> --agent-addr <addr> --agent-fp <hex> --agent-pubkey-b64 <b64> [--since-ms 0] [--follow --interval 2s] [--json]`. |
| **`bowery alerts history`** | `[QUERY] [--agent <n>] [--rule <id>] [--min-suspicion 0.8] [--confirmed] [--since 7d] [--all-versions] [--stats] [--json]`. |
| **`bowery alerts trend`** | `[--since 14d] [--rule <id>] [--agent <n>] [--all-versions]` — Daily episode histogram from `alerts.db`. |
| **`bowery alerts silence`** | `<episode-id> ... --cluster-id <c> --reason "..." [--weight 0.0] [--expires 90d] [--any-path] [--any-binary] [--this-host-only] [--fanout]`. |
| **`bowery alerts unsilence`** | `<silence-id> ... --cluster-id <c> [--reason "..."] [--fanout]` — Re-issues spec at `weight = 1.0`. |
| **`bowery notify`** | `[--config ~/.bowery/notify.toml] [--dry-run] [--html-out /tmp/preview.html] [--no-archive]` — Drain manifest, archive to `alerts.db`, and mail digest. |
| **`bowery vt`** | `<sha256> [--api-key-file ~/.bowery/virustotal.key]` — Hash-only VT lookup (exits `0` clean, `1` flagged, `2` unknown/error). |
| **`bowery model`** | `list` · `fetch <qwen3-0.6b-q4_k_m \| gemma-4-e2b-it-q4_k_m> [--out <dir>] [--force]`. |
| **`bowery audit verify`** | `<audit.jsonl> <--pubkey-b64 <b64> \| --pubkey-from <identity.key>> [--json]` — Verify ML-DSA-65 hash chain. |
