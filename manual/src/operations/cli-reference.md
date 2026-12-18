# Operator CLI Reference (`bowery`)

The `bowery` binary (`crates/bowery-cli`) is the signed operator frontend for key management, host diagnostics, mesh trust ceremonies, honeytoken seed derivation, live SQL & YARA execution, alert archiving/silencing, and headless SMTP digests.

Every binary embeds its exact build commit in `--version` (`bowery 0.2.0+<git_sha>` or `...-dirty` if built with uncommitted edits).

---

## 1. Operator Workstation State (`~/.bowery/`)

| File | Mode | Created / Updated By | Purpose |
|---|---|---|---|
| `~/.bowery/operator.key` | `0600` | `bowery key generate` | Operator Ed25519 signing identity (never leaves workstation). |
| `~/.bowery/honeytoken-master.seed` | `0600` | `bowery honeytokens init-master` | Offline 256-bit `OrgMasterSeed` for deriving per-host decoy seeds. |
| `~/.bowery/peers.toml` | `0600`/`0644` | `bowery peers add/remove` | Operator peer manifest mapping 64-hex fingerprints to human nicknames, Ed25519 pubkeys (used to verify `--fanout` chunks), and optional `whisper_addr`s. |
| `~/.bowery/alerts.db` | `0600` | `bowery notify`, `bowery-console` | Durable operator-side SQLite alert archive retaining every polled version of every episode (survives agent 72h ring eviction or host wipe). |
| `~/.bowery/notify.toml` | `0600` | Operator | SMTP credentials, alert threshold filters, and optional VirusTotal config. |
| `~/.bowery/notify-cursor.json` | `0600` | `bowery notify` | Per-agent `since_ms` high-water cursors (advanced *only* after SMTP delivery succeeds). |
| `~/.bowery/console-history` | `0600` | `bowery-console` | Persistent SQL REPL and command-palette history across TUI sessions. |
| `~/.bowery/models/*.gguf` | `0644` | `bowery model fetch` | SHA-256-verified GGUF cache (`Qwen3-0.6B-Q4_K_M`, `gemma-4-E2B-it-Q4_K_M`). |

---

## 2. Subcommand Reference

### 2.1 `bowery key` — Ed25519 Identity & X25519 Seal Keys

```bash
# Generate a new Ed25519 identity key (refuses to overwrite existing files):
bowery key generate --out ~/.bowery/operator.key

# Print 64-char hex SHA-256 fingerprint only:
bowery key fingerprint ~/.bowery/operator.key

# Print fingerprint + base64 Ed25519 public key (for [operators] pubkeys_b64 or peers.toml):
bowery key info ~/.bowery/operator.key

# Generate a static 0600 X25519 SealKey for an internal [bridge] agent:
sudo bowery key generate-seal --out /var/lib/bowery/bridge-seal.key

# Print base64 X25519 SealPublicKey (for [edge] bridge_seal_pubkey_b64):
sudo bowery key seal-info /var/lib/bowery/bridge-seal.key
```

### 2.2 `bowery doctor` — Host & Kernel Readiness Audit

```bash
sudo bowery doctor          # Human-readable [OK] / [WARN] / [FAIL] checklist
sudo bowery doctor --json   # Machine-readable JSON report
```
Checks kernel version, `/sys/kernel/btf/vmlinux`, `bpffs`, `/proc/cmdline` `lsm=` active modules, `CONFIG_BPF_LSM`, and in-process Phase-9 SQL engine smoke tests. Exits `0` if ready (warnings allowed), `1` on fatal prerequisite failure.

### 2.3 `bowery peers` — Fleet Manifest & Reachability

```bash
bowery peers add --name otter1 --fp <64-hex> --pubkey-b64 <base64> [--addr 100.64.0.10:9902] [--path <manifest>]
bowery peers remove --fp <64-hex> [--path <manifest>]
bowery peers list [--path <manifest>]
bowery peers check --operator-key ~/.bowery/operator.key [--timeout 5s] [--path <manifest>]
```
`peers check` dials every manifest entry with an `addr`, performs the pinned QUIC TLS 1.3 handshake, authenticates the operator envelope, runs `SELECT 1`, and prints per-host round-trip latency.

### 2.4 `bowery trust` — Signed Mesh Grants & Permanent Revocations

Both commands work **completely offline** (air-gapped signing supported); `revoke` can optionally dial a live relay or `bowery-dropbox` to push immediately:

```bash
# Mint an enrollment grant (--role mesh for internal peers, --role edge for DMZ diode nodes):
bowery trust grant \
  --operator-key ~/.bowery/operator.key \
  --agent-fp <64-hex> \
  [--cluster-id bowery] \
  [--role mesh|edge] \
  [--valid-for 365d] \
  [--out grant.b64]

# Permanently revoke a compromised identity (offline file AND/OR live multi-hop push):
bowery trust revoke \
  --operator-key ~/.bowery/operator.key \
  --agent-fp <victim-64-hex> \
  [--cluster-id bowery] \
  [--reason "compromised host"] \
  [--out revoke.b64] \
  [--agent-addr 100.64.0.10:9902 --relay-fp <relay-hex> --relay-pubkey-b64 <relay-b64> --fanout --ttl 4 --timeout 10s]
```

### 2.5 `bowery honeytokens` — Split-Key Honeychecker Seeds

```bash
# Initialize offline 256-bit organization master seed (keep strictly on workstation!):
bowery honeytokens init-master [--out ~/.bowery/honeytoken-master.seed]

# Derive scoped 0600 HostSeed for one agent's fingerprint:
bowery honeytokens derive-host-seed \
  [--master ~/.bowery/honeytoken-master.seed] \
  --agent-fp <64-hex> \
  --out /tmp/node.honeytoken.seed
```

### 2.6 `bowery exec` — Live SQL Queries (`sql`) & YARA Distribution (`yara`)

#### `bowery exec sql` (Direct, Multi-Agent `--fanout`, or DMZ Reverse `--via`)

```bash
# Single host or fleet-wide fan-out (--format tsv | json | table):
bowery exec sql \
  --operator-key ~/.bowery/operator.key \
  --agent-addr 100.64.0.10:9902 \
  --agent-fp <relay-hex> \
  --agent-pubkey-b64 <relay-b64> \
  [--fanout] \
  [--verbose-whisper] \
  [--peer-pubkey-b64 <extra-peer-b64>...] \
  [--timeout 10s] \
  [--format table] \
  --sql "SELECT _agent_name, probe, attached, kernel_drops FROM bowery_probe_status"

# Single-target reverse SQL to an opt-in [edge] host through bowery-dropbox:
bowery exec sql \
  --operator-key ~/.bowery/operator.key \
  --via 203.0.113.10:443 \
  --dropbox-fp <dropbox-hex> \
  --dropbox-pubkey-b64 <dropbox-b64> \
  --agent-fp <edge-hex> \
  --agent-pubkey-b64 <edge-b64> \
  --format table \
  --sql "SELECT pid, name, exe_path FROM processes"
```
- `--verbose-whisper` logs every chunk envelope, signer check, timing, and per-agent row tally to `stderr` while keeping `stdout` clean for piping.

#### `bowery exec yara`

```bash
bowery exec yara \
  --operator-key ~/.bowery/operator.key \
  --agent-addr 100.64.0.10:9902 \
  --agent-fp <relay-hex> \
  --agent-pubkey-b64 <relay-b64> \
  --rules ./implant.yar \
  [--target /tmp --target /var/tmp] \
  [--fanout --ttl 4] \
  [--timeout 30s]
```
*(Omitting `--target` distributes and stores the compiled rule across the mesh without running an immediate directory walk.)*

### 2.7 `bowery tables` & `bowery hunts` — Schema Discovery & Incident Templates

```bash
# Print all 30 queryable tables/views, their columns, and 23 starter SQL examples:
bowery tables

# List all 20 curated incident-response hunts:
bowery hunts

# Render a parameterized hunt's SQL ready to pipe into bowery exec sql --fanout:
bowery hunts --sql ioc-path --set needle=/etc/ld.so.preload --set hours=72
```

### 2.8 `bowery alerts` — Live Tail, Archive Search, Daily Trends & Silencing

```bash
# 1. Drain or follow an agent's live 72h inbox ring:
bowery alerts tail \
  --operator-key ~/.bowery/operator.key \
  --agent-addr 100.64.0.10:9902 \
  --agent-fp <hex> --agent-pubkey-b64 <b64> \
  [--since-ms 0] [--follow --interval 2s] [--json]

# 2. Search the durable operator-side archive (~/.bowery/alerts.db):
bowery alerts history [SUBSTRING] \
  [--agent otter1] [--rule cred.read_shadow] [--min-suspicion 0.8] \
  [--confirmed] [--since 7d] [--all-versions] [--limit 100] [--stats] [--json]

# 3. View daily episode counts per rule ("did that tuning deployment help?"):
bowery alerts trend [--since 14d] [--rule baseline.rarity] [--agent otter1] [--all-versions]

# 4. Preview blast radius and sign a hash-pinned fleet silence (or damping weight):
bowery alerts silence <EPISODE_ID> \
  --operator-key ~/.bowery/operator.key \
  --agent-addr 100.64.0.10:9902 --agent-fp <hex> --agent-pubkey-b64 <b64> \
  --cluster-id prod-eu \
  --reason "prometheus node_exporter reads host network stats" \
  [--weight 0.0] [--expires 90d] [--any-path] [--any-binary] [--this-host-only] \
  [--fanout --ttl 3] [--yes]

# 5. Revoke an active silence across the mesh (re-issues spec at weight = 1.0):
bowery alerts unsilence <SILENCE_ID> \
  --operator-key ~/.bowery/operator.key \
  --agent-addr 100.64.0.10:9902 --agent-fp <hex> --agent-pubkey-b64 <b64> \
  --cluster-id prod-eu [--reason "no longer needed"] [--fanout --ttl 3]
```

**Confirmation Badges in `bowery alerts history`**:
- `✓4/5` — Quorum of comparable peers has **never** seen the artifact (confirmed anomaly).
- `~2/2` — Peers recognize the same program/package at another build or staggered schedule (`Familiar` / `Habitual`).
- `?0/2` — Round ran, but no peer was comparable (`peers_incomparable` / `peers_refused` — *"could not check"*).
- `·1/3` — Comparable peers checked without reaching quorum.
- *(blank)* — No whisper round ran.

### 2.9 `bowery notify` & `bowery vt` — Email Digests & Hash Lookups

```bash
# Preview digest text + HTML without SMTP credentials or advancing cursors:
bowery notify --dry-run --html-out /tmp/digest.html

# Production timer invocation (drains manifest, archives all to alerts.db, mails filtered digest):
bowery notify \
  [--operator-key ~/.bowery/operator.key] \
  [--config ~/.bowery/notify.toml] \
  [--cursor-file ~/.bowery/notify-cursor.json]

# Operator-side hash-only VirusTotal lookup (NEVER uploads files!):
# Exit codes: 0 = known clean, 1 = flagged by >=1 engine, 2 = unknown hash or API error
bowery vt <64-hex-sha256> [--api-key-file ~/.bowery/virustotal.key]
```

### 2.10 `bowery model` & `bowery audit`

```bash
# List and fetch SHA-256-pinned GGUF models:
bowery model list
bowery model fetch qwen3-0.6b-q4_k_m [--out /var/lib/bowery/models] [--force]
bowery model fetch gemma-4-e2b-it-q4_k_m

# Verify signature + monotonic seq + prev_sig_hex hash chain of an enforcement audit log:
# Exits 0 if intact, 1 on any tampering, deletion gap, or signature mismatch.
bowery audit verify /var/log/bowery/audit.jsonl --pubkey-b64 <agent-b64> [--json]
bowery audit verify /var/log/bowery/audit.jsonl --pubkey-from /var/lib/bowery/identity.key
```
