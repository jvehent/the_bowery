# Chapter 3: Gossip Mesh, QUIC Transport & Enrollment

How do fifty servers find each other across a cloud VPC or a Tailscale network without a central registry—and once they find each other, how do you stop a rogue laptop on the same subnet from joining the conversation?

Early peer-to-peer designs usually fall into one of two traps. Either they share a single cluster-wide secret password in `/etc/agent.conf` (meaning the day one host is compromised, the attacker owns the cluster password for every host), or they rely on multicast discovery that doesn't work across AWS VPCs and overlay networks.

The Bowery avoids both traps by splitting the network into **two separate channels**—an unauthenticated discovery rumor mill and a strictly pinned QUIC mTLS transport—and by treating **admission** as a bearer ticket signed offline by your operator key.

---

## 1. Two Channels: Why Discovery and Trust Are Separated

Every standard mesh agent binds two UDP sockets:

```text
  Peer A (web-1)                                                    Peer B (web-2)
┌────────────────────────┐                                        ┌────────────────────────┐
│ UDP 9901: Gossip       │ ◄─── Unauthenticated chitchat ───────► │ UDP 9901: Gossip       │
│ ("Who exists & where?")│      (addresses, role vectors, grants) │                        │
│                        │                                        │                        │
│ UDP 9902: Whisper      │ ◄══ Pinned QUIC TLS 1.3 + ML-DSA-65 ══► │ UDP 9902: Whisper      │
│ ("Every real message") │      (Q&A, SQL fan-out, alerts, YARA)  │                        │
└────────────────────────┘                                        └────────────────────────┘
```

### Channel 1: Gossip (`UDP/9901`, `chitchat`)

Over port `9901`, agents run [chitchat](https://github.com/quickwit-oss/chitchat)—a Scuttlebutt/SWIM gossip protocol that exchanges tiny key-value deltas every `500ms`. You give a new node one or two `seeds` (any existing peer's `host:9901`), and within seconds it learns about the rest of the cluster.

Here is the crucial security rule: **nothing in The Bowery trusts gossip**. Gossip is plain UDP. Anyone who can send packets to port `9901` can announce a hostname or an IP address—and that buys them zero authority. Every gossiped field is treated strictly as an untrusted hint until verified cryptographically:
- Before `bowery-mesh` even surfaces a discovered node internally, it hashes the node's advertised `verifying_key` with SHA-256 and drops the record unless it matches the 64-hex node ID.
- Self-authenticating items published into gossip—like an agent's `membership_grant` (signed by an operator) or `log_report` (signed by the peer's own ML-DSA-65 key to prove its `events.db` hasn't rolled back)—carry their own ML-DSA-65 signatures.
- No actual question, answer, alert, or SQL query ever travels over port `9901`.

#### Concept Explainer: Scuttlebutt Gossip (`chitchat`) & Why Post-Quantum Keys Need `BWG2` Sub-MTU Framing

If fifty servers need to know who is alive and what role vector each neighbor holds without a central coordinator, why not just have every server broadcast its table to every other server every few seconds? Because full-mesh broadcasts grow at `O(N²)`—fine on 4 nodes, disastrous on 500.

`chitchat` combines two distributed-systems classics to scale cleanly in `O(log N)` convergence time with constant per-node bandwidth:
1. **Scuttlebutt Anti-Entropy Reconciliation**: Each agent maintains a local key-value map for itself where every edit increments a monotonic per-node version number (`1, 2, 3...`). Every `500ms`, Node A picks a random peer (Node B) and sends a tiny **digest**—not the actual values, just *"I know Node A up to v14, Node C up to v9, and Node D up to v3."* Node B compares that digest against its own map and replies with **only the missing deltas** (say, Node D's `v4` update). Like a rumor spreading across a room where everyone tells one random neighbor every half-second, a new membership grant reaches hundreds of servers within 2–3 seconds without a single multicast packet.
2. **Phi-Accrual Failure Detection**: Instead of a brittle binary timeout (*"no ping for 3 seconds = dead"*), each node models the statistical arrival cadence of heartbeats from its peers, computing a continuous suspicion score (`φ`) that adapts automatically to jittery WAN or Tailscale links.

Moving to post-quantum `ML-DSA-65` keys uncovered a fascinating networking trap inside UDP gossip: **the 1,500-byte Ethernet MTU cliff**. With classical 32-byte Ed25519 keys, a full gossip delta fit comfortably inside a single 1,472-byte IPv4 UDP packet. With `ML-DSA-65`, a base64 public key (`2,604 B`) plus a signed `MembershipGrant` (`~4.5 KB`) and `LogReport` (`~4.5 KB`) produces a ~12 KB `ChitchatMessage`. Standard UDP sockets rely on **kernel IP fragmentation** to slice a 12 KB datagram across nine IP fragments—and in the real world, cloud VPC security groups, stateful NATs, and WireGuard/Tailscale MTU boundaries routinely drop non-initial IP fragments silently, blackholing `SynAck` packets while small 80-byte `Syn` pings keep succeeding!

Bowery's `ChunkedUdpTransport` (`crates/bowery-mesh/src/transport.rs`) solves this at the application layer with **`BWG2` Sub-MTU Framing**:
- Every UDP datagram emitted on port `9901` is hard-capped at **`1,200 bytes`** (RFC 9000's safe Internet path MTU, fitting inside IPv4, IPv6's 1,280-byte minimum MTU, and double-encapsulated VPN tunnels with zero IP fragmentation).
- Routine single-chunk heartbeats (`<= 1,186 B`) decode in place with zero heap allocation.
- Multi-chunk deltas carry a 14-byte header (`"BWG2" || msg_id (8 B) || chunk_idx (1 B) || total_chunks (1 B)`), reassembled on the receiver using a single `u64` bitmask (`<= 56` chunks) capped at `128` concurrent in-flight assemblies and a `3-second` TTL so spoofed UDP packets can never exhaust memory.

### Channel 2: Whisper (`UDP/9902`, QUIC mTLS)

Every real message travels over port `9902` using QUIC (`quinn` + `rustls` TLS 1.3 with post-quantum `MLKEM768` key exchange and 256-bit AEAD). At startup, each agent generates a self-signed X.509 certificate wrapping its ML-DSA-65 `Identity`. When `web-1` dials `web-2`, **both** sides run `PinnedCertVerifier` during the TLS 1.3 handshake:
1. Extract the peer's raw 1,952-byte ML-DSA-65 public key from the certificate's SubjectPublicKeyInfo (SPKI).
2. Hash it to a 64-hex `Fingerprint`.
3. Check whether that fingerprint is either a **pinned mesh neighbor** (`KnownNeighbors`) or a **configured human operator** (`[operators] pubkeys_b64`).

If the key isn't pinned, the TLS handshake aborts before a single application byte is read.

#### Concept Explainer: How CA-Less TLS 1.3 SPKI Pinning Actually Authenticates a Peer

Wait—if every Bowery agent generates its *own* self-signed X.509 certificate at startup (`CN=bowery`, valid for 100 years), what stops an active man-in-the-middle (MITM) from generating their own self-signed certificate with `CN=bowery`, or copying `web-2`'s public certificate off the wire and presenting it during a fake handshake?

In traditional WebPKI, X.509 does two jobs at once: it carries the server's public key, and it carries a CA's signature vouching that `"example.com"` owns that key. Bowery throws away the CA and DNS names entirely, keeping X.509 purely as a standardized DER wrapper (analogous to RFC 7250 Raw Public Keys) around the peer's **SubjectPublicKeyInfo (SPKI)**—its raw 1,952-byte `ML-DSA-65` verifying key.

During the TLS 1.3 handshake, two independent checks make MITM attacks impossible:
1. **Identity Match (`PinnedCertVerifier`)**: Before accepting the peer's `Certificate` message, `rustls` hands the raw certificate to Bowery's custom verifier, which extracts the `ML-DSA-65` SPKI bytes, computes `fp = SHA-256(spki_pk)`, and requires `fp` to exist in `KnownNeighbors` (or `[operators]`). A newly generated attacker key hashes to an unknown fingerprint and is dropped on the spot.
2. **Live Possession Proof (`CertificateVerify`)**: What if the attacker replays `web-2`'s *genuine* public certificate? Immediately after `Certificate`, TLS 1.3 requires the presenter to send a `CertificateVerify` frame: an `ML-DSA-65` signature over the running SHA-384 transcript hash of *this exact session's* random `ClientHello`, `ServerHello`, and ephemeral `ML-KEM-768` key shares. Without `web-2`'s private key in RAM, the attacker cannot sign the live transcript, and TLS aborts before opening a single QUIC stream.

> **Tip — Always Bind the Wildcard, Advertise the Overlay IP:**
> On Tailscale (`100.64.0.0/10`) or WireGuard, the virtual network interface often comes up a second or two *after* systemd reaches `network-online.target`. If you set `listen_addr = "100.64.0.12:9901"`, `bowery-agent` can fail at boot with `EADDRNOTAVAIL`. Instead, bind `0.0.0.0` so startup always succeeds, and set `advertise_addr` so peers know which routable IP to dial:
>
> ```toml
> [mesh]
> listen_addr    = "0.0.0.0:9901"
> advertise_addr = "100.64.0.12:9901"
> cluster_id     = "prod-eu"
> seeds          = ["100.64.0.10:9901", "100.64.0.11:9901"]
>
> [whisper]
> bind_addr      = "0.0.0.0:9902"
> advertise_addr = "100.64.0.12:9902"
> ```

---

## 2. Inside the QUIC Connection Pool: Uni vs. Bidi Streams

Opening a brand-new TLS handshake every time an agent wants to send a 30-second heartbeat or ask a neighbor about a binary wastes latency and file descriptors. Instead, `PeerConnections` (`crates/bowery-whisper/src/pool.rs`) maintains **one persistent, pooled QUIC connection per peer fingerprint**, evicting closed sockets automatically when peers reboot.

Even better, Bowery attaches its inbound request handler to **outbound-initiated connections** too. If Node A sits behind a stateful firewall and dials Node B, Node B can send Whisper questions right back down that existing QUIC connection without opening a new UDP socket.

To keep concurrent requests from stepping on each other on a shared pooled connection, Bowery splits traffic cleanly across QUIC's two native stream types:
- **Unidirectional streams (`open_uni` / `accept_uni`)** carry one-way `Heartbeat` sweeps, operator `Subscribe` alert drains, and multi-chunk `OperatorCommand`s (SQL queries, YARA pushes, revocations, silences).
- **Bidirectional streams (`open_bi` / `accept_bi`)** carry fast request/response rounds—**Whisper Q&A** (`Question` ↔ `Answer`) and **Cross-Host Corroboration** (`CorroborationQuery` ↔ `CorroborationAnswer`)—where the responder writes its answer directly onto the return half of the caller's stream.

---

## 3. Finding Your Own Kind: Achlioptas Role Vectors

Suppose you run a 40-node cluster: ten Nginx frontends, twenty Go application servers, five PostgreSQL databases, and five CI build runners. When a PostgreSQL primary runs an unfamiliar binary, asking a CI build runner *"have you seen this?"* is noisy—build boxes execute thousands of transient tools every day that have no business running on a database.

Nobody wants to maintain manual `role = "database"` tags in configuration management, because tags drift the week someone repurposes a server. Instead, every Bowery agent **learns its own software shape automatically**:

1. Every `60s` (`[role] publish_interval`), the agent summarizes its binary baseline across eight directory buckets (`/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/opt`, `/home`, `/tmp`, `/var`, and `other`), weighted by execution volume.
2. Using **Achlioptas sparse random projection**—a classic dimensionality-projection technique using a deterministic `32 × 8` matrix of `{-√3, 0, +√3}` seeded identically across every Bowery binary—it projects that profile into a compact 32-float **`RoleVector`** (136 bytes base64) and publishes it in gossip (`role_vec`).
3. When an agent needs neighborhood opinions, it ranks its pinned peers by **cosine similarity** (`dot(my_vec, peer_vec)`) and whispers to the top `fanout` (default `5`) closest matches. PostgreSQL nodes naturally gravitate toward other PostgreSQL nodes without a single line of configuration.

### Concept Explainer: How Achlioptas Sparse Random Projection Learns Server Roles Without Tags

How does turning eight directory execution counts into a 32-float `RoleVector` let servers recognize their siblings—and why multiply by a weird random matrix of `{-√3, 0, +√3}` instead of just gossiping the raw counts?

Start with what a server's workload looks like from 10,000 feet. You don't need to know *which* exact binaries a server runs to tell its job apart from another server's:
- A **PostgreSQL database appliance** executes almost exclusively packaged daemons and admin utilities out of `/usr/lib`, `/usr/bin`, and `/usr/sbin`, with zero executions in `/tmp` or `/home`.
- A **CI build runner** constantly compiles and executes transient test binaries out of `/tmp`, `/home/runner`, and `/usr/local/bin`.
- A **custom Java/Go microservice node** runs its main workload from `/opt` alongside standard `/usr/bin` supervision tools.

Every minute, Bowery tallies the host's baseline across those eight path buckets (plus overall `ln(1 + total_execs)` volume) and L2-normalizes the vector onto the unit sphere (`length = 1.0`). Two servers running identical software mixes point in the exact same geometric direction (`cosine similarity = dot(A, B) ≈ 1.0`), even if Server A has been up for six months (100,000 runs) and Server B booted two days ago (800 runs), whereas orthogonal workloads point away from each other (`dot(A, B) ≈ 0.1`).

Why project that vector through an **Achlioptas matrix**? In 1984, the **Johnson–Lindenstrauss Lemma** proved a remarkable geometric fact: if you multiply vectors by an appropriately scaled random projection matrix, pairwise Euclidean distances and inner products (angles!) between every pair of hosts are preserved with high fidelity, while the individual coordinate axes are scrambled across all 32 dimensions. In 2003, computer scientist **Dimitris Achlioptas** proved you don't even need expensive floating-point Gaussian normal distributions to build that projection matrix—a sparse ternary matrix where every cell is chosen deterministically from a fixed PRNG seed (`0xB05E_0000_0001_0001`) as:

```text
           ⎧ +√3   with probability 1/6
R[i, j] =  ⎨   0   with probability 2/3
           ⎩ -√3   with probability 1/6
```

preserves cosine similarities identically while setting two-thirds of all multiplications to zero! Every agent in your fleet computes the exact same projection matrix `R` from that compiled-in seed, projects and normalizes its vector into 128 raw bytes, and gossips it—giving the mesh zero-configuration, privacy-preserving neighborhood clustering that updates itself automatically whenever a machine's workload evolves.

---

## 4. Enrollment: Moving From `tofu` to Signed `grant` Tickets

How does a discovered gossip peer earn a permanent spot in `/var/lib/bowery/known_neighbors.json`? Controlled by `[known_neighbors] enrollment`, Bowery gives you two modes—one for quick lab bring-up, and one for real production security.

### Mode 1: `tofu` (Trust-On-First-Use)

Out of the box, `enrollment` defaults to `"tofu"` with `bootstrap_window = "2h"`. For two hours after an agent pins its very first neighbor (persisted to disk so restarting the service does *not* reopen the window!), it auto-pins up to `1,024` peers seen gossiping in the same `cluster_id`.

`tofu` is convenient when standing up three VMs on a private network—and dangerous if left on in shared networks, because during those first two hours, *"can reach UDP port 9901"* is your entire admission control.

### Mode 2: `grant` (Offline Operator-Signed Bearer Tickets)

In production, you want cryptographic proof that *you* authorized a machine to join the fleet. You mint a **`MembershipGrant`** on your workstation using `bowery trust grant`—a purely offline signing command that needs zero network access:

```bash
# 1. Read the new server's fingerprint:
$ ssh root@db-2 'bowery key fingerprint /var/lib/bowery/identity.key'
4290a9c29f8e36c7a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718

# 2. Sign a 1-year MeshPeer ticket on your laptop:
$ bowery trust grant \
    --operator-key ~/.bowery/operator.key \
    --agent-fp 4290a9c29f8e36c7a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718 \
    --cluster-id prod-eu \
    --role mesh \
    --valid-for 365d \
    --out /tmp/db-2.grant.b64

# 3. Copy the public ticket onto db-2:
$ scp /tmp/db-2.grant.b64 root@db-2:/var/lib/bowery/grant.b64
```

Point `db-2`'s `/etc/bowery/agent.toml` at that file:

```toml
[known_neighbors]
enrollment = "grant"
grant_path = "/var/lib/bowery/grant.b64"
```

Notice what happens next: **trust distributes itself**. You do *not* have to edit configs or run commands on your existing 49 servers! `db-2` publishes `grant.b64` into gossip; every existing server verifies your operator signature against its `[operators] pubkeys_b64`, confirms the ticket names `db-2`'s exact fingerprint and `cluster_id = "prod-eu"`, and pins `db-2` automatically—even if their 2-hour TOFU bootstrap window closed a year ago.

And what if an attacker sniffs `grant.b64` off unauthenticated UDP gossip? It buys them nothing: the grant is cryptographically bound to `db-2`'s ML-DSA-65 public key (`IdentityMismatch` for any other key). Equally important, grants signed with `--role edge` (for untrusted DMZ diode hosts) use a distinct `v2` signature domain and are **unconditionally rejected by internal mesh peers** under both `grant` and `tofu` policies (`RoleMismatch`).

> **Warning — Upgrading a Live Fleet From `tofu` to `grant` Without Partitioning It:**
> Never flip `enrollment = "grant"` first and hand out `grant.b64` files second—any node without a grant will immediately be ignored by upgraded peers! Always distribute `grant_path` to every node first while leaving `enrollment = "tofu"`, then run one fleet-wide check:
>
> ```bash
> $ bowery exec sql --fanout ... --format table \
>     --sql "SELECT _agent_name, substr(fingerprint_hex,1,12) AS peer, pinned, grant_state FROM bowery_mesh_peers"
> ```
>
> ```text
> _agent_name  peer          pinned  grant_state
> -----------  ------------  ------  -----------
> web-1        4290a9c29f8e  1       valid
> web-1        9e511c8a3b3c  1       valid
> db-1         25781c949073  1       valid
> ```
>
> Once every row reads `valid`, flip `enrollment = "grant"` safely across the cluster.

---

## 5. Ejecting a Compromised Host: Live Multi-Hop Revocation

Grants self-distribute because a new server *wants* to show its ticket. **Revocation is the exact opposite**: a compromised server has every incentive to hide the fact that you just evicted it.

When a machine is breached or retired, you burn its identity permanently with `bowery trust revoke`. You can generate the revocation file offline, or dial *any* healthy neighbor (`--agent-addr`) with `--fanout` to flood the eviction across the mesh in real time:

```bash
$ bowery trust revoke \
    --operator-key ~/.bowery/operator.key \
    --agent-fp 9e511c8a3b3c2f00... \
    --cluster-id prod-eu \
    --reason "compromised web-2 during incident-042" \
    --agent-addr 100.64.0.10:9902 \
    --relay-fp 25781c94907396bd... \
    --relay-pubkey-b64 <RELAY_ML_DSA_65_PUBKEY_B64> \
    --fanout --ttl 4
```

Here is what happens across the fleet within milliseconds:
1. **Self-Authenticating Flood**: Each hop verifies *your* operator ML-DSA-65 signature on the `Revocation` directly (a compromised relay can drop a revocation, **never** forge one to DoS healthy servers). Each agent forwards the push to its neighbors only if the revocation was new to it, so cyclic graphs converge instantly instead of echoing forever.
2. **Immediate Eviction & Disk Persistence**: Every peer deletes `9e511c8a3b3c2f00...` from `KnownNeighbors` in memory right away—severing future QUIC handshakes—and appends the signed record to `/var/lib/bowery/revocations.b64` (`0600`). On every reboot, that file's signatures are re-verified against `[operators]`.
3. **Instant DMZ Dropbox Kill (`BRVK`)**: If you push a revocation for an `[edge]` host to `bowery-dropbox`, the broker tears down the victim's active QUIC socket on the spot with application close code `0x4252_564B` (`"BRVK"`), blocks TLS reconnects, and internal `[bridge]` nodes discard any unread batches from that sender still sitting in the dropbox ring.
4. **No "Un-Revoke" by Design**: Revocation is permanent. If you wipe and rebuild `web-2`, it generates a fresh `identity.key` and gets a fresh grant—eliminating any protocol path an attacker could abuse to make the fleet "forget" a burned key.

Always verify convergence rather than assuming it:

```bash
$ bowery exec sql --fanout ... --format table \
    --sql "SELECT _agent_name, substr(fingerprint_hex,1,16) AS revoked_fp, reason FROM bowery_revocations"
```
