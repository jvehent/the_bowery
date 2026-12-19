#!/usr/bin/env python3
"""
Compile The Bowery mdBook manual (`manual/src/`) into a print-ready book PDF
using Typst (`the-bowery-manual.pdf`).

Design properties:
- Universal US Letter + European A4 geometry (`210mm x 279.4mm` PA4 intersection):
  prints at 100% scale with zero clipping on both European A4 (`210 x 297 mm`)
  and US Letter (`215.9 x 279.4 mm`), or scales <3% under "Fit to Page".
- Monochrome/ink-friendly O'Reilly book typography (Libertinus Serif + DejaVu Sans
  + DejaVu Sans Mono, pure white paper, crisp hairline rules, zero heavy dark boxes).
- Cover page featuring the NYC rooftop pigeons engraving, title
  "The Bowery: Modern Peer-To-Peer EDR", and author "Julien Vehent".
- Roman-numeral front matter (Colophon, Table of Contents, Preface & Introduction),
  Arabic-numbered body organized into Parts I-V and Chapters 1-19 with proper
  part dividers, chapter opening pages, running headers, repeating table headers,
  and a two-column alphabetical back-of-the-book Index with exact page numbers.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple


BOOK_TITLE_MAIN = "The Bowery"
BOOK_TITLE_SUB = "Modern Peer-To-Peer EDR"
BOOK_FULL_TITLE = "The Bowery: Modern Peer-To-Peer EDR"
BOOK_TAGLINE = (
    "Neighborhood-Corroborated Detection, Split-Key Deception & "
    "Post-Quantum Telemetry for Linux Fleets"
)
BOOK_AUTHOR = "Julien Vehent"
ONLINE_URL = "https://jvehent.github.io/the_bowery/"
PDF_URL = "https://jvehent.github.io/the_bowery/the-bowery-manual.pdf"
REPO_URL = "https://github.com/jvehent/the_bowery"


# Curated back-of-the-book index patterns:
# (compiled_regex, main_entry, optional_subentry)
RAW_INDEX_TERMS: List[Tuple[str, str, str]] = [
    # Cryptography & Identity
    (r"\bML-DSA-65\b", "ML-DSA-65 (FIPS 204)", ""),
    (r"\bFIPS 204\b", "ML-DSA-65 (FIPS 204)", "FIPS 204 specification"),
    (r"\bML-KEM-768\b", "ML-KEM-768 (FIPS 203)", ""),
    (r"\bimplicit rejection\b", "ML-KEM-768 (FIPS 203)", "implicit rejection"),
    (r"\bharvest-now\b", "Post-quantum cryptography", "harvest-now, decrypt-later"),
    (r"\bSealedBox\b", "SealedBox envelope", ""),
    (r"\bChaCha20-Poly1305\b", "ChaCha20-Poly1305 AEAD", ""),
    (r"\bHKDF-SHA256\b", "HKDF-SHA256 key derivation", ""),
    (r"\bforward ratchet\b|\bratchet\b", "Forward integrity ratchet", ""),
    (r"\bBellare.Yee\b", "Forward integrity ratchet", "Bellare–Yee model"),
    (r"\bAuditRecord\b", "Audit log", "hash-chained AuditRecord v3"),
    (r"\bOperatorAuthorization\b", "OperatorAuthorization", ""),
    (r"\bMembershipGrant\b", "MembershipGrant admission ticket", ""),
    (r"\bPinnedCertVerifier\b|\bSPKI\b", "mTLS raw SPKI pinning", ""),
    (r"1\.3\.6\.1\.4\.1\.59999\.1\.1", "X.509 Zero-RTT capability OID", ""),

    # Mesh, Gossip, Whisper & Edge Diode
    (r"\bchitchat\b|\bScuttlebutt\b", "Gossip mesh (Scuttlebutt / chitchat)", ""),
    (r"\bPhi-accrual\b|\bphi-accrual\b", "Phi-accrual failure detection", ""),
    (r"\bBWG2\b", "BWG2 sub-MTU UDP framing", ""),
    (r"\bAchlioptas\b", "Achlioptas random projection", ""),
    (r"\bRoleVector\b", "RoleVector workload clustering", ""),
    (r"\bKnownNeighbors\b", "KnownNeighbors trust store", ""),
    (r"\bRevocationStore\b", "RevocationStore", ""),
    (r"\bTOFU\b", "Enrollment policies", "Trust-On-First-Use (TOFU)"),
    (r"enrollment\s*=\s*\"grant\"|--role mesh|--role edge", "Enrollment policies", "operator-signed grants"),
    (r"\bBloomAdvert\b|\bKirsch.Mitzenmacher\b", "Bloom filters (Kirsch–Mitzenmacher)", ""),
    (r"\bTier-1\b", "Privacy fingerprints", "Tier-1 (64-bit truncated)"),
    (r"\bTier-2\b", "Privacy fingerprints", "Tier-2 (SHA-256)"),
    (r"\bCoverageBar\b", "CoverageBar maturity gate", ""),
    (r"\bFamiliar\b", "Whisper Q&A protocol", "Familiar package verdict"),
    (r"\bHabitual\b", "Whisper Q&A protocol", "Habitual maintenance damping"),
    (r"\bSETTLE\b", "SETTLE WAL-commit guard", ""),
    (r"\bnet\.inbound_connect\b", "Corroboration rounds", "net.inbound_connect"),
    (r"\bfile\.access\b", "Corroboration rounds", "file.access"),
    (r"\bbowery-dropbox\b", "bowery-dropbox DMZ relay", ""),
    (r"\bEdge Diode\b|\[edge\]", "Edge Diode architecture", "[edge] sender mode"),
    (r"\[bridge\]", "Edge Diode architecture", "[bridge] internal drainer"),
    (r"initial_max_streams", "QUIC transport (RFC 9000)", "zero-stream-credit data diode"),
    (r"\bOSC 52\b|\bRLO\b|U\+202E|\bECMA-48\b", "Terminal & Unicode sanitization", ""),

    # Kernel eBPF, Sensors & Detection
    (r"\beBPF\b", "eBPF sensors", ""),
    (r"\bBPF-LSM\b|\bKRSI\b", "eBPF sensors", "BPF-LSM (KRSI) hooks"),
    (r"\bvmlinux\b|\bBTF\b", "eBPF sensors", "BPF Type Format (BTF)"),
    (r"\bPerCpuArray\b|512-byte", "eBPF sensors", "verifier & 512-byte stack cap"),
    (r"\bNET_RX_SOFTIRQ\b", "NET_RX_SOFTIRQ (pid = 0)", ""),
    (r"\bprobe\.sensor_blind\b", "Self-attestation", "probe.sensor_blind"),
    (r"\bevade\.event_log_rollback\b|\bLogWitness\b", "LogWitness rollback detection", ""),
    (r"\bevents\.db\b", "SQLite databases", "events.db (WAL event log)"),
    (r"\bbaseline\.db\b", "SQLite databases", "baseline.db"),
    (r"\balerts\.db\b", "SQLite databases", "alerts.db (operator archive)"),
    (r"\bdpkg\b", "Package provenance (dpkg)", ""),
    (r"\bprctl\b|PR_SET_NAME", "Process lineage", "prctl(PR_SET_NAME) spoofing"),
    (r"\bpkexec\b|\bprevious_exe\b", "Process lineage", "pkexec in-place re-exec"),
    (r"\bsudo\b", "Process lineage", "sudo fork-worker tree"),
    (r"\bcron\b.*fork|\bruid\b|\beuid\b", "Process lineage", "cron PAM fork & ruid/euid"),
    (r"\bMITRE ATT&CK\b", "MITRE ATT&CK coverage", ""),

    # Honeytokens & Multi-Encoding DLP
    (r"\bhoneytokens?\b|\bHoneytokens?\b", "Honeytokens", ""),
    (r"\bHoneychecker\b|\bJuels.Rivest\b", "Honeytokens", "Juels–Rivest Honeychecker"),
    (r"\bOrgMasterSeed\b", "Honeytokens", "OrgMasterSeed (offline)"),
    (r"\bHostSeed\b", "Honeytokens", "HostSeed (per-host)"),
    (r"\brejection sampling\b|\bmodulo bias\b", "Honeytokens", "modulo bias & rejection sampling"),
    (r"\b3-Phase Base64\b|\b3-phase Base64\b|offset mod 3", "Multi-encoding DLP", "3-phase Base64 alignment"),
    (r"\bAhoCorasick\b|\bAho-Corasick\b", "Multi-encoding DLP", "Aho-Corasick O(1) DFA"),
    (r"\bpoison-and-kill\b|\bpoison-and-alert\b|\bReAct\b", "Honeytokens", "ReAct LLM transcript poisoning"),
    (r"\bcanary_listen_addr\b", "Honeytokens", "loopback TCP canary listener"),

    # Embedded LLM & YARA
    (r"\bQwen3\b|\bqwq\b", "Embedded LLM triage", "Qwen3-0.6B reasoning model"),
    (r"\bGemma 4\b|\bgemma-4\b", "Embedded LLM triage", "Gemma 4 SQL copilot"),
    (r"<think>|\bprefill", "Embedded LLM triage", "assistant-turn <think> prefilling"),
    (r"40%|\bdamping floor\b", "Embedded LLM triage", "40% prompt-injection damping floor"),
    (r"\bmodel_explanation\b", "Embedded LLM triage", "model_explanation isolation"),
    (r"\blibyara\b", "YARA fleet scanning", "libyara bytecode VM"),
    (r"\byara-x\b|\bCranelift\b", "YARA fleet scanning", "yara-x JIT vs. W^X"),
    (r"\bW\^X\b|\bMemoryDenyWriteExecute\b", "W^X (MemoryDenyWriteExecute)", ""),

    # Active Response & CRDT Silencing
    (r"\bdry-run\b|\bwould_execute\b", "Active response", "dry-run (would_execute) soak mode"),
    (r"\bDEFAULT_BLOCK_EXEC_DENY_LIST\b|self-lockout", "Active response", "self-lockout deny-list"),
    (r"\bpidfd_open\b|\bpidfd_send_signal\b|\bpidfd\b", "pidfd task pinning (TOCTOU defense)", ""),
    (r"\bPF_KTHREAD\b", "pidfd task pinning (TOCTOU defense)", "PF_KTHREAD verification"),
    (r"\bAlertSilence\b|\bSilenceSet\b|\bSilenceSpec\b", "Alert silencing (CRDT)", ""),
    (r"\bunsilence\b", "Alert silencing (CRDT)", "CRDT unsilence (weight = 1.0)"),
    (r"constrains\(\)|specificity", "Alert silencing (CRDT)", "specificity lattice"),

    # SQL Surface, CLI & Consoles
    (r"\bVDBE\b", "SQLite VDBE sandbox", ""),
    (r"\bset_authorizer\b|\bsqlite3_set_authorizer\b", "SQLite VDBE sandbox", "compile-time set_authorizer"),
    (r"\bprogress_handler\b|\bsqlite3_progress_handler\b", "SQLite VDBE sandbox", "cooperative progress_handler"),
    (r"\bexpose_cmdline\b", "SQLite VDBE sandbox", "processes.cmdline redaction"),
    (r"\bbowery hunts\b", "Curated hunts (bowery hunts)", ""),
    (r"\bagent-blind\b", "Curated hunts (bowery hunts)", "agent-blind sensor check"),
    (r"\bbowery-console\b", "bowery-console (ratatui TUI)", ""),
    (r"\bbowery-web\b", "bowery-web (browser console)", ""),
    (r"\bbowery notify\b", "bowery notify (email digests)", ""),
    (r"\bVirusTotal\b", "VirusTotal fail-open lookup", ""),

    # Key SQL Tables
    (r"\bbowery_events\b", "SQL tables", "bowery_events"),
    (r"\bbowery_edge_events\b", "SQL tables", "bowery_edge_events"),
    (r"\bbowery_alerts\b", "SQL tables", "bowery_alerts"),
    (r"\bbowery_honeytokens\b", "SQL tables", "bowery_honeytokens"),
    (r"\bbowery_baseline_binaries\b", "SQL tables", "bowery_baseline_binaries"),
    (r"\bbowery_net_destinations\b", "SQL tables", "bowery_net_destinations"),
    (r"\bbowery_probe_status\b", "SQL tables", "bowery_probe_status"),
    (r"\bbowery_corroboration_status\b", "SQL tables", "bowery_corroboration_status"),
    (r"\bbowery_mesh_peers\b", "SQL tables", "bowery_mesh_peers"),
    (r"\bbowery_silences\b", "SQL tables", "bowery_silences"),
    (r"\bbowery_audit\b", "SQL tables", "bowery_audit"),
    (r"\blistening_ports\b", "SQL tables", "listening_ports"),
    (r"\bprocess_open_sockets\b", "SQL tables", "process_open_sockets"),

    # Key CLI commands
    (r"\bbowery exec sql\b", "CLI commands", "bowery exec sql"),
    (r"\bbowery exec yara\b", "CLI commands", "bowery exec yara"),
    (r"\bbowery trust grant\b", "CLI commands", "bowery trust grant"),
    (r"\bbowery trust revoke\b", "CLI commands", "bowery trust revoke"),
    (r"\bbowery alerts silence\b", "CLI commands", "bowery alerts silence"),
    (r"\bbowery audit verify\b", "CLI commands", "bowery audit verify"),
    (r"\bbowery honeytoken\b", "CLI commands", "bowery honeytoken"),
    (r"\bbowery model\b", "CLI commands", "bowery model"),
]

INDEX_PATTERNS: List[Tuple[re.Pattern[str], str, str]] = [
    (re.compile(pat), main, sub) for pat, main, sub in RAW_INDEX_TERMS
]


@dataclass
class ChapterEntry:
    title: str
    rel_path: str
    chapter_num: Optional[int]  # None for front-matter Preface


@dataclass
class PartEntry:
    part_roman: str
    part_title: str
    chapters: List[ChapterEntry] = field(default_factory=list)


def parse_summary(summary_path: Path) -> Tuple[List[ChapterEntry], List[PartEntry]]:
    """Parse `manual/src/SUMMARY.md` into front-matter chapters and Parts I-V."""
    front_matter: List[ChapterEntry] = []
    parts: List[PartEntry] = []
    current_part: Optional[PartEntry] = None
    chap_counter = 0

    link_re = re.compile(r"^(?:-\s+)?\[([^\]]+)\]\(([^)]+)\)\s*$")
    part_re = re.compile(r"^#\s+Part\s+([IVX]+)\s+[—–-]\s+(.+?)\s*$")

    for raw in summary_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line == "---" or line == "# Summary":
            continue
        pm = part_re.match(line)
        if pm:
            current_part = PartEntry(part_roman=pm.group(1), part_title=pm.group(2))
            parts.append(current_part)
            continue
        lm = link_re.match(line)
        if lm:
            title_raw, rel_path = lm.group(1), lm.group(2)
            # Strip inline backticks from SUMMARY title display if needed later
            if current_part is None:
                front_matter.append(
                    ChapterEntry(title=title_raw, rel_path=rel_path, chapter_num=None)
                )
            else:
                chap_counter += 1
                current_part.chapters.append(
                    ChapterEntry(
                        title=title_raw, rel_path=rel_path, chapter_num=chap_counter
                    )
                )

    return front_matter, parts


def slugify_path(rel_path: str) -> str:
    s = rel_path.replace(".md", "").replace("/", "-").replace("_", "-")
    return "chap-" + re.sub(r"[^a-zA-Z0-9-]+", "-", s).strip("-").lower()


def typst_str(s: str) -> str:
    """Format a Python string as a safe Typst double-quoted string literal."""
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def escape_typst_prose(text: str) -> str:
    """Escape every Typst markup metacharacter inside a plain prose run."""
    out: List[str] = []
    for ch in text:
        if ch in ("\\", "#", "*", "_", "`", "$", "@", "<", ">", "[", "]", "~", "/"):
            out.append("\\" + ch)
        elif ch in ("=", "+", "-"):
            # Escape at very start or after whitespace so lines cannot become headings/lists
            if not out or out[-1] in (" ", "\n", "\t"):
                out.append("\\" + ch)
            else:
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def extract_index_tags(raw_text: str, allow_index: bool) -> str:
    """Return Typst `#idx(...)` calls for any curated terms matched in `raw_text`."""
    if not allow_index or not raw_text:
        return ""
    seen: set[Tuple[str, str]] = set()
    tags: List[str] = []
    for rx, main, sub in INDEX_PATTERNS:
        key = (main, sub)
        if key in seen:
            continue
        if rx.search(raw_text):
            seen.add(key)
            tags.append(f"#idx({typst_str(main)}, sub: {typst_str(sub)})")
    return "".join(tags)


# Inline Markdown tokenizer:
# Order matters:
# 1. Inline code: `...`
# 2. Image: ![alt](url)
# 3. Link: [label](url)
# 4. Bold+Italic: ***...***
# 5. Bold: **...**
# 6. Italic: *...* (not adjacent to space at open)
INLINE_TOKEN_RE = re.compile(
    r"(`[^`]+`)"
    r"|(!\[[^\]]*\]\([^)]+\))"
    r"|(\[(?:`[^`]+`|[^\]])+\]\([^)]+\))"
    r"|(\*\*\*(?:`[^`]+`|[^*])+\*\*\*)"
    r"|(\*\*(?:`[^`]+`|[^*])+\*\*)"
    r"|(\*(?!\s)(?:`[^`]+`|[^*])+?(?<!\s)\*)"
)


def render_inline(
    text: str,
    chapter_map: dict[str, Tuple[str, Optional[int], str]],
    current_dir: Path,
    src_root: Path,
    in_table: bool = False,
) -> str:
    """Convert inline Markdown spans into safe Typst markup."""
    parts: List[str] = []
    pos = 0
    for m in INLINE_TOKEN_RE.finditer(text):
        if m.start() > pos:
            parts.append(escape_typst_prose(text[pos : m.start()]))
        tok = m.group(0)

        if m.group(1):  # `code`
            code_txt = tok[1:-1]
            # Inside tables, unescape `\|` -> `|`
            if in_table:
                code_txt = code_txt.replace("\\|", "|")
            # Long inline code or multi-part lists should wrap naturally across lines
            if in_table or len(code_txt) > 28 or ", " in code_txt:
                parts.append(f"#icode-wrap[{escape_typst_prose(code_txt)}]")
            else:
                parts.append(f"#icode({typst_str(code_txt)})")

        elif m.group(2):  # ![alt](url)
            im = re.match(r"^!\[([^\]]*)\]\(([^)]+)\)$", tok)
            if im:
                alt, rel = im.group(1), im.group(2)
                img_path = (current_dir / rel).resolve()
                rel_to_manual = os.path.relpath(img_path, src_root.parent)
                parts.append(
                    f'#figure(image({typst_str(rel_to_manual)}, width: 92%), caption: {typst_str(alt) if alt else "none"})'
                )

        elif m.group(3):  # [label](url)
            lm = re.match(r"^\[((?:`[^`]+`|[^\]])+)\]\(([^)]+)\)$", tok)
            if lm:
                label_md, target = lm.group(1), lm.group(2).strip()
                rendered_label = render_inline(
                    label_md, chapter_map, current_dir, src_root, in_table=in_table
                )
                if target.startswith(("http://", "https://")):
                    parts.append(f"#link({typst_str(target)})[{rendered_label}]")
                else:
                    # Resolve internal .md cross-reference
                    clean_target = target.split("#")[0]
                    resolved = os.path.normpath(
                        os.path.relpath((current_dir / clean_target).resolve(), src_root)
                    )
                    if resolved in chapter_map:
                        lbl, cnum, _ = chapter_map[resolved]
                        suffix = f" (Chapter {cnum})" if cnum is not None else ""
                        parts.append(
                            f"#link(<{lbl}>)[{rendered_label}{escape_typst_prose(suffix)}]"
                        )
                    else:
                        parts.append(rendered_label)

        elif m.group(4):  # ***bold italic***
            inner = render_inline(
                tok[3:-3], chapter_map, current_dir, src_root, in_table=in_table
            )
            parts.append(f"#strong[#emph[{inner}]]")

        elif m.group(5):  # **bold**
            inner = render_inline(
                tok[2:-2], chapter_map, current_dir, src_root, in_table=in_table
            )
            parts.append(f"#strong[{inner}]")

        elif m.group(6):  # *italic*
            inner = render_inline(
                tok[1:-1], chapter_map, current_dir, src_root, in_table=in_table
            )
            parts.append(f"#emph[{inner}]")

        pos = m.end()

    if pos < len(text):
        parts.append(escape_typst_prose(text[pos:]))
    return "".join(parts)


def soft_wrap_code_line(line: str, max_cols: int = 108) -> List[str]:
    """Soft-wrap non-diagram long CLI/config lines cleanly at whitespace."""
    if len(line) <= max_cols:
        return [line]
    indent_match = re.match(r"^(\s*)", line)
    base_indent = indent_match.group(1) if indent_match else ""
    cont_prefix = base_indent + "  ↪ "
    avail_first = max_cols
    avail_cont = max(40, max_cols - len(cont_prefix))

    out: List[str] = []
    rem = line
    first = True
    while rem:
        limit = avail_first if first else avail_cont
        if len(rem) <= limit:
            out.append(rem if first else cont_prefix + rem)
            break
        # Prefer breaking at space or slash/comma before `limit`
        cut = -1
        for sep in (" ", ",", "/"):
            idx = rem.rfind(sep, 20, limit)
            if idx > cut:
                cut = idx + (0 if sep == " " else 1)
        if cut <= 20:
            cut = limit
        chunk = rem[:cut].rstrip()
        out.append(chunk if first else cont_prefix + chunk)
        rem = rem[cut:].lstrip()
        first = False
    return out


def render_code_block(lines: List[str], lang: str) -> str:
    """Render a fenced code or ASCII-diagram block without horizontal overflow."""
    box_chars = set("┌┐└┘├┤┬┴┼─│▲▼►◄")
    has_box = any(any(c in ln for c in box_chars) for ln in lines)

    processed: List[str] = []
    if not has_box:
        for ln in lines:
            processed.extend(soft_wrap_code_line(ln, max_cols=108))
    else:
        processed = list(lines)

    maxlen = max((len(ln) for ln in processed), default=1)
    # Content width inside code box is ~462pt (170mm - 18pt horizontal inset).
    # DejaVu Sans Mono advance width is ~0.602 * font_size.
    if maxlen <= 92:
        fsize = 7.7
    else:
        fsize = max(5.9, min(7.7, 458.0 / (maxlen * 0.608)))

    breakable = "true" if len(processed) > 26 else "false"
    code_text = "\n".join(processed)
    kind = "diagram" if has_box else (lang or "text")
    return (
        f"#code-panel(lang: {typst_str(kind)}, size: {fsize:.2f}pt, "
        f"breakable: {breakable}, {typst_str(code_text)})\n"
    )


def split_table_row(line: str) -> List[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    cells = re.split(r"(?<!\\)\|", s)
    return [c.strip() for c in cells]


def is_table_divider(line: str) -> bool:
    cells = split_table_row(line)
    if not cells:
        return False
    return all(bool(re.match(r"^:?-{2,}:?$", c)) for c in cells)


def render_table(
    table_lines: List[str],
    chapter_map: dict[str, Tuple[str, Optional[int], str]],
    current_dir: Path,
    src_root: Path,
    allow_index: bool,
) -> str:
    if len(table_lines) < 2:
        return ""
    header_cells = split_table_row(table_lines[0])
    ncols = len(header_cells)
    data_rows: List[List[str]] = []
    for ln in table_lines[2:]:
        row = split_table_row(ln)
        if len(row) < ncols:
            row.extend([""] * (ncols - len(row)))
        elif len(row) > ncols:
            row = row[:ncols]
        data_rows.append(row)

    # Estimate natural column weights from visual character lengths (90th-percentile-like)
    col_scores: List[float] = []
    for col_idx in range(ncols):
        lengths = [len(re.sub(r"[`*_\\]", "", header_cells[col_idx]))]
        for r in data_rows:
            lengths.append(len(re.sub(r"[`*_\\]", "", r[col_idx])))
        avg_len = sum(lengths) / max(1, len(lengths))
        max_len = max(lengths)
        score = max(8.0, min(65.0, 0.55 * avg_len + 0.45 * min(max_len, 80)))
        col_scores.append(score)

    cols_spec = "(" + ", ".join(f"{w:.1f}fr" for w in col_scores) + ")"

    out: List[str] = []
    out.append(f"#book-table(columns: {cols_spec}, header: (")
    for hc in header_cells:
        hc_clean = hc.replace("\\|", "|")
        rendered_hc = render_inline(
            hc_clean, chapter_map, current_dir, src_root, in_table=True
        )
        out.append(f"  [{rendered_hc}],")
    out.append("), rows: (")
    for r in data_rows:
        row_idx_tags = extract_index_tags(" ".join(r), allow_index=allow_index)
        for idx_c, cell in enumerate(r):
            # Preserve `\|` inside backticks until `render_inline` handles them,
            # and unescape `\|` outside backticks:
            rendered_c = render_inline(
                cell, chapter_map, current_dir, src_root, in_table=True
            )
            tag_here = row_idx_tags if idx_c == 0 else ""
            out.append(f"  [{tag_here}{rendered_c}],")
    out.append("))\n")
    return "\n".join(out)


CALLOUT_PREFIX_RE = re.compile(
    r"^\*\*(From the Field|Tip|Note|Important|Warning|Caution)\s*(?:[—–:-]\s*(.+?))?\*\*:?\s*(.*)$"
)


def parse_blocks(
    lines: List[str],
    chapter_map: dict[str, Tuple[str, Optional[int], str]],
    current_dir: Path,
    src_root: Path,
    is_front_matter: bool = False,
    allow_index: bool = True,
    in_callout: bool = False,
) -> str:
    """Parse Markdown lines into Typst markup blocks."""
    out: List[str] = []
    i = 0
    n = len(lines)

    while i < n:
        raw = lines[i]
        stripped = raw.strip()

        # 1. Blank line
        if not stripped:
            i += 1
            continue

        # 2. Horizontal rule `---`
        if stripped == "---":
            i += 1
            continue

        # 3. Standalone cover image or web-only PDF banner in `introduction.md`
        if is_front_matter and (
            (stripped.startswith("![") and "pigeons-rooftop" in stripped)
            or "the-bowery-manual.pdf" in stripped
        ):
            i += 1
            continue

        # 4. Fenced code block
        if raw.lstrip().startswith("```"):
            fence_indent = len(raw) - len(raw.lstrip())
            lang = raw.lstrip()[3:].strip()
            i += 1
            code_lines: List[str] = []
            while i < n and not lines[i].lstrip().startswith("```"):
                cl = lines[i]
                if fence_indent > 0 and cl.startswith(" " * fence_indent):
                    cl = cl[fence_indent:]
                code_lines.append(cl)
                i += 1
            if i < n:
                i += 1  # consume closing ```
            out.append(render_code_block(code_lines, lang))
            continue

        # 5. ATX Headings (`#`, `##`, `###`, `####`)
        hm = re.match(r"^(#{1,4})\s+(.+?)\s*$", stripped)
        if hm:
            hashes, htext = hm.group(1), hm.group(2)
            lvl = len(hashes)
            i += 1
            # Top-level `#` chapter heading is emitted by the chapter wrapper
            if lvl == 1:
                continue

            idx_tags = extract_index_tags(htext, allow_index=allow_index)

            # Check if this heading opens a `Concept Explainer:` section!
            ce_match = re.match(r"^Concept Explainer:\s*(.+)$", htext)
            if ce_match and not in_callout:
                ce_title_md = ce_match.group(1)
                ce_title = render_inline(
                    ce_title_md, chapter_map, current_dir, src_root
                )
                # Collect body lines belonging to this Concept Explainer until
                # next heading of `<= lvl` or `---` section separator (outside fences)
                ce_lines: List[str] = []
                in_f = False
                while i < n:
                    peek = lines[i]
                    pstrip = peek.strip()
                    if peek.lstrip().startswith("```"):
                        in_f = not in_f
                        ce_lines.append(peek)
                        i += 1
                        continue
                    if not in_f:
                        if pstrip == "---":
                            break
                        nhm = re.match(r"^(#{1,4})\s+", pstrip)
                        if nhm and len(nhm.group(1)) <= lvl:
                            break
                    ce_lines.append(peek)
                    i += 1

                ce_body = parse_blocks(
                    ce_lines,
                    chapter_map,
                    current_dir,
                    src_root,
                    is_front_matter=is_front_matter,
                    allow_index=allow_index,
                    in_callout=False,
                )
                out.append(
                    f"#concept-explainer(title: [{idx_tags}{ce_title}])[\n{ce_body}\n]\n"
                )
                continue

            rendered_h = render_inline(htext, chapter_map, current_dir, src_root)
            # In Typst: level 1 = Chapter, level 2 = `##`, level 3 = `###`, level 4 = `####`
            eq = "=" * lvl
            outlined = "true" if (lvl == 2 and not in_callout) else "false"
            out.append(
                f"#heading(level: {lvl}, outlined: {outlined})[{rendered_h}]{idx_tags}\n"
            )
            continue

        # 6. Markdown Table (`| ... |` followed by `|---|---|`)
        if (
            stripped.startswith("|")
            and i + 1 < n
            and lines[i + 1].strip().startswith("|")
            and is_table_divider(lines[i + 1])
        ):
            tbl_lines: List[str] = [lines[i], lines[i + 1]]
            i += 2
            while i < n and lines[i].strip().startswith("|"):
                tbl_lines.append(lines[i])
                i += 1
            out.append(
                render_table(
                    tbl_lines,
                    chapter_map,
                    current_dir,
                    src_root,
                    allow_index=allow_index,
                )
            )
            continue

        # 7. Blockquote / Callout (`> ...`)
        if stripped.startswith(">"):
            bq_lines: List[str] = []
            while i < n and lines[i].strip().startswith(">"):
                s = lines[i].strip()
                if s == ">":
                    bq_lines.append("")
                elif s.startswith("> "):
                    bq_lines.append(s[2:])
                else:
                    bq_lines.append(s[1:])
                i += 1

            # Check if first line carries an O'Reilly callout header
            kind = "NOTE"
            title_typst = ""
            if bq_lines:
                cm = CALLOUT_PREFIX_RE.match(bq_lines[0].strip())
                if cm:
                    raw_kind = cm.group(1)
                    raw_sub = (cm.group(2) or "").rstrip(":").strip()
                    remainder = (cm.group(3) or "").strip()
                    kind = (
                        "FROM THE FIELD"
                        if raw_kind == "From the Field"
                        else raw_kind.upper()
                    )
                    if raw_sub:
                        title_typst = render_inline(
                            raw_sub, chapter_map, current_dir, src_root
                        )
                    if remainder:
                        bq_lines[0] = remainder
                    else:
                        bq_lines = bq_lines[1:]

            inner = parse_blocks(
                bq_lines,
                chapter_map,
                current_dir,
                src_root,
                is_front_matter=is_front_matter,
                allow_index=allow_index,
                in_callout=True,
            )
            out.append(
                f"#callout-box(kind: {typst_str(kind)}, title: [{title_typst}])[\n{inner}\n]\n"
            )
            continue

        # 8. Unordered or Ordered List (`- `, `* `, `1. `)
        ul_m = re.match(r"^(\s*)([-*])\s+(.*)$", raw)
        ol_m = re.match(r"^(\s*)(\d+)\.\s+(.*)$", raw)
        if ul_m or ol_m:
            is_ordered = ol_m is not None
            base_indent = len((ol_m or ul_m).group(1))
            items: List[List[str]] = []

            while i < n:
                cur = lines[i]
                if not cur.strip():
                    # Look ahead: does the list continue or have an indented block after blank line?
                    j = i + 1
                    while j < n and not lines[j].strip():
                        j += 1
                    if j >= n:
                        break
                    nxt = lines[j]
                    nxt_indent = len(nxt) - len(nxt.lstrip())
                    nxt_ul = re.match(r"^(\s*)([-*])\s+", nxt)
                    nxt_ol = re.match(r"^(\s*)(\d+)\.\s+", nxt)
                    same_kind_item = (
                        (is_ordered and nxt_ol and len(nxt_ol.group(1)) == base_indent)
                        or (not is_ordered and nxt_ul and len(nxt_ul.group(1)) == base_indent)
                    )
                    if same_kind_item or (items and nxt_indent >= base_indent + 2):
                        if items:
                            items[-1].append("")
                        i += 1
                        continue
                    break

                m_item = (
                    re.match(r"^(\s*)(\d+)\.\s+(.*)$", cur)
                    if is_ordered
                    else re.match(r"^(\s*)([-*])\s+(.*)$", cur)
                )
                cur_indent = len(cur) - len(cur.lstrip())
                if m_item and len(m_item.group(1)) == base_indent:
                    items.append([m_item.group(3)])
                    i += 1
                elif items and cur_indent >= base_indent + 2:
                    strip_n = min(cur_indent, base_indent + 3)
                    items[-1].append(cur[strip_n:])
                    i += 1
                else:
                    break

            fn_name = "enum" if is_ordered else "list"
            out.append(f"#{fn_name}(")
            if is_ordered:
                out.append("  tight: false, spacing: 0.65em,")
            else:
                out.append("  tight: false, spacing: 0.55em,")
            for item_lines in items:
                # Single-line simple item vs multi-block item
                has_subblocks = len(item_lines) > 1 and any(
                    not l.strip()
                    or l.lstrip().startswith(("```", "- ", "* ", "|", ">"))
                    or bool(re.match(r"^\s*\d+\.\s+", l))
                    for l in item_lines[1:]
                )
                if not has_subblocks:
                    joined = " ".join(l.strip() for l in item_lines if l.strip())
                    idx_tags = extract_index_tags(joined, allow_index=allow_index)
                    rendered = render_inline(
                        joined, chapter_map, current_dir, src_root
                    )
                    out.append(f"  [{idx_tags}{rendered}],")
                else:
                    rendered_sub = parse_blocks(
                        item_lines,
                        chapter_map,
                        current_dir,
                        src_root,
                        is_front_matter=is_front_matter,
                        allow_index=allow_index,
                        in_callout=in_callout,
                    )
                    out.append(f"  [\n{rendered_sub}\n  ],")
            out.append(")\n")
            continue

        # 9. Standard Paragraph (collect consecutive non-special lines)
        para_lines: List[str] = []
        while i < n:
            cur = lines[i]
            cs = cur.strip()
            if (
                not cs
                or cs == "---"
                or cur.lstrip().startswith("```")
                or cs.startswith(("#", ">", "|"))
                or bool(re.match(r"^\s*[-*]\s+", cur))
                or bool(re.match(r"^\s*\d+\.\s+", cur))
            ):
                break
            para_lines.append(cs)
            i += 1

        para_raw = " ".join(para_lines)
        idx_tags = extract_index_tags(para_raw, allow_index=allow_index)
        rendered_p = render_inline(para_raw, chapter_map, current_dir, src_root)
        out.append(f"{idx_tags}{rendered_p}\n\n")

    return "\n".join(out)


def extract_clean_h1(md_text: str, fallback: str) -> str:
    """Extract the chapter's display title without redundant 'Chapter N:' prefix."""
    for ln in md_text.splitlines():
        m = re.match(r"^#\s+(.+?)\s*$", ln.strip())
        if m:
            h1 = m.group(1)
            h1 = re.sub(r"^Chapter\s+\d+\s*:\s*", "", h1)
            h1 = re.sub(r"^Preface\s*&\s*Introduction\s*:\s*", "Preface: ", h1)
            return h1
    return fallback


TYPST_PREAMBLE = r"""
// ============================================================================
// The Bowery — Print Book Typesetting Preamble (Universal US Letter / A4)
// ============================================================================
//
// Paper dimensions: 210mm x 279.4mm (PA4 — exact width of European A4 and
// exact height of US Letter). Printing at 100% "Actual Size" clips zero ink on
// EITHER US Letter (215.9 x 279.4 mm) OR European A4 (210.0 x 297.0 mm).

#set document(
  title: "The Bowery: Modern Peer-To-Peer EDR",
  author: "Julien Vehent",
  keywords: ("EDR", "Linux", "eBPF", "Post-Quantum Cryptography", "Mesh", "Honeytokens"),
)

#let set-running(label-str) = [#metadata(label-str) <running-title>]
#let suppress-header() = [#metadata(true) <no-running-header>]
#let in-body-matter = state("in-body-matter", false)

#set page(
  width: 210mm,
  height: 279.4mm,
  margin: (top: 22mm, bottom: 21mm, left: 20mm, right: 20mm),
  header: context {
    let pnum = here().page()
    let is-opener = query(<no-running-header>).any(el => el.location().page() == pnum)
    let on-page = query(<running-title>).filter(el => el.location().page() <= pnum)
    let chap = if on-page.len() > 0 { on-page.last().value } else { "" }
    if not is-opener and chap != "" {
      set text(font: "DejaVu Sans", size: 7.5pt, fill: luma(95), tracking: 0.2pt)
      if calc.even(pnum) {
        grid(
          columns: (1fr, auto),
          align(left)[#emph[The Bowery: Modern Peer-To-Peer EDR]],
          align(right)[#chap],
        )
      } else {
        grid(
          columns: (auto, 1fr),
          align(left)[#chap],
          align(right)[#emph[Julien Vehent]],
        )
      }
      v(-4pt)
      line(length: 100%, stroke: 0.4pt + luma(185))
    }
  },
  footer: context {
    let pnum = here().page()
    let on-page = query(<running-title>).filter(el => el.location().page() <= pnum)
    let chap = if on-page.len() > 0 { on-page.last().value } else { "" }
    if chap != "" {
      set text(font: "DejaVu Sans", size: 8pt, fill: luma(70))
      v(2pt)
      line(length: 100%, stroke: 0.35pt + luma(200))
      v(3pt)
      let disp = counter(page).display()
      if calc.even(pnum) {
        grid(
          columns: (auto, 1fr),
          align(left)[#strong[#disp]],
          align(right)[#text(size: 7pt, fill: luma(120))[jvehent.github.io/the_bowery]],
        )
      } else {
        grid(
          columns: (1fr, auto),
          align(left)[#text(size: 7pt, fill: luma(120))[The Bowery Technical Manual]],
          align(right)[#strong[#disp]],
        )
      }
    }
  },
)

#set text(
  font: "Libertinus Serif",
  size: 10pt,
  fill: luma(18),
  lang: "en",
  hyphenate: true,
)

#set par(
  justify: true,
  leading: 0.66em,
  spacing: 1.08em,
  first-line-indent: 0pt,
)

#set heading(numbering: none)

#show heading.where(level: 2): it => {
  v(1.35em, weak: true)
  block(sticky: true)[
    #text(font: "Libertinus Serif", size: 14pt, weight: "bold", fill: luma(10))[#it.body]
    #v(-5pt)
    #line(length: 100%, stroke: 0.45pt + luma(175))
  ]
  v(0.55em, weak: true)
}

#show heading.where(level: 3): it => {
  v(1.05em, weak: true)
  block(sticky: true)[
    #text(font: "DejaVu Sans", size: 10.2pt, weight: "bold", fill: luma(25))[#it.body]
  ]
  v(0.4em, weak: true)
}

#show heading.where(level: 4): it => {
  v(0.85em, weak: true)
  block(sticky: true)[
    #text(font: "Libertinus Serif", size: 10.5pt, weight: "bold", style: "italic", fill: luma(25))[#it.body]
  ]
  v(0.35em, weak: true)
}

#show link: it => underline(stroke: 0.4pt + luma(130), offset: 1.5pt, it)

// Inline code helpers (printer-friendly high-contrast monochrome; proportional `em` sizing scales cleanly inside headings!)
#let icode(s) = box(
  fill: luma(245),
  stroke: 0.35pt + luma(208),
  inset: (x: 0.26em, y: 0pt),
  outset: (y: 0.14em),
  radius: 0.16em,
  text(font: "DejaVu Sans Mono", size: 0.83em, fill: luma(15), raw(s)),
)

#let icode-wrap(body) = text(
  font: "DejaVu Sans Mono",
  size: 0.83em,
  fill: luma(20),
  hyphenate: false,
  body,
)

// Fenced code & ASCII architecture diagram panel
#let code-panel(lang: "text", size: 7.5pt, breakable: false, content) = {
  v(0.45em, weak: true)
  block(
    width: 100%,
    breakable: breakable,
    fill: luma(250),
    stroke: (left: 1.8pt + luma(70), top: 0.4pt + luma(205), right: 0.4pt + luma(205), bottom: 0.4pt + luma(205)),
    radius: (right: 2pt),
    inset: (x: 8pt, y: 6.5pt),
  )[
    #set par(justify: false, leading: 0.48em)
    #set text(font: "DejaVu Sans Mono", size: size, fill: luma(12), hyphenate: false)
    #raw(block: true, content)
  ]
  v(0.55em, weak: true)
}

// O'Reilly-style callout box ("FROM THE FIELD", "TIP", "NOTE", "WARNING")
#let callout-box(kind: "NOTE", title: [], body) = {
  v(0.65em, weak: true)
  block(
    width: 100%,
    breakable: true,
    fill: luma(248),
    stroke: (left: 2.4pt + luma(30), rest: 0.4pt + luma(200)),
    inset: (left: 10pt, right: 10pt, top: 8pt, bottom: 8pt),
  )[
    #block(sticky: true)[
      #text(font: "DejaVu Sans", size: 7.5pt, weight: "bold", tracking: 0.9pt, fill: luma(35))[#kind]
      #if title != [] [
        #h(5pt)
        #text(font: "Libertinus Serif", size: 9.8pt, weight: "bold", fill: luma(15))[— #title]
      ]
    ]
    #v(0.3em, weak: true)
    #set text(size: 9.4pt, fill: luma(22))
    #body
  ]
  v(0.7em, weak: true)
}

// O'Reilly "Concept Explainer" technical sidebar
#let concept-explainer(title: [], body) = {
  v(0.95em, weak: true)
  block(
    width: 100%,
    breakable: true,
    stroke: (left: 1.4pt + luma(55)),
    inset: (left: 10pt, right: 2pt, top: 2pt, bottom: 4pt),
  )[
    #block(
      width: 100%,
      sticky: true,
      fill: luma(242),
      stroke: (top: 0.9pt + luma(35), bottom: 0.5pt + luma(150)),
      inset: (x: 8pt, y: 5.5pt),
    )[
      #text(font: "DejaVu Sans", size: 7.1pt, weight: "bold", tracking: 1.1pt, fill: luma(50))[CONCEPT EXPLAINER]
      #linebreak()
      #v(-2pt)
      #text(font: "Libertinus Serif", size: 11.2pt, weight: "bold", fill: luma(10))[#title]
    ]
    #v(0.45em, weak: true)
    #set text(size: 9.6pt)
    #body
  ]
  v(0.95em, weak: true)
}

// Booktabs-style repeating-header table
#let book-table(columns: (), header: (), rows: ()) = {
  v(0.55em, weak: true)
  set text(size: 8.6pt)
  set par(justify: false, leading: 0.52em)
  table(
    columns: columns,
    align: left + top,
    inset: (x: 5.5pt, y: 4.8pt),
    stroke: (x, y) => (
      top: if y == 0 { 1.0pt + luma(30) } else if y == 1 { 0.65pt + luma(55) } else { 0.3pt + luma(210) },
      bottom: 0.8pt + luma(40),
      left: none,
      right: none,
    ),
    fill: (x, y) => if y == 0 { luma(244) } else { none },
    table.header(
      ..header.map(h => text(font: "DejaVu Sans", size: 8.0pt, weight: "bold", fill: luma(15), h))
    ),
    ..rows,
  )
  v(0.65em, weak: true)
}

// Dedicated Part Divider Page (Parts I–V)
#let part-page(roman: "I", title: [], chapters-summary: (), reset-counter: false) = {
  pagebreak(weak: false)
  if reset-counter {
    counter(page).update(1)
  }
  suppress-header()
  set-running("")
  // Include Part divider inside the Table of Contents & PDF Bookmarks!
  place(hide(heading(level: 1, outlined: true)[Part #roman — #title]))
  v(24mm)
  align(right)[
    #text(font: "DejaVu Sans", size: 10pt, weight: "bold", tracking: 2.5pt, fill: luma(85))[PART #roman]
    #v(4pt)
    #line(length: 100%, stroke: 1.8pt + luma(20))
    #v(8pt)
    #text(font: "Libertinus Serif", size: 24pt, weight: "bold", fill: luma(10))[#title]
  ]
  v(18mm)
  if chapters-summary.len() > 0 {
    block(
      width: 86%,
      inset: (left: 12pt, y: 6pt),
      stroke: (left: 1.2pt + luma(150)),
    )[
      #text(font: "DejaVu Sans", size: 7.8pt, weight: "bold", tracking: 1pt, fill: luma(80))[IN THIS PART]
      #v(6pt)
      #for item in chapters-summary [
        #set par(justify: false, spacing: 0.55em)
        #text(size: 10pt, fill: luma(30))[#item]
        #linebreak()
      ]
    ]
  }
}

// Dedicated Chapter Opening Page
#let start-chapter(num: none, title: [], toc-title: [], running: "", lbl: "") = {
  pagebreak(weak: false)
  suppress-header()
  set-running(running)
  v(8mm)
  if num != none {
    align(right)[
      #text(font: "DejaVu Sans", size: 9pt, weight: "bold", tracking: 2.0pt, fill: luma(85))[CHAPTER #num]
    ]
    v(-2pt)
  } else {
    align(right)[
      #text(font: "DejaVu Sans", size: 9pt, weight: "bold", tracking: 2.0pt, fill: luma(85))[PREFACE]
    ]
    v(-2pt)
  }
  line(length: 100%, stroke: 1.4pt + luma(20))
  v(6pt)
  // Hidden level-1 heading feeds TOC & PDF outline cleanly as "Chapter N: Title"
  // while visible title displays without duplicating "Chapter N:" below "CHAPTER N"!
  place(hide([#heading(level: 1, outlined: true)[#toc-title] #label(lbl)]))
  block[
    #set par(justify: false, leading: 0.35em)
    #text(font: "Libertinus Serif", size: 21pt, weight: "bold", fill: luma(10))[#title]
  ]
  v(6mm)
}

// Back-of-the-Book Index Marker & Two-Column Index Compiler
#let idx(main, sub: "") = [
  #metadata((main: main, sub: sub)) <idx-entry>
]

#let format-page-runs(pages) = {
  // Collapse sorted unique tuples `(disp_num, phys_page)` into compact runs `12–14`
  if pages.len() == 0 { return [] }
  let groups = ()
  let cur = (pages.at(0),)
  let idx-i = 1
  while idx-i < pages.len() {
    let prev = cur.last()
    let nxt = pages.at(idx-i)
    if nxt.at(0) == prev.at(0) + 1 {
      cur.push(nxt)
    } else {
      groups.push(cur)
      cur = (nxt,)
    }
    idx-i += 1
  }
  groups.push(cur)

  let pieces = ()
  for g in groups {
    let first = g.at(0)
    let last = g.last()
    if g.len() == 1 {
      pieces.push(link((page: first.at(1), x: 0pt, y: 0pt))[#str(first.at(0))])
    } else if g.len() == 2 {
      pieces.push([#link((page: first.at(1), x: 0pt, y: 0pt))[#str(first.at(0))], #link((page: last.at(1), x: 0pt, y: 0pt))[#str(last.at(0))]])
    } else {
      pieces.push([#link((page: first.at(1), x: 0pt, y: 0pt))[#str(first.at(0))]–#link((page: last.at(1), x: 0pt, y: 0pt))[#str(last.at(0))]])
    }
  }
  pieces.join([, ])
}

#let make-index() = {
  pagebreak(weak: false)
  suppress-header()
  set-running("Index")
  v(8mm)
  align(right)[
    #text(font: "DejaVu Sans", size: 9pt, weight: "bold", tracking: 2.0pt, fill: luma(85))[BACK MATTER]
  ]
  v(-2pt)
  line(length: 100%, stroke: 1.4pt + luma(20))
  v(6pt)
  place(hide(heading(level: 1, outlined: true)[Index]))
  block[
    #set par(justify: false)
    #text(font: "Libertinus Serif", size: 21pt, weight: "bold", fill: luma(10))[Index]
  ]
  v(3mm)
  text(size: 9pt, style: "italic", fill: luma(75))[
    Page numbers refer to the Arabic-numbered body chapters (Chapters 1–19). Click any page number in digital viewers to jump directly to that occurrence.
  ]
  v(5mm)

  context {
    let items = query(<idx-entry>)
    let tree = (:)
    for el in items {
      let loc = el.location()
      // Index covers body matter (Arabic pages >= 1)
      if in-body-matter.at(loc) {
        let disp-page = counter(page).at(loc).at(0)
        let phys-page = loc.page()
        let val = el.value
        let m = val.main
        let s = val.sub
        let entry = tree.at(m, default: (direct: (), subs: (:)))
        if s == "" {
          entry.direct.push((disp-page, phys-page))
        } else {
          let sp = entry.subs.at(s, default: ())
          sp.push((disp-page, phys-page))
          entry.subs.insert(s, sp)
        }
        tree.insert(m, entry)
      }
    }

    // Deduplicate page lists per entry
    let dedup(arr) = {
      let seen = (:)
      let res = ()
      for pair in arr {
        let k = str(pair.at(0))
        if not (k in seen) {
          seen.insert(k, true)
          res.push(pair)
        }
      }
      res.sorted(key: p => p.at(0))
    }

    let main-keys = tree.keys().sorted(key: k => lower(k))
    columns(2, gutter: 18pt)[
      #show underline: it => it.body
      #set par(justify: false, leading: 0.48em, spacing: 0.42em)
      #set text(size: 8.6pt)
      #let current-letter = ""
      #for mk in main-keys {
        let first-ch = upper(mk.clusters().at(0))
        let bucket = if first-ch >= "A" and first-ch <= "Z" { first-ch } else { "0–9 & Symbols" }
        if bucket != current-letter {
          current-letter = bucket
          v(0.75em, weak: true)
          block(sticky: true)[
            #text(font: "DejaVu Sans", size: 10.5pt, weight: "bold", fill: luma(15))[#current-letter]
            #v(-4pt)
            #line(length: 100%, stroke: 0.5pt + luma(160))
          ]
          v(0.35em, weak: true)
        }
        let node = tree.at(mk)
        let dpages = dedup(node.direct)
        let sub-keys = node.subs.keys().sorted(key: k => lower(k))
        block(breakable: sub-keys.len() > 4)[
          #par(hanging-indent: 10pt)[
            #strong[#mk]#if dpages.len() > 0 [, #format-page-runs(dpages)]
          ]
          #for sk in sub-keys {
            let spages = dedup(node.subs.at(sk))
            par(hanging-indent: 18pt)[
              #h(9pt)#text(fill: luma(35))[#sk], #format-page-runs(spages)
            ]
          }
        ]
      }
    ]
  }
}
"""


def build_cover_and_frontmatter(cover_image_rel: str) -> str:
    """Emit O'Reilly-inspired Cover Page, Colophon/Verso, and Table of Contents."""
    return f"""
// ============================================================================
// 1. COVER PAGE (Unnumbered, printer-friendly monochrome O'Reilly aesthetic)
// ============================================================================
#page(
  margin: (top: 18mm, bottom: 20mm, left: 20mm, right: 20mm),
  header: none,
  footer: none,
)[
  // Top classic O'Reilly rule + italic overline
  #rect(width: 100%, height: 4.5pt, fill: luma(20))
  #v(5pt)
  #align(center)[
    #text(font: "Libertinus Serif", size: 10.5pt, style: "italic", fill: luma(45))[
      {escape_typst_prose(BOOK_TAGLINE)}
    ]
  ]

  #v(12mm)

  // Centerpiece NYC rooftop pigeons engraving
  #align(center)[
    #image({typst_str(cover_image_rel)}, width: 100%)
  ]

  #v(10mm)

  // Signature book title plate (crisp ink band + fine outer hairline frame)
  #block(
    width: 100%,
    stroke: 0.9pt + luma(18),
    inset: 2.5pt,
  )[
    #block(
      width: 100%,
      fill: luma(22),
      inset: (x: 16pt, top: 15pt, bottom: 16pt),
    )[
      #set par(justify: false, leading: 0.28em)
      #text(font: "Libertinus Serif", size: 30pt, weight: "regular", fill: white)[
        The Bowery:
      ]
      #linebreak()
      #v(2pt)
      #text(font: "Libertinus Serif", size: 23.5pt, weight: "regular", fill: white)[
        Modern Peer-To-Peer EDR
      ]
    ]
  ]

  #v(1fr)

  // Bottom bar: edition descriptor on left, author name on right
  #line(length: 100%, stroke: 0.5pt + luma(150))
  #v(6pt)
  #grid(
    columns: (1fr, auto),
    align(left + bottom)[
      #text(font: "DejaVu Sans", size: 8.5pt, weight: "bold", tracking: 1.1pt, fill: luma(55))[
        TECHNICAL MANUAL & OPERATOR REFERENCE
      ]
    ],
    align(right + bottom)[
      #text(font: "Libertinus Serif", size: 14pt, style: "italic", weight: "bold", fill: luma(15))[
        {escape_typst_prose(BOOK_AUTHOR)}
      ]
    ],
  )
]

// ============================================================================
// 2. TITLE VERSO & COLOPHON (Roman numeral front matter starts at `i`)
// ============================================================================
#counter(page).update(1)
#set page(numbering: "i")
#suppress-header()
#set-running("Colophon")

#v(1fr)
#block(width: 90%)[
  #set par(justify: false, leading: 0.6em)
  #text(font: "Libertinus Serif", size: 15pt, weight: "bold")[{escape_typst_prose(BOOK_FULL_TITLE)}]
  #linebreak()
  #text(size: 10.5pt, style: "italic")[by {escape_typst_prose(BOOK_AUTHOR)}]

  #v(10pt)
  #text(size: 9pt, fill: luma(45))[
    *Online Manual:* #link({typst_str(ONLINE_URL)})[{escape_typst_prose(ONLINE_URL)}] \\
    *Printable PDF Edition:* #link({typst_str(PDF_URL)})[{escape_typst_prose(PDF_URL)}] \\
    *Source Repository:* #link({typst_str(REPO_URL)})[{escape_typst_prose(REPO_URL)}]
  ]

  #v(14pt)
  #line(length: 100%, stroke: 0.45pt + luma(180))
  #v(8pt)
  #text(font: "DejaVu Sans", size: 7.5pt, weight: "bold", tracking: 1pt, fill: luma(70))[COLOPHON & PRINTING NOTES]
  #v(4pt)
  #set par(justify: true)
  #text(size: 9pt, fill: luma(40))[
    The cover illustration depicts three New York City rock doves (#emph[Columba livia]) conferring along a weathered Lower Manhattan tenement parapet above the Bowery—a visual nod to a distributed security architecture in which neighboring Linux hosts whisper directly to one another rather than reporting every footstep to a central watchtower.

    This volume is typeset automatically from the repository's Markdown manual on every continuous-integration run using Typst, set in Libertinus Serif, DejaVu Sans, and DejaVu Sans Mono. Its page geometry (`210 mm × 279.4 mm`) is engineered to the exact intersection of European A4 (`210 × 297 mm`) and US Letter (`215.9 × 279.4 mm`), printing cleanly at 100% scale on either paper stock without clipping or wasted toner.
  ]
]
#v(12mm)

// ============================================================================
// 3. TABLE OF CONTENTS
// ============================================================================
#pagebreak(weak: false)
#suppress-header()
#set-running("Table of Contents")
#v(6mm)
#align(right)[
  #text(font: "DejaVu Sans", size: 9pt, weight: "bold", tracking: 2.0pt, fill: luma(85))[CONTENTS]
]
#v(-2pt)
#line(length: 100%, stroke: 1.4pt + luma(20))
#v(4pt)
#text(font: "Libertinus Serif", size: 21pt, weight: "bold")[Table of Contents]
#v(8mm)

#[
  #show underline: it => it.body
  #set par(justify: false, leading: 0.5em, spacing: 0.52em)
  #show outline.entry: it => context {{
    let loc = it.element.location()
    let page-str = numbering(loc.page-numbering(), ..counter(page).at(loc))
    let body-txt = it.element.body
    if it.level == 1 {{
      let is-part = repr(body-txt).contains("Part ")
      if is-part {{
        v(1.05em, weak: true)
        block(sticky: true)[
          #link(loc)[
            #text(font: "DejaVu Sans", size: 8.8pt, weight: "bold", tracking: 0.6pt, fill: luma(25))[#upper(body-txt)]
          ]
          #v(-4pt)
          #line(length: 100%, stroke: 0.45pt + luma(160))
        ]
        v(0.35em, weak: true)
      }} else {{
        v(0.65em, weak: true)
        link(loc)[
          #grid(
            columns: (auto, 1fr, auto),
            column-gutter: 5pt,
            align: (left + bottom, left + bottom, right + bottom),
            text(size: 9.8pt, weight: "bold", fill: luma(12))[#body-txt],
            box(width: 1fr, repeat([#text(fill: luma(140))[#h(1.8pt).#h(1.8pt)]])),
            text(font: "DejaVu Sans", size: 8.6pt, weight: "bold", fill: luma(20))[#page-str],
          )
        ]
      }}
    }} else {{
      link(loc)[
        #pad(left: 14pt)[
          #grid(
            columns: (auto, 1fr, auto),
            column-gutter: 5pt,
            align: (left + bottom, left + bottom, right + bottom),
            text(size: 9.0pt, fill: luma(38))[#body-txt],
            box(width: 1fr, repeat([#text(fill: luma(165))[#h(2pt).#h(2pt)]])),
            text(font: "DejaVu Sans", size: 8.1pt, fill: luma(55))[#page-str],
          )
        ]
      ]
    }}
  }}
  #outline(title: none, depth: 2)
]
"""


def generate_typst_book(manual_dir: Path) -> str:
    src_root = manual_dir / "src"
    summary_path = src_root / "SUMMARY.md"
    front_chapters, parts = parse_summary(summary_path)

    # Build lookup map `rel_path -> (typst_label, chapter_num, clean_title)`
    chapter_map: dict[str, Tuple[str, Optional[int], str]] = {}
    for ch in front_chapters:
        md_text = (src_root / ch.rel_path).read_text(encoding="utf-8")
        clean_title = extract_clean_h1(md_text, ch.title)
        chapter_map[os.path.normpath(ch.rel_path)] = (
            slugify_path(ch.rel_path),
            None,
            clean_title,
        )
    for pt in parts:
        for ch in pt.chapters:
            md_text = (src_root / ch.rel_path).read_text(encoding="utf-8")
            clean_title = extract_clean_h1(md_text, ch.title)
            chapter_map[os.path.normpath(ch.rel_path)] = (
                slugify_path(ch.rel_path),
                ch.chapter_num,
                clean_title,
            )

    chunks: List[str] = [TYPST_PREAMBLE]
    chunks.append(build_cover_and_frontmatter("src/assets/pigeons-rooftop.jpg"))

    # Emit Front-Matter Preface (`introduction.md`) under Roman page numbers
    for ch in front_chapters:
        md_path = src_root / ch.rel_path
        md_text = md_path.read_text(encoding="utf-8")
        lbl, _, clean_title = chapter_map[os.path.normpath(ch.rel_path)]
        plain_running = clean_title.replace("`", "")
        rendered_title = render_inline(clean_title, chapter_map, md_path.parent, src_root)
        chunks.append(
            f"#start-chapter(num: none, title: [{rendered_title}], "
            f"toc-title: [{rendered_title}], "
            f"running: {typst_str(plain_running)}, lbl: {typst_str(lbl)})\n"
        )
        chunks.append(
            parse_blocks(
                md_text.splitlines(),
                chapter_map,
                md_path.parent,
                src_root,
                is_front_matter=True,
                allow_index=False,
            )
        )

    # Switch to Arabic page numbering (`1, 2, 3...`) for Parts I–V & Chapters 1–19!
    chunks.append(
        "\n// ============================================================================\n"
        "// 4. MAIN BODY MATTER (Parts I–V, Arabic Page Numbers Starting at 1)\n"
        "// ============================================================================\n"
        "#in-body-matter.update(true)\n"
        '#set page(numbering: "1")\n'
    )

    first_part = True
    for pt in parts:
        chap_summaries: List[str] = []
        for ch in pt.chapters:
            _, cnum, ctitle = chapter_map[os.path.normpath(ch.rel_path)]
            summary_md = ch.title
            rendered_sum = render_inline(summary_md, chapter_map, src_root, src_root)
            chap_summaries.append(f"[*Chapter {cnum}:* {rendered_sum}]")
        summaries_arg = "(" + ", ".join(chap_summaries) + ",)"
        reset_str = "true" if first_part else "false"
        chunks.append(
            f"#part-page(roman: {typst_str(pt.part_roman)}, "
            f"title: [{escape_typst_prose(pt.part_title)}], "
            f"chapters-summary: {summaries_arg}, reset-counter: {reset_str})\n"
        )
        first_part = False

        for ch in pt.chapters:
            md_path = src_root / ch.rel_path
            md_text = md_path.read_text(encoding="utf-8")
            lbl, cnum, clean_title = chapter_map[os.path.normpath(ch.rel_path)]
            plain_running = f"Chapter {cnum}: " + clean_title.replace("`", "")
            rendered_title = render_inline(
                clean_title, chapter_map, md_path.parent, src_root
            )
            chunks.append(
                f"#start-chapter(num: {cnum}, title: [{rendered_title}], "
                f"toc-title: [Chapter {cnum}: {rendered_title}], "
                f"running: {typst_str(plain_running)}, lbl: {typst_str(lbl)})\n"
            )
            chunks.append(
                parse_blocks(
                    md_text.splitlines(),
                    chapter_map,
                    md_path.parent,
                    src_root,
                    is_front_matter=False,
                    allow_index=True,
                )
            )

    # Back-of-the-Book Two-Column Alphabetical Index
    chunks.append("\n#make-index()\n")
    return "\n".join(chunks)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build The Bowery printable technical manual PDF via Typst."
    )
    parser.add_argument(
        "--manual-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Path to the `manual/` directory (default: parent of scripts/)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output PDF path (default: manual/book/the-bowery-manual.pdf)",
    )
    parser.add_argument(
        "--typst-bin",
        type=str,
        default="typst",
        help="Typst executable name or path (default: typst)",
    )
    parser.add_argument(
        "--keep-typ",
        type=Path,
        default=None,
        help="Optional path to keep the generated .typ file for inspection",
    )
    args = parser.parse_args()

    manual_dir: Path = args.manual_dir.resolve()
    out_pdf: Path = (
        args.output.resolve()
        if args.output
        else (manual_dir / "book" / "the-bowery-manual.pdf").resolve()
    )
    out_pdf.parent.mkdir(parents=True, exist_ok=True)

    typ_source = generate_typst_book(manual_dir)
    typ_path = (
        args.keep_typ.resolve()
        if args.keep_typ
        else (manual_dir / ".generated-manual.typ").resolve()
    )
    typ_path.write_text(typ_source, encoding="utf-8")

    try:
        cmd = [
            args.typst_bin,
            "compile",
            "--root",
            str(manual_dir),
            str(typ_path),
            str(out_pdf),
        ]
        subprocess.run(cmd, check=True)
    finally:
        if args.keep_typ is None and typ_path.exists():
            typ_path.unlink()

    size_kb = out_pdf.stat().st_size / 1024.0
    print(f"Built PDF manual: {out_pdf} ({size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
