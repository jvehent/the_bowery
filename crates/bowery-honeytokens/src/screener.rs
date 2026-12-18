//! Multi-encoding Aho-Corasick DFA screener and mandatory DLP redactor.
//!
//! Every tracked token (`Active`, `Grace`, `Burned`, or `PeerHost`) is expanded
//! into **five encoding families** inside a single deterministic finite
//! automaton (`AhoCorasickKind::DFA`, `prefilter(false)`):
//! 1. Raw ASCII bytes
//! 2. Base64 alignment phase `0` (`offset % 3 == 0`)
//! 3. Base64 alignment phase `1` (`offset % 3 == 1`)
//! 4. Base64 alignment phase `2` (`offset % 3 == 2`)
//! 5. Lowercase and uppercase hexadecimal (`hex`)
//!
//! Because Base64 maps 3 input bytes to 4 characters, a token embedded at an
//! arbitrary byte offset inside a file (`base64 /path/to/lure`) produces one of
//! **three** deterministic interior character sequences depending on
//! `byte_offset % 3`. Indexing all three invariant interior slices catches
//! Base64-encoded secrets regardless of surrounding bytes in a single linear
//! `O(N)` pass, with zero regex backtracking and `< 64 KiB` streaming memory.

use std::collections::HashMap;
use std::io::{self, Read};

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use bowery_crypto::Fingerprint;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::HoneytokenError;
use crate::crypto::blind_token_hash;
use crate::templates::TokenSurface;

/// Which encoding form matched in [`TokenScreener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenEncoding {
    Raw,
    Base64Phase0,
    Base64Phase1,
    Base64Phase2,
    HexLower,
    HexUpper,
}

impl TokenEncoding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Base64Phase0 => "base64-phase0",
            Self::Base64Phase1 => "base64-phase1",
            Self::Base64Phase2 => "base64-phase2",
            Self::HexLower => "hex-lower",
            Self::HexUpper => "hex-upper",
        }
    }
}

/// Lifecycle state of a tracked token at the moment it matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenLifecycle {
    /// Current generation deployed on this host.
    Active,
    /// Immediately preceding generation (`epoch - 1`) within `rotation_grace`.
    Grace,
    /// Previously tripped token retained in the burned watchlist to flag
    /// post-compromise credential replay.
    Burned,
    /// Active or grace token belonging to a *different* host in the fleet
    /// (`honeytoken.fleet_replay` lateral-movement detection).
    PeerHost,
}

impl TokenLifecycle {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Grace => "grace",
            Self::Burned => "burned",
            Self::PeerHost => "peer-host",
        }
    }
}

/// One token supplied to [`TokenScreener::build`].
#[derive(Clone)]
pub struct ScreenerEntry {
    pub raw_token: Zeroizing<String>,
    pub host_fp: Fingerprint,
    pub lure_id: String,
    pub token_label: String,
    pub surface: TokenSurface,
    pub epoch: u64,
    pub lifecycle: TokenLifecycle,
}

impl std::fmt::Debug for ScreenerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScreenerEntry")
            .field("host_fp", &self.host_fp)
            .field("lure_id", &self.lure_id)
            .field("token_label", &self.token_label)
            .field("epoch", &self.epoch)
            .field("lifecycle", &self.lifecycle)
            .finish_non_exhaustive()
    }
}

/// Metadata returned when the DFA matches a honeytoken in `argv` or a stream
/// (contains **zero** raw secret bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenHit {
    pub host_fp: Fingerprint,
    pub host_short: String,
    pub lure_id: String,
    pub token_label: String,
    pub surface: TokenSurface,
    pub epoch: u64,
    pub lifecycle: TokenLifecycle,
    pub encoding: TokenEncoding,
    pub blind_hash_hex: String,
    pub byte_offset: usize,
    pub match_len: usize,
}

impl TokenHit {
    /// Deterministic DLP redaction placeholder replacing matched spans in
    /// `ProcessExec.args`, `EventLog`, `AlertInbox`, `tracing`, and LLM prompts.
    #[must_use]
    pub fn redaction_placeholder(&self) -> String {
        format!(
            "<REDACTED:honeytoken:{}:{}:gen-{}>",
            self.host_short, self.lure_id, self.epoch
        )
    }
}

#[derive(Debug, Clone)]
struct PatternMeta {
    host_fp: Fingerprint,
    host_short: String,
    lure_id: String,
    token_label: String,
    surface: TokenSurface,
    epoch: u64,
    lifecycle: TokenLifecycle,
    encoding: TokenEncoding,
    blind_hash_hex: String,
}

/// Immutable compiled 5-encoding Aho-Corasick DFA.
///
/// Swapped atomically behind an `Arc<RwLock<Arc<TokenScreener>>>` on rotation
/// so readers scan lock-free on a cloned `Arc`.
pub struct TokenScreener {
    dfa: Option<AhoCorasick>,
    meta: Vec<PatternMeta>,
    max_pattern_len: usize,
    tracked_tokens: usize,
}

impl std::fmt::Debug for TokenScreener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenScreener")
            .field("tracked_tokens", &self.tracked_tokens)
            .field("compiled_patterns", &self.meta.len())
            .field("max_pattern_len", &self.max_pattern_len)
            .finish_non_exhaustive()
    }
}

impl Default for TokenScreener {
    fn default() -> Self {
        Self::empty()
    }
}

impl TokenScreener {
    /// Construct an empty screener that matches nothing.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            dfa: None,
            meta: Vec::new(),
            max_pattern_len: 0,
            tracked_tokens: 0,
        }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.dfa.is_none()
    }

    #[must_use]
    pub const fn tracked_tokens(&self) -> usize {
        self.tracked_tokens
    }

    #[must_use]
    pub const fn compiled_patterns(&self) -> usize {
        self.meta.len()
    }

    /// Compile all entries into a single multi-encoding DFA (`raw` + 3 Base64
    /// phase alignments + `base64url` variants + lowercase/uppercase `hex`).
    pub fn build(entries: &[ScreenerEntry]) -> Result<Self, HoneytokenError> {
        if entries.is_empty() {
            return Ok(Self::empty());
        }

        let mut patterns: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(entries.len() * 7);
        let mut meta: Vec<PatternMeta> = Vec::with_capacity(entries.len() * 7);
        let mut seen_index: HashMap<Vec<u8>, usize> = HashMap::with_capacity(entries.len() * 7);
        let mut max_pattern_len = 0usize;

        for entry in entries {
            let raw = entry.raw_token.as_str();
            if raw.len() < 12 {
                continue;
            }
            let fp_hex = entry.host_fp.to_string();
            let host_short = fp_hex[..fp_hex.len().min(12)].to_string();
            let blind_hash_hex = blind_token_hash(raw);

            for (encoding, variant) in expand_five_encodings(raw.as_bytes()) {
                if seen_index.contains_key(variant.as_slice()) {
                    continue;
                }
                max_pattern_len = max_pattern_len.max(variant.len());
                let idx = patterns.len();
                seen_index.insert(variant.to_vec(), idx);
                patterns.push(variant);
                meta.push(PatternMeta {
                    host_fp: entry.host_fp,
                    host_short: host_short.clone(),
                    lure_id: entry.lure_id.clone(),
                    token_label: entry.token_label.clone(),
                    surface: entry.surface,
                    epoch: entry.epoch,
                    lifecycle: entry.lifecycle,
                    encoding,
                    blind_hash_hex: blind_hash_hex.clone(),
                });
            }
        }
        // Zeroize temporary dedup keys.
        for (mut k, _) in seen_index.drain() {
            zeroize::Zeroize::zeroize(&mut k);
        }

        if patterns.is_empty() {
            return Ok(Self::empty());
        }

        let dfa = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::DFA))
            .match_kind(MatchKind::LeftmostLongest)
            .prefilter(false)
            .build(patterns.iter().map(|p| p.as_slice()))
            .map_err(|e| HoneytokenError::ScreenerBuild(e.to_string()))?;

        Ok(Self {
            dfa: Some(dfa),
            meta,
            max_pattern_len,
            tracked_tokens: entries.len(),
        })
    }

    /// Scan an in-memory byte slice in one linear DFA pass.
    #[must_use]
    pub fn scan_bytes(&self, haystack: &[u8]) -> Vec<TokenHit> {
        let Some(dfa) = self.dfa.as_ref() else {
            return Vec::new();
        };
        let mut hits = Vec::new();
        for mat in dfa.find_iter(haystack) {
            let m = &self.meta[mat.pattern().as_usize()];
            hits.push(TokenHit {
                host_fp: m.host_fp,
                host_short: m.host_short.clone(),
                lure_id: m.lure_id.clone(),
                token_label: m.token_label.clone(),
                surface: m.surface,
                epoch: m.epoch,
                lifecycle: m.lifecycle,
                encoding: m.encoding,
                blind_hash_hex: m.blind_hash_hex.clone(),
                byte_offset: mat.start(),
                match_len: mat.len(),
            });
        }
        hits
    }

    /// Bounded-memory (`~64 KiB`) streaming scan over an arbitrary [`Read`]
    /// stream, preserving cross-chunk boundary matches via an overlap window.
    pub fn scan_reader<R: Read>(&self, mut reader: R) -> io::Result<Vec<TokenHit>> {
        const CHUNK_SIZE: usize = 64 * 1024;
        let Some(dfa) = self.dfa.as_ref() else {
            return Ok(Vec::new());
        };
        let overlap = self.max_pattern_len.saturating_sub(1);
        let mut window = Vec::with_capacity(CHUNK_SIZE + overlap);
        let mut read_buf = vec![0u8; CHUNK_SIZE];
        let mut window_base_offset = 0usize;
        let mut high_water_end = 0usize;
        let mut hits = Vec::new();

        loop {
            let n = reader.read(&mut read_buf)?;
            if n == 0 {
                break;
            }
            window.extend_from_slice(&read_buf[..n]);

            for mat in dfa.find_iter(&window) {
                let global_start = window_base_offset + mat.start();
                let global_end = window_base_offset + mat.end();
                // Skip matches already reported in the previous overlap tail.
                if global_end <= high_water_end {
                    continue;
                }
                high_water_end = global_end;
                let m = &self.meta[mat.pattern().as_usize()];
                hits.push(TokenHit {
                    host_fp: m.host_fp,
                    host_short: m.host_short.clone(),
                    lure_id: m.lure_id.clone(),
                    token_label: m.token_label.clone(),
                    surface: m.surface,
                    epoch: m.epoch,
                    lifecycle: m.lifecycle,
                    encoding: m.encoding,
                    blind_hash_hex: m.blind_hash_hex.clone(),
                    byte_offset: global_start,
                    match_len: mat.len(),
                });
            }

            if window.len() > overlap {
                let drain_count = window.len() - overlap;
                window.drain(..drain_count);
                window_base_offset += drain_count;
            }
        }
        Ok(hits)
    }

    /// Scan `input` and replace every matched span (raw, Base64-shifted, or
    /// hex) with `<REDACTED:honeytoken:{host_short}:{lure_id}:gen-{epoch}>`.
    #[must_use]
    pub fn scan_and_redact(&self, input: &str) -> (String, Vec<TokenHit>) {
        let Some(dfa) = self.dfa.as_ref() else {
            return (input.to_string(), Vec::new());
        };
        let mut hits = Vec::new();
        let mut out = String::with_capacity(input.len());
        let mut last_end = 0usize;

        for mat in dfa.find_iter(input.as_bytes()) {
            let m = &self.meta[mat.pattern().as_usize()];
            let hit = TokenHit {
                host_fp: m.host_fp,
                host_short: m.host_short.clone(),
                lure_id: m.lure_id.clone(),
                token_label: m.token_label.clone(),
                surface: m.surface,
                epoch: m.epoch,
                lifecycle: m.lifecycle,
                encoding: m.encoding,
                blind_hash_hex: m.blind_hash_hex.clone(),
                byte_offset: mat.start(),
                match_len: mat.len(),
            };
            // All pattern bytes are pure ASCII (`0x21..=0x7E`), so match
            // boundaries inside valid UTF-8 are guaranteed char boundaries.
            if let Some(prefix) = input.get(last_end..mat.start()) {
                out.push_str(prefix);
            }
            out.push_str(&hit.redaction_placeholder());
            last_end = mat.end();
            hits.push(hit);
        }

        if hits.is_empty() {
            return (input.to_string(), hits);
        }
        if let Some(tail) = input.get(last_end..) {
            out.push_str(tail);
        }
        (out, hits)
    }

    /// Scan a `ProcessExec.args` vector and return `(scrubbed_args, hits)`.
    #[must_use]
    pub fn scan_and_redact_args(&self, args: &[String]) -> (Vec<String>, Vec<TokenHit>) {
        if self.dfa.is_none() || args.is_empty() {
            return (args.to_vec(), Vec::new());
        }
        let mut scrubbed = Vec::with_capacity(args.len());
        let mut all_hits = Vec::new();
        for arg in args {
            let (clean, hits) = self.scan_and_redact(arg);
            scrubbed.push(clean);
            all_hits.extend(hits);
        }
        (scrubbed, all_hits)
    }
}

/// Compute the 5 encoding families for `token`:
/// - Raw bytes
/// - Base64 phase `0` (`offset % 3 == 0`), standard + URL-safe
/// - Base64 phase `1` (`offset % 3 == 1`), standard + URL-safe
/// - Base64 phase `2` (`offset % 3 == 2`), standard + URL-safe
/// - Lowercase and uppercase hex
fn expand_five_encodings(token: &[u8]) -> Vec<(TokenEncoding, Zeroizing<Vec<u8>>)> {
    let mut out = Vec::with_capacity(9);
    out.push((TokenEncoding::Raw, Zeroizing::new(token.to_vec())));

    // Phase 0: 0 prefix bytes.
    push_b64_phase(&mut out, TokenEncoding::Base64Phase0, &[], token, 0);
    // Phase 1: 1 prefix byte -> first 2 base64 chars depend on preceding byte.
    push_b64_phase(&mut out, TokenEncoding::Base64Phase1, &[0u8], token, 2);
    // Phase 2: 2 prefix bytes -> first 3 base64 chars depend on preceding bytes.
    push_b64_phase(&mut out, TokenEncoding::Base64Phase2, &[0u8, 0u8], token, 3);

    let hex_lower = Zeroizing::new(hex::encode(token).into_bytes());
    let hex_upper = Zeroizing::new(hex::encode_upper(token).into_bytes());
    out.push((TokenEncoding::HexLower, hex_lower));
    out.push((TokenEncoding::HexUpper, hex_upper));
    out
}

fn push_b64_phase(
    out: &mut Vec<(TokenEncoding, Zeroizing<Vec<u8>>)>,
    label: TokenEncoding,
    prefix: &[u8],
    token: &[u8],
    trim_front: usize,
) {
    let mut padded = Zeroizing::new(Vec::with_capacity(prefix.len() + token.len()));
    padded.extend_from_slice(prefix);
    padded.extend_from_slice(token);

    let std_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(&*padded));
    let trim_back = usize::from(!padded.len().is_multiple_of(3));
    let end = std_b64.len().saturating_sub(trim_back);
    if end > trim_front + 12 {
        let slice = std_b64[trim_front..end].as_bytes().to_vec();
        out.push((label, Zeroizing::new(slice)));

        let url_b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*padded));
        if url_b64[trim_front..end] != std_b64[trim_front..end] {
            out.push((
                label,
                Zeroizing::new(url_b64[trim_front..end].as_bytes().to_vec()),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::HostSeed;
    use crate::templates::{LureSpec, LureTemplate, synthesize_lure};
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    use bowery_crypto::Identity;
    use proptest::prelude::*;

    fn sample_screener() -> (Fingerprint, String, TokenScreener) {
        let fp = Identity::generate().fingerprint();
        let seed = HostSeed::generate();
        let lure = synthesize_lure(
            &seed,
            &LureSpec {
                lure_id: "aws-prod".into(),
                template: LureTemplate::AwsCredentials,
                canary_port: None,
                env_hint: None,
            },
            7,
        )
        .unwrap();
        let raw_token = lure.tokens[0].value.as_str().to_string();
        let entries = vec![ScreenerEntry {
            raw_token: Zeroizing::new(raw_token.clone()),
            host_fp: fp,
            lure_id: "aws-prod".into(),
            token_label: lure.tokens[0].label.into(),
            surface: lure.tokens[0].surface,
            epoch: 7,
            lifecycle: TokenLifecycle::Active,
        }];
        let screener = TokenScreener::build(&entries).unwrap();
        (fp, raw_token, screener)
    }

    #[test]
    fn detects_and_redacts_raw_hex_and_all_base64_alignments() {
        let (fp, token, screener) = sample_screener();

        // 1. Raw CLI arg
        let args = vec![
            "curl".to_string(),
            "-H".to_string(),
            format!("Authorization: Bearer {token}"),
        ];
        let (scrubbed, hits) = screener.scan_and_redact_args(&args);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].host_fp, fp);
        assert_eq!(hits[0].encoding, TokenEncoding::Raw);
        assert!(!scrubbed[2].contains(&token));
        assert!(scrubbed[2].contains(":aws-prod:gen-7>"));

        // 2. Lowercase and uppercase hex
        let hex_lo = hex::encode(token.as_bytes());
        let hex_hi = hex::encode_upper(token.as_bytes());
        assert_eq!(
            screener.scan_bytes(hex_lo.as_bytes())[0].encoding,
            TokenEncoding::HexLower
        );
        assert_eq!(
            screener.scan_bytes(hex_hi.as_bytes())[0].encoding,
            TokenEncoding::HexUpper
        );

        // 3. All 3 Base64 phase offsets (0, 1, 2)
        for prefix_len in 0..9 {
            let prefix = vec![b'X'; prefix_len];
            let mut blob = prefix;
            blob.extend_from_slice(token.as_bytes());
            blob.extend_from_slice(b"\nsuffix_bytes_12345");
            let b64 = STANDARD.encode(&blob);
            let hits = screener.scan_bytes(b64.as_bytes());
            assert!(
                !hits.is_empty(),
                "failed to detect base64 token at prefix_len={prefix_len}"
            );
            let (redacted, _) = screener.scan_and_redact(&b64);
            assert!(redacted.contains("<REDACTED:honeytoken:"));
        }
    }

    #[test]
    fn streaming_reader_catches_tokens_straddling_64kib_chunk_boundaries() {
        let (_, token, screener) = sample_screener();
        let mut payload = vec![b'a'; 65_520];
        payload.extend_from_slice(token.as_bytes());
        payload.extend_from_slice(&vec![b'z'; 32_000]);

        let hits = screener.scan_reader(payload.as_slice()).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].byte_offset, 65_520);
    }

    proptest! {
        #[test]
        fn base64_detection_holds_for_arbitrary_binary_prefix_and_suffix(
            prefix in prop::collection::vec(any::<u8>(), 0..80),
            suffix in prop::collection::vec(any::<u8>(), 0..80),
            seed_bytes in any::<[u8; 32]>(),
            epoch in any::<u64>(),
        ) {
            let fp = Identity::generate().fingerprint();
            let seed = HostSeed::from_bytes(seed_bytes);
            let lure = synthesize_lure(
                &seed,
                &LureSpec {
                    lure_id: "prop".into(),
                    template: LureTemplate::DotEnv,
                    canary_port: None,
                    env_hint: None,
                },
                epoch,
            )
            .unwrap();
            let tok = lure.tokens[0].value.clone();
            let screener = TokenScreener::build(&[ScreenerEntry {
                raw_token: tok.clone(),
                host_fp: fp,
                lure_id: "prop".into(),
                token_label: "ant".into(),
                surface: TokenSurface::SecretValue,
                epoch,
                lifecycle: TokenLifecycle::Active,
            }])
            .unwrap();

            let mut raw_blob = prefix;
            raw_blob.extend_from_slice(tok.as_bytes());
            raw_blob.extend_from_slice(&suffix);

            let std_encoded = STANDARD.encode(&raw_blob);
            let url_encoded = URL_SAFE.encode(&raw_blob);

            prop_assert!(!screener.scan_bytes(std_encoded.as_bytes()).is_empty());
            prop_assert!(!screener.scan_bytes(url_encoded.as_bytes()).is_empty());
        }
    }
}
