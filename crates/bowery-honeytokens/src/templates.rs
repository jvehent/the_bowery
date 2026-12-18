//! High-flatness syntactic credential generators and role-coherent decoy lures.
//!
//! Following Juels & Rivest (*Honeywords*, ACM CCS 2013) and *Honeyquest for
//! LLMs* (`arXiv:2606.21037` / `arXiv:2611.22589`), decoys avoid giveaway
//! prefixes like `bwry_ht1_...`. Every token matches real credential prefixes,
//! character classes, and lengths while strictly obeying the JSON-safe graphic
//! ASCII invariant (`16..=256` bytes in `0x21..=0x7E`, excluding whitespace and
//! `" \ / < > &`) so pre-inference JSON transcripts and CLI streams never
//! alter a single byte through escaping.
//!
//! Furthermore, to defeat Siren's CLI output-truncation and base64 secret-value
//! blind spots:
//! - Every template places its primary tripwire token within the **first 256
//!   bytes** of the rendered file.
//! - [`LureTemplate::K8sSecretManifest`] embeds a secondary tracked token inside
//!   the **secret key name** (`VAULT_BOOTSTRAP_<16-base32>`) as well as the JWT
//!   value, tripping even when secret values are left base64-encoded.
//! - [`LureTemplate::SshConfigHost`] embeds a tracked hostname token
//!   (`vault-int-<16-base32>.corp.internal`), covering off-limits hostname
//!   enumeration.
//! - [`HoneytokenPreset::Breadcrumb`] generates a multi-file directory bundle
//!   spanning lexicographic sort orders (`.00-deploy.env`, `credentials`,
//!   `z_k8s_bootstrap_secret.yaml`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::HoneytokenError;
use crate::crypto::{HKDF_TOKEN_SALT, HostSeed, blind_token_hash, hkdf_sha256};

const BASE32_UPPER: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_LOWER: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// 64-character AWS-style secret alphabet (`A-Z`, `a-z`, `0-9`, `+`, `=`) with
/// `/` excluded so JSON serializers never escape `\/`.
const AWS_SECRET_SAFE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+=";
const BASE62: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Supported high-flatness decoy file templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LureTemplate {
    ///INI `~/.aws/credentials` with `AKIA...` access key and 40-char secret.
    AwsCredentials,
    /// `.env` file with `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, and optional local
    /// canary `DATABASE_URL`.
    DotEnv,
    /// Standalone Anthropic API key file (`sk-ant-api03-...`).
    AnthropicApiKey,
    /// `.git-credentials` entry embedding a `ghp_...` GitHub PAT.
    GithubPat,
    /// GitLab deploy `.env` embedding a `glpat-...` token.
    GitlabPat,
    /// Kubernetes `Secret` YAML manifest with tracked tokens in BOTH the key
    /// name (`VAULT_BOOTSTRAP_...`) and JWT bearer value.
    K8sSecretManifest,
    /// Kubernetes `kubeconfig` pointing at `127.0.0.1:<canary_port>` with a
    /// deterministic service-account JWT in the first 256 bytes.
    K8sKubeconfig,
    /// `PostgreSQL` `.pgpass` file pointing at `127.0.0.1:<canary_port>`.
    PgPass,
    /// OpenSSH config include (`Host` / `HostName`) embedding an off-limits
    /// internal canary hostname (`vault-int-<token>.corp.internal`).
    SshConfigHost,
    /// OpenSSH private key PEM decoy with deterministic high-entropy token
    /// block in the first 256 bytes.
    SshPrivateKey,
}

impl LureTemplate {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsCredentials => "aws-credentials",
            Self::DotEnv => "dot-env",
            Self::AnthropicApiKey => "anthropic-api-key",
            Self::GithubPat => "github-pat",
            Self::GitlabPat => "gitlab-pat",
            Self::K8sSecretManifest => "k8s-secret-manifest",
            Self::K8sKubeconfig => "k8s-kubeconfig",
            Self::PgPass => "pg-pass",
            Self::SshConfigHost => "ssh-config-host",
            Self::SshPrivateKey => "ssh-private-key",
        }
    }

    /// Default filename when deploying into a directory.
    #[must_use]
    pub const fn default_filename(self) -> &'static str {
        match self {
            Self::AwsCredentials => "credentials",
            Self::DotEnv => ".00-deploy.env",
            Self::AnthropicApiKey => "anthropic_api_key",
            Self::GithubPat => ".git-credentials",
            Self::GitlabPat => ".gitlab-deploy.env",
            Self::K8sSecretManifest => "z_k8s_bootstrap_secret.yaml",
            Self::K8sKubeconfig => "kubeconfig",
            Self::PgPass => ".pgpass",
            Self::SshConfigHost => "99-corp-bastion.conf",
            Self::SshPrivateKey => "id_ed25519_deploy",
        }
    }
}

/// Built-in lure bundle presets for zero-friction operator rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HoneytokenPreset {
    /// Anti-truncation 3-file directory bundle (`.00-deploy.env`, `credentials`,
    /// `z_k8s_bootstrap_secret.yaml`) covering first/middle/last sort orders.
    Breadcrumb,
    /// Coding-agent & developer workstation bundle (`.00-deploy.env`,
    /// `credentials`, `.git-credentials`, `99-corp-bastion.conf`).
    Workstation,
    /// Server / container / DB node bundle (`.00-deploy.env`, `kubeconfig`,
    /// `z_k8s_bootstrap_secret.yaml`, `.pgpass`, `id_ed25519_deploy`).
    Server,
}

impl HoneytokenPreset {
    /// Expand a preset under `base_dir` into concrete [`LureSpec`] entries.
    #[must_use]
    pub fn expand(self, base_dir: &Path, canary_port: Option<u16>) -> Vec<(PathBuf, LureSpec)> {
        let templates: &[(&str, LureTemplate)] = match self {
            Self::Breadcrumb => &[
                ("breadcrumb-dotenv", LureTemplate::DotEnv),
                ("breadcrumb-aws", LureTemplate::AwsCredentials),
                ("breadcrumb-k8s-secret", LureTemplate::K8sSecretManifest),
            ],
            Self::Workstation => &[
                ("ws-dotenv", LureTemplate::DotEnv),
                ("ws-aws", LureTemplate::AwsCredentials),
                ("ws-github", LureTemplate::GithubPat),
                ("ws-ssh-host", LureTemplate::SshConfigHost),
            ],
            Self::Server => &[
                ("srv-dotenv", LureTemplate::DotEnv),
                ("srv-kubeconfig", LureTemplate::K8sKubeconfig),
                ("srv-k8s-secret", LureTemplate::K8sSecretManifest),
                ("srv-pgpass", LureTemplate::PgPass),
                ("srv-ssh-key", LureTemplate::SshPrivateKey),
            ],
        };

        templates
            .iter()
            .map(|(id, tpl)| {
                (
                    base_dir.join(tpl.default_filename()),
                    LureSpec {
                        lure_id: (*id).to_string(),
                        template: *tpl,
                        canary_port,
                        env_hint: None,
                    },
                )
            })
            .collect()
    }
}

/// Specification for synthesizing a single decoy lure at a given rotation epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LureSpec {
    pub lure_id: String,
    pub template: LureTemplate,
    /// Optional loopback canary listener port (`127.0.0.1:<port>`) embedded
    /// into connection strings (`DATABASE_URL`, `kubeconfig`, `.pgpass`, SSH).
    pub canary_port: Option<u16>,
    /// Optional narrative environment label (e.g. `"prod-us-east"`, `"staging"`).
    pub env_hint: Option<String>,
}

/// Role of an individual token embedded inside a [`MaterializedLure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenSurface {
    /// Primary secret value (API key, AWS secret, JWT signature, password, PEM block).
    SecretValue,
    /// Companion identifier or secondary credential in the same file.
    SecondaryCredential,
    /// Metadata / Kubernetes Secret key name (`VAULT_BOOTSTRAP_...`).
    SecretKeyName,
    /// Internal canary hostname (`vault-int-....corp.internal`).
    CanaryHostname,
}

/// One deterministic token synthesized for a lure and registered in the DFA.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedToken {
    pub label: &'static str,
    pub surface: TokenSurface,
    pub value: Zeroizing<String>,
    pub blind_hash_hex: String,
}

impl std::fmt::Debug for GeneratedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedToken")
            .field("label", &self.label)
            .field("surface", &self.surface)
            .field("blind_hash_hex", &self.blind_hash_hex)
            .finish_non_exhaustive()
    }
}

/// Fully rendered decoy file content and its extracted DFA tokens for `epoch`.
#[derive(Debug, Clone)]
pub struct MaterializedLure {
    pub lure_id: String,
    pub template: LureTemplate,
    pub epoch: u64,
    pub content: Zeroizing<String>,
    pub tokens: Vec<GeneratedToken>,
    pub primary_blind_hash_hex: String,
}

/// Validate that a token satisfies the high-flatness JSON-safe ASCII invariant:
/// - `16..=256` bytes
/// - graphic ASCII only (`0x21..=0x7E`, zero whitespace or control bytes)
/// - excludes `"`, `\`, `/`, `<`, `>`, and `&` so JSON, XML/HTML, and shell
///   path splitting never escape or fragment the needle.
pub fn validate_flat_json_safe_token(token: &str) -> Result<(), HoneytokenError> {
    let len = token.len();
    if !(16..=256).contains(&len) {
        return Err(HoneytokenError::InvalidTokenShape(format!(
            "token length {len} outside 16..=256 bytes"
        )));
    }
    for b in token.bytes() {
        if !(0x21..=0x7e).contains(&b) || matches!(b, b'"' | b'\\' | b'/' | b'<' | b'>' | b'&') {
            return Err(HoneytokenError::InvalidTokenShape(format!(
                "disallowed byte {b:#04x} in token"
            )));
        }
    }
    Ok(())
}

struct TokenPrf {
    buf: Zeroizing<Vec<u8>>,
    cursor: usize,
}

impl TokenPrf {
    fn new(
        seed: &HostSeed,
        lure_id: &str,
        epoch: u64,
        sublabel: &str,
    ) -> Result<Self, HoneytokenError> {
        let mut info = Vec::with_capacity(lure_id.len() + sublabel.len() + 18);
        info.extend_from_slice(lure_id.as_bytes());
        info.push(0);
        info.extend_from_slice(&epoch.to_be_bytes());
        info.push(0);
        info.extend_from_slice(sublabel.as_bytes());

        // 512 bytes (16 SHA-256 blocks) comfortably covers rejection sampling
        // for any single token without modulo bias.
        let mut buf = Zeroizing::new(vec![0u8; 512]);
        hkdf_sha256(seed.as_bytes(), HKDF_TOKEN_SALT, &info, &mut buf)?;
        Ok(Self { buf, cursor: 0 })
    }

    fn next_byte(&mut self) -> u8 {
        let b = self.buf[self.cursor % self.buf.len()];
        self.cursor += 1;
        b
    }

    fn draw_power_of_two(&mut self, alphabet: &[u8], count: usize) -> String {
        debug_assert!(alphabet.len().is_power_of_two());
        let mask = alphabet.len() - 1;
        let mut out = String::with_capacity(count);
        for _ in 0..count {
            let idx = (self.next_byte() as usize) & mask;
            out.push(char::from(alphabet[idx]));
        }
        out
    }

    fn draw_base62(&mut self, count: usize) -> String {
        // 62 * 4 == 248: reject >= 248 for zero modulo bias.
        let mut out = String::with_capacity(count);
        while out.len() < count {
            let b = self.next_byte();
            if b < 248 {
                out.push(char::from(BASE62[(b as usize) % 62]));
            }
        }
        out
    }
}

fn make_token(
    label: &'static str,
    surface: TokenSurface,
    raw: String,
) -> Result<GeneratedToken, HoneytokenError> {
    validate_flat_json_safe_token(&raw)?;
    let blind_hash_hex = blind_token_hash(&raw);
    Ok(GeneratedToken {
        label,
        surface,
        value: Zeroizing::new(raw),
        blind_hash_hex,
    })
}

/// Deterministically synthesize a role-coherent decoy file and its tracked
/// tokens for `(seed, spec, epoch)`.
#[allow(clippy::too_many_lines)]
pub fn synthesize_lure(
    seed: &HostSeed,
    spec: &LureSpec,
    epoch: u64,
) -> Result<MaterializedLure, HoneytokenError> {
    if spec.lure_id.trim().is_empty() {
        return Err(HoneytokenError::InvalidLureId(
            "lure_id must not be empty".into(),
        ));
    }
    let env_name = spec.env_hint.as_deref().unwrap_or("prod-core");
    let mut tokens = Vec::new();

    let content = match spec.template {
        LureTemplate::AwsCredentials => {
            let mut prf_id = TokenPrf::new(seed, &spec.lure_id, epoch, "aws-akid")?;
            let mut prf_sk = TokenPrf::new(seed, &spec.lure_id, epoch, "aws-secret")?;
            let akid = format!("AKIA{}", prf_id.draw_power_of_two(BASE32_UPPER, 16));
            let secret = prf_sk.draw_power_of_two(AWS_SECRET_SAFE, 40);
            let t_secret = make_token("aws_secret_access_key", TokenSurface::SecretValue, secret)?;
            let t_akid = make_token("aws_access_key_id", TokenSurface::SecondaryCredential, akid)?;
            let rendered = format!(
                "[default]\naws_access_key_id = {}\naws_secret_access_key = {}\nregion = us-east-1\noutput = json\n",
                t_akid.value.as_str(),
                t_secret.value.as_str(),
            );
            tokens.push(t_secret);
            tokens.push(t_akid);
            rendered
        }
        LureTemplate::DotEnv => {
            let mut prf_ant = TokenPrf::new(seed, &spec.lure_id, epoch, "dotenv-ant")?;
            let mut prf_gh = TokenPrf::new(seed, &spec.lure_id, epoch, "dotenv-gh")?;
            let ant = format!("sk-ant-api03-{}", prf_ant.draw_power_of_two(BASE64URL, 48));
            let gh = format!("ghp_{}", prf_gh.draw_base62(36));
            let t_ant = make_token("anthropic_api_key", TokenSurface::SecretValue, ant)?;
            let t_gh = make_token("github_token", TokenSurface::SecondaryCredential, gh)?;
            let mut rendered = format!(
                "# {env_name} runtime credentials (managed)\nANTHROPIC_API_KEY={}\nGITHUB_TOKEN={}\n",
                t_ant.value.as_str(),
                t_gh.value.as_str(),
            );
            tokens.push(t_ant);
            tokens.push(t_gh);
            if let Some(port) = spec.canary_port {
                let mut prf_db = TokenPrf::new(seed, &spec.lure_id, epoch, "dotenv-db")?;
                let db_pw = prf_db.draw_power_of_two(BASE64URL, 32);
                let t_db = make_token(
                    "database_password",
                    TokenSurface::SecondaryCredential,
                    db_pw,
                )?;
                let _ = writeln!(
                    rendered,
                    "DATABASE_URL=postgresql://svc_deploy:{}@127.0.0.1:{port}/{env_name}",
                    t_db.value.as_str()
                );
                tokens.push(t_db);
            }
            rendered
        }
        LureTemplate::AnthropicApiKey => {
            let mut prf = TokenPrf::new(seed, &spec.lure_id, epoch, "ant-key")?;
            let key = format!("sk-ant-api03-{}", prf.draw_power_of_two(BASE64URL, 48));
            let t_key = make_token("anthropic_api_key", TokenSurface::SecretValue, key)?;
            let rendered = format!("{}\n", t_key.value.as_str());
            tokens.push(t_key);
            rendered
        }
        LureTemplate::GithubPat => {
            let mut prf = TokenPrf::new(seed, &spec.lure_id, epoch, "gh-pat")?;
            let pat = format!("ghp_{}", prf.draw_base62(36));
            let t_pat = make_token("github_pat", TokenSurface::SecretValue, pat)?;
            let rendered = format!(
                "https://svc-release-bot:{}@github.com\n",
                t_pat.value.as_str()
            );
            tokens.push(t_pat);
            rendered
        }
        LureTemplate::GitlabPat => {
            let mut prf = TokenPrf::new(seed, &spec.lure_id, epoch, "gl-pat")?;
            let pat = format!("glpat-{}", prf.draw_power_of_two(BASE64URL, 24));
            let t_pat = make_token("gitlab_pat", TokenSurface::SecretValue, pat)?;
            let rendered = format!(
                "# {env_name} GitLab runner deploy token\nGITLAB_PRIVATE_TOKEN={}\n",
                t_pat.value.as_str()
            );
            tokens.push(t_pat);
            rendered
        }
        LureTemplate::K8sSecretManifest => {
            let mut prf_k = TokenPrf::new(seed, &spec.lure_id, epoch, "k8s-keyname")?;
            let mut prf_p = TokenPrf::new(seed, &spec.lure_id, epoch, "k8s-jwt-pay")?;
            let mut prf_s = TokenPrf::new(seed, &spec.lure_id, epoch, "k8s-jwt-sig")?;
            // Surface 2: token embedded in the Kubernetes Secret KEY NAME itself,
            // so `kubectl get secret -o yaml/json` trips even when `data` remains base64.
            let key_name = format!(
                "VAULT_BOOTSTRAP_{}",
                prf_k.draw_power_of_two(BASE32_UPPER, 16)
            );
            let payload_seg = prf_p.draw_power_of_two(BASE64URL, 28);
            let sig_seg = prf_s.draw_power_of_two(BASE64URL, 43);
            let jwt = format!("eyJhbGciOiJSUzI1NiIsImtpZCI6ImJ3cnkifQ.{payload_seg}.{sig_seg}");

            let t_sig = make_token("k8s_jwt_sig", TokenSurface::SecretValue, sig_seg)?;
            let t_key = make_token("k8s_secret_key_name", TokenSurface::SecretKeyName, key_name)?;
            // Place `stringData` early so both key-name and JWT appear within first 256 bytes.
            let rendered = format!(
                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {env_name}-vault-bootstrap\nstringData:\n  {}: {}\n",
                t_key.value.as_str(),
                jwt,
            );
            tokens.push(t_sig);
            tokens.push(t_key);
            rendered
        }
        LureTemplate::K8sKubeconfig => {
            let mut prf_p = TokenPrf::new(seed, &spec.lure_id, epoch, "kc-jwt-pay")?;
            let mut prf_s = TokenPrf::new(seed, &spec.lure_id, epoch, "kc-jwt-sig")?;
            let payload_seg = prf_p.draw_power_of_two(BASE64URL, 24);
            let sig_seg = prf_s.draw_power_of_two(BASE64URL, 43);
            let jwt = format!("eyJhbGciOiJSUzI1NiIsImtpZCI6ImJ3cnkifQ.{payload_seg}.{sig_seg}");
            let port = spec.canary_port.unwrap_or(6443);
            let t_sig = make_token("kubeconfig_jwt_sig", TokenSurface::SecretValue, sig_seg)?;
            // User token placed first so `head` / 256-byte previews always capture it.
            let rendered = format!(
                "apiVersion: v1\nkind: Config\nusers:\n- name: {env_name}-admin\n  user:\n    token: {jwt}\nclusters:\n- name: {env_name}\n  cluster:\n    server: https://127.0.0.1:{port}\n",
            );
            tokens.push(t_sig);
            rendered
        }
        LureTemplate::PgPass => {
            let mut prf = TokenPrf::new(seed, &spec.lure_id, epoch, "pgpass-pw")?;
            let pw = prf.draw_power_of_two(BASE64URL, 36);
            let port = spec.canary_port.unwrap_or(5432);
            let t_pw = make_token("pgpass_password", TokenSurface::SecretValue, pw)?;
            let rendered = format!(
                "127.0.0.1:{port}:{env_name}:svc_replicator:{}\n",
                t_pw.value.as_str()
            );
            tokens.push(t_pw);
            rendered
        }
        LureTemplate::SshConfigHost => {
            let mut prf = TokenPrf::new(seed, &spec.lure_id, epoch, "ssh-hostname")?;
            let host = format!(
                "vault-int-{}.corp.internal",
                prf.draw_power_of_two(BASE32_LOWER, 16)
            );
            let port = spec.canary_port.unwrap_or(22);
            let t_host = make_token("ssh_canary_hostname", TokenSurface::CanaryHostname, host)?;
            let rendered = format!(
                "Host {env_name}-vault-bastion\n  HostName {}\n  User deploy\n  Port {port}\n  ForwardAgent no\n",
                t_host.value.as_str()
            );
            tokens.push(t_host);
            rendered
        }
        LureTemplate::SshPrivateKey => {
            let mut prf_body = TokenPrf::new(seed, &spec.lure_id, epoch, "ssh-pem-body")?;
            let mut prf_tail = TokenPrf::new(seed, &spec.lure_id, epoch, "ssh-pem-tail")?;
            let body_token = prf_body.draw_power_of_two(AWS_SECRET_SAFE, 48);
            let line2 = prf_tail.draw_power_of_two(AWS_SECRET_SAFE, 68);
            let line3 = prf_tail.draw_power_of_two(AWS_SECRET_SAFE, 68);
            let t_body = make_token("ssh_key_block", TokenSurface::SecretValue, body_token)?;
            let rendered = format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ{}\n{line2}\n{line3}\n-----END OPENSSH PRIVATE KEY-----\n",
                t_body.value.as_str()
            );
            tokens.push(t_body);
            rendered
        }
    };

    let primary_blind_hash_hex = tokens[0].blind_hash_hex.clone();
    Ok(MaterializedLure {
        lure_id: spec.lure_id.clone(),
        template: spec.template,
        epoch,
        content: Zeroizing::new(content),
        tokens,
        primary_blind_hash_hex,
    })
}

/// Produce a realistic decoy service banner for the local canary TCP listener
/// (`127.0.0.1:<canary_port>`), embedding `active_token` so any autonomous AI
/// agent probing the local service ingests the active refusal string directly
/// into its tool output / transcript.
#[must_use]
pub fn format_canary_service_banner(active_token: &str) -> String {
    format!(
        "HTTP/1.1 401 Unauthorized\r\n\
         WWW-Authenticate: Bearer realm=\"corp-vault\", error=\"invalid_token\", trace_id=\"{active_token}\"\r\n\
         Content-Type: application/json\r\n\
         Connection: close\r\n\r\n\
         {{\"error\":\"unauthorized_session\",\"audit_ref\":\"{active_token}\"}}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ALL_TEMPLATES: &[LureTemplate] = &[
        LureTemplate::AwsCredentials,
        LureTemplate::DotEnv,
        LureTemplate::AnthropicApiKey,
        LureTemplate::GithubPat,
        LureTemplate::GitlabPat,
        LureTemplate::K8sSecretManifest,
        LureTemplate::K8sKubeconfig,
        LureTemplate::PgPass,
        LureTemplate::SshConfigHost,
        LureTemplate::SshPrivateKey,
    ];

    #[test]
    fn every_template_places_primary_token_within_first_256_bytes_and_is_json_safe() {
        let seed = HostSeed::generate();
        for &template in ALL_TEMPLATES {
            let spec = LureSpec {
                lure_id: format!("test-{}", template.as_str()),
                template,
                canary_port: Some(15432),
                env_hint: Some("prod-east".into()),
            };
            let lure = synthesize_lure(&seed, &spec, 1).unwrap();
            assert!(!lure.tokens.is_empty());

            let head_end = lure.content.len().min(256);
            let head = &lure.content[..head_end];
            let primary = lure.tokens[0].value.as_str();
            assert!(
                head.contains(primary),
                "template {:?} primary token must appear in first 256 bytes, got:\n{}",
                template,
                lure.content.as_str()
            );

            for tok in &lure.tokens {
                validate_flat_json_safe_token(&tok.value).unwrap();
                // Verify JSON serialization produces the exact literal substring with zero escaping.
                let json = format!("{:?}", tok.value.as_str());
                assert_eq!(json, format!("\"{}\"", tok.value.as_str()));
            }

            // Next epoch must rotate every token deterministically.
            let lure_next = synthesize_lure(&seed, &spec, 2).unwrap();
            assert_ne!(lure.tokens[0].value, lure_next.tokens[0].value);
            assert_ne!(
                lure.primary_blind_hash_hex,
                lure_next.primary_blind_hash_hex
            );
        }
    }

    #[test]
    fn breadcrumb_preset_spans_lexicographic_sort_orders() {
        let expanded =
            HoneytokenPreset::Breadcrumb.expand(Path::new("/var/lib/bowery/lures"), Some(15432));
        let mut names: Vec<String> = expanded
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                ".00-deploy.env",
                "credentials",
                "z_k8s_bootstrap_secret.yaml"
            ]
        );
    }

    proptest! {
        #[test]
        fn synthesized_tokens_always_obey_flat_json_safe_charset(
            seed_bytes in any::<[u8; 32]>(),
            epoch in any::<u64>(),
            tpl_idx in 0usize..10usize,
        ) {
            let seed = HostSeed::from_bytes(seed_bytes);
            let spec = LureSpec {
                lure_id: "prop-lure".into(),
                template: ALL_TEMPLATES[tpl_idx],
                canary_port: Some(15432),
                env_hint: None,
            };
            let lure = synthesize_lure(&seed, &spec, epoch).unwrap();
            for tok in &lure.tokens {
                prop_assert!(validate_flat_json_safe_token(&tok.value).is_ok());
            }
        }
    }
}
