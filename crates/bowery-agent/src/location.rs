//! Self-location discovery and mesh gossip advertisement.
//!
//! By default (`[location] mode = "local"`), this module makes zero
//! third-party internet calls. It checks:
//! 1. Explicit `[location]` config (`lat`, `lon`, `label`) — always wins,
//!    never rounded.
//! 2. Local Tailscale daemon (`tailscale status --json` → `Self.Relay`
//!    DERP region code).
//! 3. Link-local cloud instance metadata (AWS `IMDSv2`, GCP, Azure).
//! 4. System timezone (IANA zone on Unix, `tzutil /g` on Windows).
//!
//! Operators who want city-level resolution for residential or VPS hosts
//! can opt in via `mode = "auto"`, which adds a cached HTTPS IP-geo
//! lookup (default `https://ipinfo.io/json`, 24h TTL) ahead of the
//! Tailscale DERP and timezone fallbacks. All auto-discovered
//! coordinates are rounded to `cfg.round_degrees` (default `0.1°` ≈ 11 km)
//! before being exposed or advertised in gossip.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bowery_mesh::{KEY_LOCATION, Mesh, PeerLocation};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::{LocationConfig, LocationMode};

const TAILSCALE_TIMEOUT: Duration = Duration::from_secs(2);
const IMDS_OVERALL_TIMEOUT: Duration = Duration::from_millis(800);
const IMDS_CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const IMDS_REQUEST_TIMEOUT: Duration = Duration::from_millis(700);
const GEOIP_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(windows)]
const TZUTIL_TIMEOUT: Duration = Duration::from_millis(1500);

/// Run the configured discovery cascade once.
pub async fn discover(cfg: &LocationConfig) -> Option<PeerLocation> {
    if cfg.mode == LocationMode::Off {
        return None;
    }

    if let (Some(lat), Some(lon)) = (cfg.lat, cfg.lon) {
        let label = cfg.label.clone().unwrap_or_default();
        return PeerLocation::new(lat, lon, label, "config");
    }

    let raw = match cfg.mode {
        LocationMode::Off => return None,
        LocationMode::Local => {
            if let Some(loc) = discover_tailscale().await {
                Some(loc)
            } else if let Some(loc) = discover_imds().await {
                Some(loc)
            } else {
                discover_timezone().await
            }
        }
        LocationMode::Auto => {
            if let Some(loc) = discover_imds().await {
                Some(loc)
            } else if let Some(loc) = discover_geoip(cfg).await {
                Some(loc)
            } else if let Some(loc) = discover_tailscale().await {
                Some(loc)
            } else {
                discover_timezone().await
            }
        }
    }?;

    let mut loc = raw.round_to(cfg.round_degrees);
    if let Some(override_label) = cfg.label.as_deref() {
        let trimmed = override_label.trim();
        if !trimmed.is_empty()
            && let Some(updated) = PeerLocation::new(loc.lat, loc.lon, trimmed, loc.source.clone())
        {
            loc = updated;
        }
    }
    Some(loc)
}

/// Spawn a background task that discovers this agent's location without
/// delaying startup, updates `self_location_tx`, and publishes
/// [`KEY_LOCATION`] into the gossip mesh.
pub fn spawn_location_publisher_task(
    cfg: LocationConfig,
    mesh: Option<Arc<Mesh>>,
    self_location_tx: watch::Sender<Option<PeerLocation>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if cfg.mode == LocationMode::Off {
            debug!("location discovery disabled ([location] mode = \"off\")");
            return;
        }

        let is_static = cfg.lat.is_some() && cfg.lon.is_some();
        let mut last_published: Option<PeerLocation> = None;

        let initial = tokio::select! {
            _ = shutdown_rx.changed() => return,
            loc = discover(&cfg) => loc,
        };
        publish_if_changed(
            mesh.as_ref(),
            &self_location_tx,
            &mut last_published,
            initial,
        )
        .await;

        if is_static || cfg.refresh_interval.is_zero() {
            return;
        }

        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + cfg.refresh_interval,
            cfg.refresh_interval,
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tick.tick() => {}
            }
            let next = tokio::select! {
                _ = shutdown_rx.changed() => break,
                loc = discover(&cfg) => loc,
            };
            if next.is_some() {
                publish_if_changed(mesh.as_ref(), &self_location_tx, &mut last_published, next)
                    .await;
            }
        }
    })
}

async fn publish_if_changed(
    mesh: Option<&Arc<Mesh>>,
    self_location_tx: &watch::Sender<Option<PeerLocation>>,
    last_published: &mut Option<PeerLocation>,
    next: Option<PeerLocation>,
) {
    if *last_published == next {
        return;
    }
    self_location_tx.send_replace(next.clone());
    last_published.clone_from(&next);

    let Some(loc) = next else {
        debug!("no agent location discovered from configured sources");
        return;
    };

    if let Some(m) = mesh {
        if let Some(encoded) = loc.to_gossip() {
            if let Err(e) = m.set_state(KEY_LOCATION, encoded).await {
                warn!(error = %e, "failed to publish agent location to mesh");
            } else {
                info!(
                    lat = loc.lat,
                    lon = loc.lon,
                    label = %loc.label,
                    source = %loc.source,
                    "advertised agent location"
                );
            }
        }
    } else {
        info!(
            lat = loc.lat,
            lon = loc.lon,
            label = %loc.label,
            source = %loc.source,
            "discovered agent location"
        );
    }
}

// ---------------------------------------------------------------------------
// 1. Tailscale local DERP region detector
// ---------------------------------------------------------------------------

#[cfg(windows)]
const TAILSCALE_CANDIDATES: &[&str] = &["tailscale", r"C:\Program Files\Tailscale\tailscale.exe"];
#[cfg(not(windows))]
const TAILSCALE_CANDIDATES: &[&str] = &[
    "tailscale",
    "/usr/bin/tailscale",
    "/usr/local/bin/tailscale",
];

#[derive(Debug, Deserialize)]
struct TailscaleStatus {
    #[serde(rename = "Self")]
    self_node: Option<TailscaleSelf>,
}

#[derive(Debug, Deserialize)]
struct TailscaleSelf {
    #[serde(rename = "Relay")]
    relay: Option<String>,
}

async fn discover_tailscale() -> Option<PeerLocation> {
    for bin in TAILSCALE_CANDIDATES {
        let mut cmd = Command::new(bin);
        cmd.args(["status", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let Ok(Ok(output)) = tokio::time::timeout(TAILSCALE_TIMEOUT, cmd.output()).await else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        if let Some(loc) = parse_tailscale_status_json(&output.stdout) {
            return Some(loc);
        }
    }
    None
}

fn parse_tailscale_status_json(bytes: &[u8]) -> Option<PeerLocation> {
    let status: TailscaleStatus = serde_json::from_slice(bytes).ok()?;
    let relay = status.self_node?.relay?;
    let (lat, lon, label) = derp_region_coords(&relay)?;
    PeerLocation::new(lat, lon, label, "tailscale")
}

/// Approximate coordinates for Tailscale DERP home regions.
#[must_use]
pub fn derp_region_coords(code: &str) -> Option<(f64, f64, &'static str)> {
    match code.trim().to_ascii_lowercase().as_str() {
        "nyc" => Some((40.71, -74.01, "New York, US")),
        "sfo" => Some((37.77, -122.42, "San Francisco, US")),
        "sin" => Some((1.35, 103.82, "Singapore, SG")),
        "fra" => Some((50.11, 8.68, "Frankfurt, DE")),
        "syd" => Some((-33.87, 151.21, "Sydney, AU")),
        "blr" => Some((12.97, 77.59, "Bengaluru, IN")),
        "tok" | "nrt" => Some((35.68, 139.65, "Tokyo, JP")),
        "kix" => Some((34.69, 135.50, "Osaka, JP")),
        "lhr" => Some((51.51, -0.13, "London, GB")),
        "dfw" => Some((32.78, -96.80, "Dallas, US")),
        "sea" => Some((47.61, -122.33, "Seattle, US")),
        "sao" | "gru" => Some((-23.55, -46.63, "Sao Paulo, BR")),
        "ord" => Some((41.88, -87.63, "Chicago, US")),
        "lax" => Some((34.05, -118.24, "Los Angeles, US")),
        "ams" => Some((52.37, 4.90, "Amsterdam, NL")),
        "jnb" => Some((-26.20, 28.05, "Johannesburg, ZA")),
        "mia" => Some((25.76, -80.19, "Miami, US")),
        "par" => Some((48.86, 2.35, "Paris, FR")),
        "mad" => Some((40.42, -3.70, "Madrid, ES")),
        "hkg" => Some((22.32, 114.17, "Hong Kong, HK")),
        "tor" => Some((43.65, -79.38, "Toronto, CA")),
        "waw" => Some((52.23, 21.01, "Warsaw, PL")),
        "dxb" => Some((25.20, 55.27, "Dubai, AE")),
        "hnl" => Some((21.31, -157.86, "Honolulu, US")),
        "nai" | "nbo" => Some((-1.29, 36.82, "Nairobi, KE")),
        "den" => Some((39.74, -104.99, "Denver, US")),
        "iad" | "ash" => Some((39.04, -77.49, "Ashburn, US")),
        "sjc" => Some((37.34, -121.89, "San Jose, US")),
        "phx" => Some((33.45, -112.07, "Phoenix, US")),
        "atl" => Some((33.75, -84.39, "Atlanta, US")),
        "bos" => Some((42.36, -71.06, "Boston, US")),
        "nbg" => Some((49.45, 11.08, "Nuremberg, DE")),
        "hel" => Some((60.17, 24.94, "Helsinki, FI")),
        "osl" => Some((59.91, 10.75, "Oslo, NO")),
        "bom" => Some((19.08, 72.88, "Mumbai, IN")),
        "maa" => Some((13.08, 80.27, "Chennai, IN")),
        "mex" => Some((19.43, -99.13, "Mexico City, MX")),
        "bog" => Some((4.71, -74.07, "Bogota, CO")),
        "scl" => Some((-33.45, -70.67, "Santiago, CL")),
        "eze" => Some((-34.60, -58.38, "Buenos Aires, AR")),
        "cpt" => Some((-33.92, 18.42, "Cape Town, ZA")),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 2. Link-local cloud IMDS detector (AWS, GCP, Azure)
// ---------------------------------------------------------------------------

async fn discover_imds() -> Option<PeerLocation> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(IMDS_CONNECT_TIMEOUT)
        .timeout(IMDS_REQUEST_TIMEOUT)
        .build()
        .ok()?;

    let probe = async {
        let aws = probe_aws_imds(&client);
        let gcp = probe_gcp_imds(&client);
        let azure = probe_azure_imds(&client);
        let (a, g, z) = tokio::join!(aws, gcp, azure);
        a.or(g).or(z)
    };

    tokio::time::timeout(IMDS_OVERALL_TIMEOUT, probe)
        .await
        .ok()
        .flatten()
}

async fn probe_aws_imds(client: &reqwest::Client) -> Option<PeerLocation> {
    let token_resp = client
        .put("http://169.254.169.254/latest/api/token")
        .header("X-aws-ec2-metadata-token-ttl-seconds", "60")
        .send()
        .await
        .ok()?;
    if !token_resp.status().is_success() {
        return None;
    }
    let token_bytes = token_resp.bytes().await.ok()?;
    let token = std::str::from_utf8(&token_bytes).ok()?.trim();
    if token.is_empty() {
        return None;
    }
    let resp = client
        .get("http://169.254.169.254/latest/meta-data/placement/region")
        .header("X-aws-ec2-metadata-token", token)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let region = std::str::from_utf8(&bytes).ok()?.trim();
    let (lat, lon, label) = cloud_region_coords(region)?;
    PeerLocation::new(lat, lon, label, "imds")
}

async fn probe_gcp_imds(client: &reqwest::Client) -> Option<PeerLocation> {
    let resp = client
        .get("http://169.254.169.254/computeMetadata/v1/instance/zone")
        .header("Metadata-Flavor", "Google")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let raw = std::str::from_utf8(&bytes).ok()?.trim();
    let zone = raw.rsplit('/').next().unwrap_or(raw);
    let region = strip_gcp_zone_suffix(zone);
    let (lat, lon, label) = cloud_region_coords(region)?;
    PeerLocation::new(lat, lon, label, "imds")
}

async fn probe_azure_imds(client: &reqwest::Client) -> Option<PeerLocation> {
    let resp = client
        .get("http://169.254.169.254/metadata/instance/compute/location?api-version=2021-02-01&format=text")
        .header("Metadata", "true")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let region = std::str::from_utf8(&bytes).ok()?.trim();
    let (lat, lon, label) = cloud_region_coords(region)?;
    PeerLocation::new(lat, lon, label, "imds")
}

fn strip_gcp_zone_suffix(zone: &str) -> &str {
    // Zones look like "us-central1-a" -> region "us-central1".
    if let Some((prefix, suffix)) = zone.rsplit_once('-')
        && suffix.len() == 1
        && suffix.bytes().all(|b| b.is_ascii_lowercase())
    {
        return prefix;
    }
    zone
}

/// Approximate coordinates for major AWS, GCP, and Azure regions.
#[must_use]
pub fn cloud_region_coords(region: &str) -> Option<(f64, f64, &'static str)> {
    match region.trim().to_ascii_lowercase().as_str() {
        // AWS / GCP / Azure
        "us-east-1" | "eastus" | "eastus2" | "us-east4" => Some((39.04, -77.49, "Virginia, US")),
        "us-east-2" => Some((40.00, -83.00, "Ohio, US")),
        "us-west-1" => Some((37.34, -121.89, "California, US")),
        "us-west-2" | "westus2" => Some((45.52, -122.68, "Oregon, US")),
        "ca-central-1" | "canadacentral" | "northamerica-northeast1" => {
            Some((45.50, -73.57, "Montreal, CA"))
        }
        "eu-west-1" | "northeurope" => Some((53.35, -6.26, "Dublin, IE")),
        "eu-west-2" | "uksouth" | "europe-west2" => Some((51.51, -0.13, "London, GB")),
        "eu-west-3" | "francecentral" | "europe-west9" => Some((48.86, 2.35, "Paris, FR")),
        "eu-central-1" | "germanywestcentral" | "europe-west3" => {
            Some((50.11, 8.68, "Frankfurt, DE"))
        }
        "eu-central-2" | "switzerlandnorth" | "europe-west6" => Some((47.37, 8.54, "Zurich, CH")),
        "eu-north-1" | "swedencentral" | "europe-north1" => Some((59.33, 18.07, "Stockholm, SE")),
        "eu-south-1" | "europe-west8" => Some((45.46, 9.19, "Milan, IT")),
        "eu-south-2" | "spaincentral" | "europe-southwest1" => Some((40.42, -3.70, "Madrid, ES")),
        "ap-northeast-1" | "japaneast" | "asia-northeast1" => Some((35.68, 139.65, "Tokyo, JP")),
        "ap-northeast-2" | "koreacentral" | "asia-northeast3" => Some((37.57, 126.98, "Seoul, KR")),
        "ap-northeast-3" | "japanwest" | "asia-northeast2" => Some((34.69, 135.50, "Osaka, JP")),
        "ap-southeast-1" | "southeastasia" | "asia-southeast1" => {
            Some((1.35, 103.82, "Singapore, SG"))
        }
        "ap-southeast-2" | "australiaeast" | "australia-southeast1" => {
            Some((-33.87, 151.21, "Sydney, AU"))
        }
        "ap-south-1" | "centralindia" | "asia-south1" => Some((19.08, 72.88, "Mumbai, IN")),
        "sa-east-1" | "brazilsouth" | "southamerica-east1" => {
            Some((-23.55, -46.63, "Sao Paulo, BR"))
        }
        "me-central-1" | "uaenorth" => Some((25.20, 55.27, "Dubai, AE")),
        "af-south-1" | "southafricanorth" | "africa-south1" => {
            Some((-33.92, 18.42, "Cape Town, ZA"))
        }
        // GCP
        "us-central1" | "centralus" => Some((41.26, -95.86, "Iowa, US")),
        "us-east1" => Some((33.20, -80.01, "South Carolina, US")),
        "us-east5" => Some((40.00, -83.00, "Columbus, US")),
        "us-west1" => Some((45.60, -121.18, "Oregon, US")),
        "us-west2" | "westus" => Some((34.05, -118.24, "Los Angeles, US")),
        "us-west4" => Some((36.17, -115.14, "Las Vegas, US")),
        "northamerica-northeast2" => Some((43.65, -79.38, "Toronto, CA")),
        "europe-west1" => Some((50.45, 3.82, "St. Ghislain, BE")),
        "europe-west4" | "westeurope" => Some((52.37, 4.90, "Amsterdam, NL")),
        "asia-east1" => Some((24.05, 120.52, "Taiwan, TW")),
        "asia-east2" | "eastasia" => Some((22.32, 114.17, "Hong Kong, HK")),
        "southamerica-west1" => Some((-33.45, -70.67, "Santiago, CL")),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 3. Opt-in external HTTPS IP geolocation with disk cache
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct CachedLocation {
    lat: f64,
    lon: f64,
    label: String,
    fetched_unix_secs: u64,
}

async fn discover_geoip(cfg: &LocationConfig) -> Option<PeerLocation> {
    let now = unix_secs_now();
    if let Some(cached) = load_geoip_cache(&cfg.cache_path, now, cfg.cache_ttl) {
        debug!(label = %cached.label, "using cached geoip location");
        return Some(cached);
    }

    let client = reqwest::Client::builder()
        .connect_timeout(GEOIP_TIMEOUT)
        .timeout(GEOIP_TIMEOUT)
        .user_agent(concat!("bowery-agent/", env!("CARGO_PKG_VERSION")))
        .build()
        .ok()?;

    let resp = client.get(cfg.geoip_url.trim()).send().await.ok()?;
    if !resp.status().is_success() {
        debug!(status = %resp.status(), url = %cfg.geoip_url, "geoip lookup failed");
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let loc = parse_geoip_json(&bytes)?;

    if let Err(e) = save_geoip_cache(&cfg.cache_path, &loc, now) {
        warn!(error = %e, path = %cfg.cache_path.display(), "failed to persist geoip cache");
    }
    Some(loc)
}

#[derive(Debug, Deserialize)]
struct GeoIpResponse {
    /// `ipinfo.io` format: `"25.7617,-80.1918"`.
    loc: Option<String>,
    lat: Option<f64>,
    latitude: Option<f64>,
    lon: Option<f64>,
    longitude: Option<f64>,
    city: Option<String>,
    region: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
}

fn parse_geoip_json(bytes: &[u8]) -> Option<PeerLocation> {
    let parsed: GeoIpResponse = serde_json::from_slice(bytes).ok()?;
    let (lat, lon) = if let Some(loc_str) = parsed.loc.as_deref() {
        let (la, lo) = loc_str.split_once(',')?;
        (
            la.trim().parse::<f64>().ok()?,
            lo.trim().parse::<f64>().ok()?,
        )
    } else {
        (
            parsed.lat.or(parsed.latitude)?,
            parsed.lon.or(parsed.longitude)?,
        )
    };

    let cc = parsed
        .country_code
        .as_deref()
        .or(parsed.country.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let city = parsed
        .city
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let region = parsed
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let label = match (city, cc, region) {
        (Some(c), Some(country), _) => format!("{c}, {country}"),
        (Some(c), None, Some(r)) => format!("{c}, {r}"),
        (Some(c), None, None) => c.to_string(),
        (None, Some(country), Some(r)) => format!("{r}, {country}"),
        (None, Some(country), None) => country.to_string(),
        _ => String::new(),
    };

    PeerLocation::new(lat, lon, label, "geoip")
}

fn load_geoip_cache(path: &Path, now_secs: u64, ttl: Duration) -> Option<PeerLocation> {
    let bytes = std::fs::read(path).ok()?;
    let cached: CachedLocation = serde_json::from_slice(&bytes).ok()?;
    let age = now_secs.saturating_sub(cached.fetched_unix_secs);
    if age > ttl.as_secs() {
        return None;
    }
    PeerLocation::new(cached.lat, cached.lon, cached.label, "geoip")
}

fn save_geoip_cache(path: &Path, loc: &PeerLocation, now_secs: u64) -> std::io::Result<()> {
    let record = CachedLocation {
        lat: loc.lat,
        lon: loc.lon,
        label: loc.label.clone(),
        fetched_unix_secs: now_secs,
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    bowery_platform::write_private_atomic(path, &bytes)
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------
// 4. Offline system timezone fallback
// ---------------------------------------------------------------------------

async fn discover_timezone() -> Option<PeerLocation> {
    let tz = detect_system_timezone().await?;
    let (lat, lon, label) = timezone_coords(&tz)?;
    PeerLocation::new(lat, lon, label, "timezone")
}

#[cfg(unix)]
#[allow(clippy::unused_async)]
async fn detect_system_timezone() -> Option<String> {
    if let Ok(tz) = std::env::var("TZ") {
        let trimmed = tz.trim().trim_start_matches(':');
        if trimmed.contains('/') {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(contents) = std::fs::read_to_string("/etc/timezone") {
        let trimmed = contents.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(target) = std::fs::read_link("/etc/localtime") {
        let s = target.to_string_lossy();
        if let Some((_, zone)) = s.split_once("zoneinfo/") {
            let trimmed = zone.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(windows)]
async fn detect_system_timezone() -> Option<String> {
    let mut cmd = Command::new("tzutil");
    cmd.arg("/g")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(TZUTIL_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let name = String::from_utf8(output.stdout).ok()?;
    let trimmed = name.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn normalize_windows_tz(name: &str) -> &str {
    match name.trim() {
        "Eastern Standard Time" | "US Eastern Standard Time" => "America/New_York",
        "Central Standard Time" => "America/Chicago",
        "Mountain Standard Time" => "America/Denver",
        "US Mountain Standard Time" => "America/Phoenix",
        "Pacific Standard Time" => "America/Los_Angeles",
        "Alaskan Standard Time" => "America/Anchorage",
        "Hawaiian Standard Time" => "Pacific/Honolulu",
        "Atlantic Standard Time" => "America/Halifax",
        "Newfoundland Standard Time" => "America/St_Johns",
        "Central Standard Time (Mexico)" => "America/Mexico_City",
        "E. South America Standard Time" => "America/Sao_Paulo",
        "Argentina Standard Time" => "America/Argentina/Buenos_Aires",
        "Pacific SA Standard Time" => "America/Santiago",
        "SA Pacific Standard Time" => "America/Bogota",
        "GMT Standard Time" => "Europe/London",
        "Romance Standard Time" => "Europe/Paris",
        "W. Europe Standard Time" | "Central European Standard Time" => "Europe/Berlin",
        "Central Europe Standard Time" => "Europe/Budapest",
        "E. Europe Standard Time" | "GTB Standard Time" => "Europe/Bucharest",
        "FLE Standard Time" => "Europe/Helsinki",
        "Russian Standard Time" => "Europe/Moscow",
        "Turkey Standard Time" => "Europe/Istanbul",
        "Israel Standard Time" => "Asia/Jerusalem",
        "Arabian Standard Time" => "Asia/Dubai",
        "India Standard Time" => "Asia/Kolkata",
        "SE Asia Standard Time" => "Asia/Bangkok",
        "Singapore Standard Time" => "Asia/Singapore",
        "China Standard Time" => "Asia/Shanghai",
        "Taipei Standard Time" => "Asia/Taipei",
        "Korea Standard Time" => "Asia/Seoul",
        "Tokyo Standard Time" => "Asia/Tokyo",
        "AUS Eastern Standard Time" => "Australia/Sydney",
        "W. Australia Standard Time" => "Australia/Perth",
        "New Zealand Standard Time" => "Pacific/Auckland",
        "South Africa Standard Time" => "Africa/Johannesburg",
        "Egypt Standard Time" => "Africa/Cairo",
        "W. Central Africa Standard Time" => "Africa/Lagos",
        "E. Africa Standard Time" => "Africa/Nairobi",
        other => other,
    }
}

/// Approximate coordinates for common IANA timezones and Windows TZ IDs.
/// Explicitly returns `None` for UTC/GMT zones so headless servers are
/// not falsely placed on Null Island or London.
#[must_use]
pub fn timezone_coords(tz: &str) -> Option<(f64, f64, &'static str)> {
    let iana = normalize_windows_tz(tz).trim();
    if matches!(iana, "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Z") || iana.starts_with("Etc/GMT") {
        return None;
    }
    match iana {
        // North America
        "America/New_York" | "US/Eastern" => Some((40.71, -74.01, "New York, US")),
        "America/Chicago" | "US/Central" => Some((41.88, -87.63, "Chicago, US")),
        "America/Denver" | "US/Mountain" => Some((39.74, -104.99, "Denver, US")),
        "America/Phoenix" | "US/Arizona" => Some((33.45, -112.07, "Phoenix, US")),
        "America/Los_Angeles" | "US/Pacific" => Some((34.05, -118.24, "Los Angeles, US")),
        "America/Anchorage" | "US/Alaska" => Some((61.22, -149.90, "Anchorage, US")),
        "Pacific/Honolulu" | "US/Hawaii" => Some((21.31, -157.86, "Honolulu, US")),
        "America/Toronto" => Some((43.65, -79.38, "Toronto, CA")),
        "America/Montreal" => Some((45.50, -73.57, "Montreal, CA")),
        "America/Vancouver" => Some((49.28, -123.12, "Vancouver, CA")),
        "America/Edmonton" => Some((53.55, -113.49, "Edmonton, CA")),
        "America/Winnipeg" => Some((49.90, -97.14, "Winnipeg, CA")),
        "America/Halifax" => Some((44.65, -63.57, "Halifax, CA")),
        "America/St_Johns" => Some((47.56, -52.71, "St. John's, CA")),
        "America/Detroit" => Some((42.33, -83.05, "Detroit, US")),
        "America/Indiana/Indianapolis" => Some((39.77, -86.16, "Indianapolis, US")),
        "America/Mexico_City" => Some((19.43, -99.13, "Mexico City, MX")),
        // South & Central America
        "America/Sao_Paulo" => Some((-23.55, -46.63, "Sao Paulo, BR")),
        "America/Argentina/Buenos_Aires" | "America/Buenos_Aires" => {
            Some((-34.60, -58.38, "Buenos Aires, AR"))
        }
        "America/Santiago" => Some((-33.45, -70.67, "Santiago, CL")),
        "America/Bogota" => Some((4.71, -74.07, "Bogota, CO")),
        "America/Lima" => Some((-12.05, -77.04, "Lima, PE")),
        "America/Panama" => Some((8.98, -79.52, "Panama City, PA")),
        "America/Costa_Rica" => Some((9.93, -84.09, "San Jose, CR")),
        // Europe
        "Europe/London" => Some((51.51, -0.13, "London, GB")),
        "Europe/Dublin" => Some((53.35, -6.26, "Dublin, IE")),
        "Europe/Lisbon" => Some((38.72, -9.14, "Lisbon, PT")),
        "Europe/Paris" => Some((48.86, 2.35, "Paris, FR")),
        "Europe/Brussels" => Some((50.85, 4.35, "Brussels, BE")),
        "Europe/Amsterdam" => Some((52.37, 4.90, "Amsterdam, NL")),
        "Europe/Berlin" => Some((52.52, 13.40, "Berlin, DE")),
        "Europe/Zurich" => Some((47.37, 8.54, "Zurich, CH")),
        "Europe/Vienna" => Some((48.21, 16.37, "Vienna, AT")),
        "Europe/Rome" => Some((41.90, 12.50, "Rome, IT")),
        "Europe/Madrid" => Some((40.42, -3.70, "Madrid, ES")),
        "Europe/Copenhagen" => Some((55.68, 12.57, "Copenhagen, DK")),
        "Europe/Oslo" => Some((59.91, 10.75, "Oslo, NO")),
        "Europe/Stockholm" => Some((59.33, 18.07, "Stockholm, SE")),
        "Europe/Helsinki" => Some((60.17, 24.94, "Helsinki, FI")),
        "Europe/Warsaw" => Some((52.23, 21.01, "Warsaw, PL")),
        "Europe/Prague" => Some((50.08, 14.44, "Prague, CZ")),
        "Europe/Budapest" => Some((47.50, 19.04, "Budapest, HU")),
        "Europe/Bucharest" => Some((44.43, 26.10, "Bucharest, RO")),
        "Europe/Athens" => Some((37.98, 23.73, "Athens, GR")),
        "Europe/Kyiv" | "Europe/Kiev" => Some((50.45, 30.52, "Kyiv, UA")),
        "Europe/Moscow" => Some((55.76, 37.62, "Moscow, RU")),
        "Europe/Istanbul" => Some((41.01, 28.98, "Istanbul, TR")),
        // Africa & Middle East
        "Africa/Casablanca" => Some((33.57, -7.59, "Casablanca, MA")),
        "Africa/Lagos" => Some((6.52, 3.38, "Lagos, NG")),
        "Africa/Cairo" => Some((30.04, 31.24, "Cairo, EG")),
        "Africa/Johannesburg" => Some((-26.20, 28.05, "Johannesburg, ZA")),
        "Africa/Nairobi" => Some((-1.29, 36.82, "Nairobi, KE")),
        "Asia/Jerusalem" => Some((31.77, 35.21, "Jerusalem, IL")),
        "Asia/Dubai" => Some((25.20, 55.27, "Dubai, AE")),
        "Asia/Riyadh" => Some((24.71, 46.68, "Riyadh, SA")),
        // Asia & Oceania
        "Asia/Kolkata" | "Asia/Calcutta" => Some((19.08, 72.88, "Mumbai, IN")),
        "Asia/Karachi" => Some((24.86, 67.00, "Karachi, PK")),
        "Asia/Dhaka" => Some((23.81, 90.41, "Dhaka, BD")),
        "Asia/Bangkok" => Some((13.76, 100.50, "Bangkok, TH")),
        "Asia/Ho_Chi_Minh" => Some((10.82, 106.63, "Ho Chi Minh City, VN")),
        "Asia/Jakarta" => Some((-6.21, 106.85, "Jakarta, ID")),
        "Asia/Singapore" => Some((1.35, 103.82, "Singapore, SG")),
        "Asia/Kuala_Lumpur" => Some((3.139, 101.687, "Kuala Lumpur, MY")),
        "Asia/Manila" => Some((14.60, 120.98, "Manila, PH")),
        "Asia/Hong_Kong" => Some((22.32, 114.17, "Hong Kong, HK")),
        "Asia/Shanghai" => Some((31.23, 121.47, "Shanghai, CN")),
        "Asia/Taipei" => Some((25.03, 121.57, "Taipei, TW")),
        "Asia/Seoul" => Some((37.57, 126.98, "Seoul, KR")),
        "Asia/Tokyo" => Some((35.68, 139.65, "Tokyo, JP")),
        "Australia/Perth" => Some((-31.95, 115.86, "Perth, AU")),
        "Australia/Adelaide" => Some((-34.93, 138.60, "Adelaide, AU")),
        "Australia/Brisbane" => Some((-27.47, 153.03, "Brisbane, AU")),
        "Australia/Sydney" => Some((-33.87, 151.21, "Sydney, AU")),
        "Australia/Melbourne" => Some((-37.81, 144.96, "Melbourne, AU")),
        "Pacific/Auckland" => Some((-36.85, 174.76, "Auckland, NZ")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn explicit_config_override_wins_and_is_not_rounded() {
        let cfg = LocationConfig {
            mode: LocationMode::Local,
            lat: Some(25.7617),
            lon: Some(-80.1918),
            label: Some("Home Lab".into()),
            round_degrees: 1.0,
            ..LocationConfig::default()
        };
        let loc = discover(&cfg).await.expect("explicit location");
        assert!((loc.lat - 25.7617).abs() < 1e-9);
        assert!((loc.lon - (-80.1918)).abs() < 1e-9);
        assert_eq!(loc.label, "Home Lab");
        assert_eq!(loc.source, "config");
    }

    #[tokio::test]
    async fn off_mode_returns_none() {
        let cfg = LocationConfig {
            mode: LocationMode::Off,
            lat: Some(25.0),
            lon: Some(-80.0),
            ..LocationConfig::default()
        };
        assert!(discover(&cfg).await.is_none());
    }

    #[test]
    fn region_and_timezone_tables_resolve_expected_locations() {
        let mia = derp_region_coords("mia").expect("mia");
        assert_eq!(mia.2, "Miami, US");
        assert!((mia.0 - 25.76).abs() < 0.05);

        let aws = cloud_region_coords("us-east-1").expect("aws");
        assert_eq!(aws.2, "Virginia, US");

        let gcp = cloud_region_coords(strip_gcp_zone_suffix("europe-west1-b")).expect("gcp");
        assert_eq!(gcp.2, "St. Ghislain, BE");

        assert_eq!(
            timezone_coords("America/New_York").map(|t| t.2),
            Some("New York, US")
        );
        assert_eq!(
            timezone_coords("Eastern Standard Time").map(|t| t.2),
            Some("New York, US")
        );
        assert!(timezone_coords("UTC").is_none());
        assert!(timezone_coords("Etc/UTC").is_none());
        assert!(timezone_coords("Etc/GMT+5").is_none());
    }

    #[test]
    fn parses_real_tailscale_status_json_fixture() {
        let fixture = br#"{
            "BackendState": "Running",
            "Self": {
                "HostName": "hawk2",
                "Relay": "mia"
            }
        }"#;
        let loc = parse_tailscale_status_json(fixture).expect("tailscale loc");
        assert_eq!(loc.label, "Miami, US");
        assert_eq!(loc.source, "tailscale");
    }

    #[test]
    fn parses_ipinfo_and_generic_geoip_formats_and_rounds() {
        let ipinfo =
            br#"{"loc":"25.7743,-80.1937","city":"Miami","region":"Florida","country":"US"}"#;
        let loc = parse_geoip_json(ipinfo).expect("ipinfo").round_to(0.1);
        assert!((loc.lat - 25.8).abs() < 1e-9);
        assert!((loc.lon - (-80.2)).abs() < 1e-9);
        assert_eq!(loc.label, "Miami, US");
        assert_eq!(loc.source, "geoip");

        let generic =
            br#"{"latitude":48.8566,"longitude":2.3522,"city":"Paris","country_code":"FR"}"#;
        let loc2 = parse_geoip_json(generic).expect("generic").round_to(0.1);
        assert!((loc2.lat - 48.9).abs() < 1e-9);
        assert!((loc2.lon - 2.4).abs() < 1e-9);
        assert_eq!(loc2.label, "Paris, FR");
    }

    #[test]
    fn geoip_cache_respects_ttl() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("location_cache.json");
        let loc = PeerLocation::new(25.8, -80.2, "Miami, US", "geoip").expect("loc");
        save_geoip_cache(&path, &loc, 1_000).expect("save");

        assert_eq!(
            load_geoip_cache(&path, 1_500, Duration::from_mins(10)),
            Some(loc)
        );
        assert!(load_geoip_cache(&path, 2_000, Duration::from_mins(10)).is_none());
    }
}
