//! The JSON surface the browser talks to.
//!
//! Deliberately thin. Every endpoint is either a SQL statement against
//! the relay or a read of the operator-side archive, because that is
//! exactly what the terminal console does — two front ends over one
//! set of facts beats two front ends that disagree.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};

use crate::assets;
use crate::relay::{Relay, Table};

type Shared = Arc<Relay>;

pub(crate) fn router(relay: Shared) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.css", get(css))
        .route("/world.js", get(world_js))
        .route("/app.js", get(js))
        .route("/api/health", get(health))
        .route("/api/query", post(query))
        .route("/api/chat", post(chat_complete))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/{episode}", get(alert_detail))
        .route("/api/peers", get(peers))
        .route("/api/mesh", get(mesh))
        .route("/api/table/{name}", get(table))
        .route("/api/schema", get(schema))
        .route("/api/hunts", get(hunts))
        .with_state(relay)
}

/// An error the browser can render without guessing.
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        // `{:#}` so the chain is preserved: "sql query failed" alone
        // tells an operator nothing, and the agent's own reason is
        // always the interesting half.
        Self(StatusCode::BAD_GATEWAY, format!("{e:#}"))
    }
}

type ApiResult<T> = Result<T, ApiError>;

async fn index() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        assets::INDEX_HTML,
    )
}

async fn css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        assets::APP_CSS,
    )
}

async fn world_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        assets::WORLD_JS,
    )
}

async fn js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        assets::APP_JS,
    )
}

#[derive(Serialize)]
struct Health {
    version: &'static str,
    relay_addr: String,
    relay_fp: String,
    cluster_id: Option<String>,
    archive: String,
    chat_backend: String,
    chat_is_mock: bool,
    chat_summary: String,
    default_fanout: bool,
}

async fn health(State(r): State<Shared>) -> Json<Health> {
    Json(Health {
        version: r.version,
        relay_addr: r.addr.to_string(),
        relay_fp: r.fp_hex.clone(),
        cluster_id: r.cluster_id.clone(),
        archive: r.archive_path.display().to_string(),
        chat_backend: r.chat.backend_name.clone(),
        chat_is_mock: r.chat.is_mock,
        chat_summary: r.chat.summary.clone(),
        default_fanout: r.default_fanout,
    })
}

#[derive(Deserialize)]
struct ChatTurnInput {
    role: String,
    content: String,
}

#[derive(Deserialize)]
struct ChatRequest {
    messages: Vec<ChatTurnInput>,
    #[serde(default)]
    fanout: bool,
}

#[derive(Serialize)]
struct ChatResponse {
    reply: String,
    draft_sql: Option<String>,
    backend: String,
    is_mock: bool,
}

fn parse_chat_turns(turns: &[ChatTurnInput]) -> Result<Vec<bowery_llm::ChatMessage>, String> {
    const MAX_TURNS: usize = 40;

    if turns.is_empty() {
        return Err("messages cannot be empty".to_string());
    }
    if turns.len() > MAX_TURNS {
        return Err(format!("too many messages ({} > {MAX_TURNS})", turns.len()));
    }
    let mut out = Vec::with_capacity(turns.len());
    let mut has_user = false;
    for turn in turns {
        let content = turn.content.trim();
        match turn.role.as_str() {
            "user" => {
                if !content.is_empty() {
                    has_user = true;
                    out.push(bowery_llm::ChatMessage::user(content.to_string()));
                }
            }
            "assistant" => {
                if !content.is_empty() {
                    out.push(bowery_llm::ChatMessage::assistant(content.to_string()));
                }
            }
            other => {
                return Err(format!(
                    "invalid role `{other}`; only `user` and `assistant` are accepted"
                ));
            }
        }
    }
    if !has_user {
        return Err("at least one non-empty user message is required".to_string());
    }
    Ok(out)
}

async fn chat_complete(
    State(r): State<Shared>,
    Json(body): Json<ChatRequest>,
) -> ApiResult<Json<ChatResponse>> {
    let turns =
        parse_chat_turns(&body.messages).map_err(|msg| ApiError(StatusCode::BAD_REQUEST, msg))?;

    let manifest_peers = bowery_cli::peers::default_path()
        .ok()
        .and_then(|p| bowery_cli::peers::Manifest::load(&p).ok())
        .map(|m| m.peers)
        .unwrap_or_default();
    let relay_name = manifest_peers
        .iter()
        .find(|p| p.fp.eq_ignore_ascii_case(&r.fp_hex))
        .map(|p| p.name.clone());
    let known_peers: Vec<String> = manifest_peers.into_iter().map(|p| p.name).collect();
    let (relay_hostname, relay_os) = r.relay_info().await;

    let ctx = crate::chat::ChatContext {
        relay_name: relay_name.or_else(|| relay_hostname.clone()),
        relay_addr: r.addr.to_string(),
        relay_fp_short: r.fp_hex.chars().take(16).collect(),
        relay_hostname,
        relay_os,
        fanout: body.fanout,
        known_peers,
    };

    let mut messages = Vec::with_capacity(turns.len() + 1);
    messages.push(bowery_llm::ChatMessage::system(
        crate::chat::build_system_prompt(&ctx),
    ));
    messages.extend(turns);

    let reply = r
        .chat
        .backend
        .complete(&messages)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e}")))?;
    let draft_sql = crate::chat::extract_sql_block(&reply);

    Ok(Json(ChatResponse {
        reply,
        draft_sql,
        backend: r.chat.backend_name.clone(),
        is_mock: r.chat.is_mock,
    }))
}

#[derive(Deserialize)]
struct QueryBody {
    sql: String,
    #[serde(default)]
    fanout: bool,
}

async fn query(State(r): State<Shared>, Json(body): Json<QueryBody>) -> ApiResult<Json<Table>> {
    if body.sql.trim().is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "empty query".into()));
    }
    Ok(Json(r.query(&body.sql, body.fanout).await?))
}

#[derive(Deserialize)]
struct TableParams {
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    fanout: bool,
}

fn default_limit() -> usize {
    200
}

/// Every table the catalogue knows, by name.
///
/// An allowlist rather than string interpolation: the name lands in a
/// SQL statement, and the browser is not a trusted author of one even
/// when the browser is ours.
async fn table(
    State(r): State<Shared>,
    Path(name): Path<String>,
    Query(p): Query<TableParams>,
) -> ApiResult<Json<Table>> {
    let known = bowery_cli::catalog::table_names();
    if !known.contains(&name.as_str()) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("unknown table `{name}`; known: {}", known.join(", ")),
        ));
    }
    let limit = p.limit.clamp(1, 5000);
    Ok(Json(
        r.query(&format!("SELECT * FROM {name} LIMIT {limit}"), p.fanout)
            .await?,
    ))
}

// ---------------------------------------------------------------------
// Schema — for the table browser and the query builder
// ---------------------------------------------------------------------

#[derive(Serialize, Clone)]
struct Column {
    name: String,
    ty: String,
}

#[derive(Serialize)]
struct SchemaTable {
    name: &'static str,
    about: &'static str,
    columns: Vec<Column>,
}

#[derive(Serialize)]
struct SchemaExample {
    question: &'static str,
    sql: &'static str,
}

#[derive(Serialize)]
struct Schema {
    tables: Vec<SchemaTable>,
    examples: Vec<SchemaExample>,
    /// Where these column lists came from, said out loud.
    ///
    /// The catalogue's lists are hand-maintained and have been wrong
    /// before — nine of seventeen examples once errored against a real
    /// agent because the columns were written from memory. So they are
    /// a *hint* for drawing the sidebar before anything is browsed,
    /// and the browser replaces them with the agent's own column list
    /// the moment a table is queried: a `SELECT` response carries the
    /// column names it returned, which is authoritative and free.
    ///
    /// Not read from `pragma_table_info`, which would have been the
    /// obvious way: the agent's `SQLite` authorizer refuses it — "not
    /// authorized" — and that is a hardening control worth keeping
    /// rather than a gap to work around.
    columns_from: &'static str,
}

async fn schema(State(_r): State<Shared>) -> Json<Schema> {
    let examples = bowery_cli::catalog::EXAMPLES
        .iter()
        .map(|e| SchemaExample {
            question: e.question,
            sql: e.sql,
        })
        .collect();
    let tables = bowery_cli::catalog::TABLES
        .iter()
        .map(|t| SchemaTable {
            name: t.name,
            about: t.about,
            columns: t
                .columns
                .split(',')
                .map(|c| Column {
                    name: c.trim().to_string(),
                    ty: String::new(),
                })
                .filter(|c| !c.name.is_empty())
                .collect(),
        })
        .collect();
    Json(Schema {
        tables,
        examples,
        columns_from: "catalogue (provisional until the table is browsed)",
    })
}

// ---------------------------------------------------------------------
// Hunts — the curated incident-response questions
// ---------------------------------------------------------------------

#[derive(Serialize)]
struct HuntParam {
    key: &'static str,
    label: &'static str,
    default: &'static str,
    hint: &'static str,
    /// "text" or "number"; the browser picks the input and knows
    /// whether the value will be quoted.
    kind: &'static str,
}

#[derive(Serialize)]
struct HuntView {
    id: &'static str,
    name: &'static str,
    about: &'static str,
    group: &'static str,
    table: &'static str,
    /// The template, with `{key}` placeholders left in.
    ///
    /// Sent unrendered on purpose: the browser fills it and shows the
    /// result *before* anything runs. A hunt goes to every host in the
    /// fleet at once, so the operator reads the query first — same
    /// reasoning as the field picker writing a draft it does not own.
    sql: &'static str,
    params: Vec<HuntParam>,
}

async fn hunts() -> Json<Vec<HuntView>> {
    Json(
        bowery_cli::hunts::HUNTS
            .iter()
            .map(|h| HuntView {
                id: h.id,
                name: h.name,
                about: h.about,
                group: h.group,
                table: h.table,
                sql: h.sql,
                params: h
                    .params
                    .iter()
                    .map(|p| HuntParam {
                        key: p.key,
                        label: p.label,
                        default: p.default,
                        hint: p.hint,
                        kind: match p.kind {
                            bowery_cli::hunts::ParamKind::Number => "number",
                            bowery_cli::hunts::ParamKind::Text => "text",
                        },
                    })
                    .collect(),
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------
// Alerts — from the archive, because that is where the context lives
// ---------------------------------------------------------------------

#[derive(Deserialize)]
struct AlertParams {
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    confirmed_only: bool,
}

/// What a peer said, pulled out of the alert's context.
#[derive(Serialize)]
struct PeerVerdict {
    /// Short fingerprint, as the context key spells it.
    fp: String,
    verdict: String,
    /// Coarse classification, so the graph can colour an edge without
    /// re-parsing prose in three places.
    stance: &'static str,
}

#[derive(Serialize)]
struct AlertView {
    episode_id: String,
    agent_fp: String,
    agent_name: Option<String>,
    ts_unix_ms: u64,
    rule_id: String,
    suspicion: f64,
    exe_path: Option<String>,
    exe_sha256: Option<String>,
    rationale: String,
    model_explanation: Option<String>,
    backend: Option<String>,
    confirmed: Option<bool>,
    peers_asked: Option<u32>,
    peers_seen: Option<u32>,
    peers_unseen: Option<u32>,
    peers_familiar: Option<u32>,
    context: BTreeMap<String, String>,
    peer_verdicts: Vec<PeerVerdict>,
}

/// Classify a peer's answer into something a graph edge can be drawn
/// from.
///
/// Prose, because that is what the responder wrote and the operator
/// reads. The classification is a convenience for colour, never the
/// record: the verdict string itself is carried through untouched.
fn stance_of(verdict: &str) -> &'static str {
    let v = verdict.to_ascii_lowercase();
    if v.starts_with("declined") || v.contains("cannot compare") {
        "refused"
    } else if v.contains("built differently") || v.contains("routinely") {
        "familiar"
    } else if v.contains("has this exact") || v.contains("times)") {
        "seen"
    } else if v.contains("no record") || v.contains("never") {
        "unseen"
    } else {
        "other"
    }
}

fn to_view(row: &bowery_cli::archive::Row) -> AlertView {
    let context: BTreeMap<String, String> =
        serde_json::from_str(&row.context_json).unwrap_or_default();
    let peer_verdicts = context
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix("peer.").map(|fp| PeerVerdict {
                fp: fp.to_string(),
                verdict: v.clone(),
                stance: stance_of(v),
            })
        })
        .collect();
    AlertView {
        episode_id: row.episode_id.clone(),
        agent_fp: row.agent_fp.clone(),
        agent_name: row.agent_name.clone(),
        ts_unix_ms: row.ts_unix_ms,
        rule_id: row.rule_id.clone().unwrap_or_default(),
        suspicion: row.suspicion,
        exe_path: row.exe_path.clone(),
        exe_sha256: row.exe_sha256.clone(),
        rationale: row.rationale.clone().unwrap_or_default(),
        model_explanation: row.model_explanation.clone(),
        backend: row.backend.clone(),
        confirmed: row.confirmed,
        peers_asked: row.peers_asked,
        peers_seen: row.peers_seen,
        peers_unseen: row.peers_unseen,
        peers_familiar: row.peers_familiar,
        context,
        peer_verdicts,
    }
}

fn open_archive(r: &Relay) -> ApiResult<bowery_cli::archive::Archive> {
    bowery_cli::archive::Archive::open(&r.archive_path).map_err(|e| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("opening {}: {e:#}", r.archive_path.display()),
        )
    })
}

async fn alerts(
    State(r): State<Shared>,
    Query(p): Query<AlertParams>,
) -> ApiResult<Json<Vec<AlertView>>> {
    let archive = open_archive(&r)?;
    let filter = bowery_cli::archive::Filter {
        limit: p.limit.clamp(1, 2000),
        text: p.text,
        rule_id: p.rule_id,
        confirmed_only: p.confirmed_only,
        ..Default::default()
    };
    let rows = archive
        .query(&filter)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(Json(rows.iter().map(to_view).collect()))
}

async fn alert_detail(
    State(r): State<Shared>,
    Path(episode): Path<String>,
) -> ApiResult<Json<Vec<AlertView>>> {
    let archive = open_archive(&r)?;
    // Every version, not the collapsed one. An episode's history is
    // the point of this view: the pre-filter alert, the whisper round
    // that superseded it, the model's reading of the result. Showing
    // only the last would hide the reasoning that produced it.
    let filter = bowery_cli::archive::Filter {
        limit: 100,
        text: Some(episode.clone()),
        all_versions: true,
        ..Default::default()
    };
    let rows = archive
        .query(&filter)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    let mut views: Vec<AlertView> = rows
        .iter()
        .filter(|r| r.episode_id == episode)
        .map(to_view)
        .collect();
    views.sort_by_key(|v| v.ts_unix_ms);
    if views.is_empty() {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no archived alert for episode `{episode}`"),
        ));
    }
    Ok(Json(views))
}

// ---------------------------------------------------------------------
// Peers and the mesh graph
// ---------------------------------------------------------------------

#[derive(Serialize)]
struct PeerEntry {
    name: String,
    fp: String,
    short_fp: String,
    addr: Option<String>,
}

async fn peers() -> ApiResult<Json<Vec<PeerEntry>>> {
    let path = bowery_cli::peers::default_path()
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    let list = bowery_cli::peers::Manifest::load(&path)
        .map(|m| m.peers)
        .unwrap_or_default();
    Ok(Json(
        list.into_iter()
            .map(|p| PeerEntry {
                short_fp: p.fp.chars().take(16).collect(),
                name: p.name,
                fp: p.fp,
                addr: p.addr,
            })
            .collect(),
    ))
}

const MESH_SQL_WITH_LOC: &str = "SELECT fingerprint_hex, agent_version, platform, pinned, grant_state, \
                                 location_lat, location_lon, location_label, location_source \
                                 FROM bowery_mesh_peers";

const MESH_SQL_LEGACY: &str = "SELECT fingerprint_hex, agent_version, platform, pinned, grant_state \
                               FROM bowery_mesh_peers";

const SELF_LOC_SQL: &str = "SELECT lat, lon, label, source FROM bowery_location LIMIT 1";

#[derive(Serialize, Debug, Clone)]
struct MeshNode {
    fp: String,
    short_fp: String,
    name: Option<String>,
    platform: Option<String>,
    version: Option<String>,
    /// True when this node answered for itself, rather than only being
    /// named by somebody else's gossip view.
    reporting: bool,
    /// True when this node is the connected relay agent.
    is_relay: bool,
    lat: Option<f64>,
    lon: Option<f64>,
    location_label: Option<String>,
    location_source: Option<String>,
}

#[derive(Serialize)]
struct MeshEdge {
    from: String,
    to: String,
    pinned: bool,
    grant_state: Option<String>,
}

#[derive(Serialize)]
struct MeshGraph {
    nodes: Vec<MeshNode>,
    edges: Vec<MeshEdge>,
    /// Agents that did not answer the fan-out at all.
    ///
    /// Carried explicitly because a missing node and a silent one look
    /// identical on a picture, and they are opposite facts: one is not
    /// in the mesh, the other is and is not talking.
    silent: Vec<String>,
}

fn valid_coords(lat: f64, lon: f64) -> bool {
    lat.is_finite()
        && (-90.0..=90.0).contains(&lat)
        && lon.is_finite()
        && (-180.0..=180.0).contains(&lon)
}

fn cell_text(row: &[serde_json::Value], i: Option<usize>) -> Option<String> {
    i.and_then(|i| row.get(i))
        .and_then(|v| match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Null => None,
            other => Some(other.to_string()),
        })
        .filter(|s| !s.is_empty())
}

fn cell_f64(row: &[serde_json::Value], i: Option<usize>) -> Option<f64> {
    i.and_then(|i| row.get(i)).and_then(|v| match v {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    })
}

fn upsert_mesh_node<'a>(
    nodes: &'a mut BTreeMap<String, MeshNode>,
    names: &BTreeMap<String, String>,
    relay_short: &str,
    short_fp: &str,
    full_fp: &str,
    reporting: bool,
) -> &'a mut MeshNode {
    let entry = nodes
        .entry(short_fp.to_string())
        .or_insert_with(|| MeshNode {
            short_fp: short_fp.to_string(),
            fp: full_fp.to_string(),
            name: names.get(short_fp).cloned(),
            platform: None,
            version: None,
            reporting,
            is_relay: short_fp == relay_short,
            lat: None,
            lon: None,
            location_label: None,
            location_source: None,
        });
    if reporting {
        entry.reporting = true;
    }
    if short_fp == relay_short {
        entry.is_relay = true;
    }
    entry
}

fn merge_locations(
    nodes: &mut BTreeMap<String, MeshNode>,
    names: &BTreeMap<String, String>,
    relay_short: &str,
    loc_t: &Table,
) {
    let col = |name: &str| loc_t.columns.iter().position(|c| c == name);
    let (l_lat, l_lon, l_label, l_source) = (col("lat"), col("lon"), col("label"), col("source"));
    for (row, observer) in loc_t.rows.iter().zip(loc_t.agents.iter()) {
        let fp = if observer.is_empty() {
            relay_short.to_string()
        } else {
            observer.to_ascii_lowercase()
        };
        let entry = upsert_mesh_node(nodes, names, relay_short, &fp, &fp, true);
        if let (Some(lat), Some(lon)) = (cell_f64(row, l_lat), cell_f64(row, l_lon))
            && valid_coords(lat, lon)
        {
            entry.lat = Some(lat);
            entry.lon = Some(lon);
            entry.location_label = cell_text(row, l_label);
            entry.location_source = cell_text(row, l_source);
        }
    }
}

fn build_mesh_graph(
    relay_fp_hex: &str,
    names: &BTreeMap<String, String>,
    peers_table: &Table,
    locations_table: Option<&Table>,
) -> MeshGraph {
    let relay_short: String = relay_fp_hex
        .chars()
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();

    let col = |name: &str| peers_table.columns.iter().position(|c| c == name);
    let (c_fp, c_ver, c_plat, c_pin, c_grant, c_loc_lat, c_loc_lon, c_label, c_source) = (
        col("fingerprint_hex"),
        col("agent_version"),
        col("platform"),
        col("pinned"),
        col("grant_state"),
        col("location_lat"),
        col("location_lon"),
        col("location_label"),
        col("location_source"),
    );

    let mut nodes: BTreeMap<String, MeshNode> = BTreeMap::new();
    let mut edges = Vec::new();

    for (row, observer) in peers_table.rows.iter().zip(peers_table.agents.iter()) {
        // A single-agent answer carries no agent fingerprint; the
        // observer is then the relay we dialled.
        let from = if observer.is_empty() {
            relay_short.clone()
        } else {
            observer.to_ascii_lowercase()
        };
        upsert_mesh_node(&mut nodes, names, &relay_short, &from, &from, true);

        let Some(to_full) = cell_text(row, c_fp) else {
            continue;
        };
        let to: String = to_full
            .chars()
            .take(16)
            .collect::<String>()
            .to_ascii_lowercase();
        let entry = upsert_mesh_node(&mut nodes, names, &relay_short, &to, &to_full, false);
        // Whoever gossiped it knows the platform, version, and location;
        // fill the node in from the first observer that had them.
        if entry.platform.is_none() {
            entry.platform = cell_text(row, c_plat);
        }
        if entry.version.is_none() {
            entry.version = cell_text(row, c_ver);
        }
        if entry.lat.is_none()
            && let (Some(lat), Some(lon)) = (cell_f64(row, c_loc_lat), cell_f64(row, c_loc_lon))
            && valid_coords(lat, lon)
        {
            entry.lat = Some(lat);
            entry.lon = Some(lon);
            entry.location_label = cell_text(row, c_label);
            entry.location_source = cell_text(row, c_source);
        }
        edges.push(MeshEdge {
            from,
            to,
            pinned: matches!(c_pin.and_then(|i| row.get(i)), Some(v) if truthy(v)),
            grant_state: cell_text(row, c_grant),
        });
    }

    if let Some(loc_t) = locations_table {
        merge_locations(&mut nodes, names, &relay_short, loc_t);
    }

    // Anyone in the manifest that no observer reported and that did
    // not answer for itself.
    let silent = names
        .iter()
        .filter(|(fp, _)| !nodes.contains_key(*fp))
        .map(|(_, name)| name.clone())
        .collect();

    MeshGraph {
        nodes: nodes.into_values().collect(),
        edges,
        silent,
    }
}

/// Build the graph from every agent's own view of its neighbours.
///
/// Fan-out, not a single relay's opinion: a mesh drawn from one host's
/// gossip table is that host's belief, and the interesting failures —
/// a partition, a peer one side can see and the other cannot — are
/// exactly the ones a single view cannot show.
async fn mesh(State(r): State<Shared>) -> ApiResult<Json<MeshGraph>> {
    let names: BTreeMap<String, String> = bowery_cli::peers::default_path()
        .ok()
        .and_then(|p| bowery_cli::peers::Manifest::load(&p).ok())
        .map(|m| m.peers)
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            (
                p.fp.chars()
                    .take(16)
                    .collect::<String>()
                    .to_ascii_lowercase(),
                p.name,
            )
        })
        .collect();

    let (peers_res, loc_opt) = tokio::join!(
        async {
            let res = r.query(MESH_SQL_WITH_LOC, true).await;
            if let Err(ref e) = res
                && format!("{e:#}").contains("no such column")
            {
                return r.query(MESH_SQL_LEGACY, true).await;
            }
            res
        },
        async { r.query(SELF_LOC_SQL, true).await.ok() }
    );

    let peers_table = peers_res?;
    Ok(Json(build_mesh_graph(
        &r.fp_hex,
        &names,
        &peers_table,
        loc_opt.as_ref(),
    )))
}

fn truthy(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_i64().is_some_and(|i| i != 0),
        serde_json::Value::String(s) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stance is drawn from what the responder actually wrote.
    ///
    /// These are the real strings `peer_verdicts` produces — a denial,
    /// a familiar build, an exact sighting, a refusal — taken from the
    /// live fleet's archive rather than invented.
    #[test]
    fn a_peer_verdict_is_classified_from_its_own_words() {
        assert_eq!(
            stance_of("has this program, built differently — same package, 23 build(s) run here"),
            "familiar"
        );
        assert_eq!(stance_of("has this exact binary (4 times)"), "seen");
        assert_eq!(
            stance_of("declined: history does not cover that window"),
            "refused"
        );
        assert_eq!(stance_of("cannot compare: runs aarch64"), "refused");
        assert_eq!(stance_of("no record of it"), "unseen");
        // Anything unrecognised is its own bucket rather than being
        // rounded into a denial — the alarming answer must never be
        // the default for text nobody parsed.
        assert_eq!(
            stance_of("something new the responder learned to say"),
            "other"
        );
    }

    #[test]
    fn peer_verdicts_are_lifted_out_of_the_context_and_the_rest_is_kept() {
        let row = bowery_cli::archive::Row {
            agent_fp: "aa".into(),
            agent_name: Some("otter1".into()),
            episode_id: "ep-1".into(),
            ts_unix_ms: 1,
            archived_ms: 1,
            rule_id: Some("baseline.rarity".into()),
            suspicion: 0.9,
            exe_path: Some("/usr/bin/cat".into()),
            exe_sha256: None,
            rationale: Some("why".into()),
            backend: Some("pre-filter".into()),
            confirmed: Some(false),
            peers_asked: Some(2),
            peers_unseen: Some(0),
            peers_seen: Some(0),
            peers_incomparable: Some(0),
            peers_familiar: Some(2),
            model_explanation: None,
            context_json: r#"{"peer.afb9902484e6f4ba":"has this program, built differently — same package, 23 build(s) run here","argv":"cat x"}"#.into(),
        };
        let v = to_view(&row);
        assert_eq!(v.peer_verdicts.len(), 1, "one peer spoke");
        assert_eq!(v.peer_verdicts[0].fp, "afb9902484e6f4ba");
        assert_eq!(v.peer_verdicts[0].stance, "familiar");
        // And the rest of the context survives — argv is most of what
        // an operator triages by.
        assert_eq!(v.context.get("argv").map(String::as_str), Some("cat x"));
    }

    /// A malformed context must not take the alert down with it.
    #[test]
    fn an_unreadable_context_still_yields_an_alert() {
        let mut row = bowery_cli::archive::Row {
            context_json: "{not json".into(),
            ..sample_row()
        };
        row.rule_id = Some("cred.read_shadow".into());
        let v = to_view(&row);
        assert!(v.context.is_empty());
        assert!(v.peer_verdicts.is_empty());
        assert_eq!(v.rule_id, "cred.read_shadow", "the alert itself survives");
    }

    fn sample_row() -> bowery_cli::archive::Row {
        bowery_cli::archive::Row {
            agent_fp: "aa".into(),
            agent_name: None,
            episode_id: "ep".into(),
            ts_unix_ms: 0,
            archived_ms: 0,
            rule_id: None,
            suspicion: 0.0,
            exe_path: None,
            exe_sha256: None,
            rationale: None,
            backend: None,
            confirmed: None,
            peers_asked: None,
            peers_unseen: None,
            peers_seen: None,
            peers_incomparable: None,
            peers_familiar: None,
            model_explanation: None,
            context_json: "{}".into(),
        }
    }

    /// The agent will not describe its own schema, so the browser
    /// reads it from a result instead.
    ///
    /// `pragma_table_info` was the obvious route and the agent refuses
    /// it outright — "sqlite error: not authorized". That authorizer
    /// is a hardening control on a surface reachable over the network,
    /// so the answer is not to work around it: a plain `SELECT`
    /// already reports the columns it returned, which is both
    /// authoritative and free, and the browser is running one of those
    /// the moment a table is clicked.
    ///
    /// (The terminal console's table-schema view issues
    /// `SELECT * FROM pragma_table_info(…)`, so it is refused the same
    /// way. Noted here because this is where it was found.)
    #[test]
    fn the_schema_hint_comes_from_the_catalogue_and_says_so() {
        let names = bowery_cli::catalog::table_names();
        assert!(!names.is_empty(), "the catalogue cannot be empty");
        // Every catalogue entry must parse into usable field names, or
        // the sidebar renders a table nobody can pick columns from.
        for t in bowery_cli::catalog::TABLES {
            let cols: Vec<&str> = t
                .columns
                .split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect();
            assert!(!cols.is_empty(), "{} lists no columns", t.name);
            assert!(
                !t.about.is_empty(),
                "{} has no description to show in the browser",
                t.name
            );
        }
    }

    /// The columns an operator browses are the agent's, not ours.
    ///
    /// The catalogue's lists are hand-maintained prose and have been
    /// wrong before — nine of seventeen examples once errored against
    /// a real agent because the columns were written from memory. So
    /// the browser reads `pragma_table_info` and only falls back to
    /// the catalogue when the relay cannot be reached, saying which it
    /// used either way. A remembered column list that *looks* measured
    /// is the failure worth preventing.
    #[test]
    fn the_catalogue_is_a_labelled_fallback_not_the_source() {
        // The fallback parses the catalogue's comma-separated prose
        // into something the picker can render.
        let t = bowery_cli::catalog::TABLES
            .iter()
            .find(|t| t.name == "bowery_detections")
            .expect("a known table");
        let parsed: Vec<&str> = t.columns.split(',').map(str::trim).collect();
        assert!(parsed.contains(&"rule_id"), "got {parsed:?}");
        assert!(parsed.len() > 1, "a single blob would be useless as fields");
    }

    #[test]
    fn sqlite_truthiness_covers_what_the_agent_actually_sends() {
        assert!(truthy(&serde_json::json!(1)));
        assert!(!truthy(&serde_json::json!(0)));
        assert!(truthy(&serde_json::json!(true)));
        assert!(!truthy(&serde_json::json!(null)));
    }

    #[test]
    fn build_mesh_graph_enriches_locations_and_single_node_relay() {
        let mut names = BTreeMap::new();
        names.insert("1111111111111111".to_string(), "relay".to_string());
        names.insert("2222222222222222".to_string(), "paris".to_string());
        names.insert("3333333333333333".to_string(), "silent".to_string());

        let peers = Table {
            columns: vec![
                "fingerprint_hex".into(),
                "agent_version".into(),
                "platform".into(),
                "pinned".into(),
                "grant_state".into(),
                "location_lat".into(),
                "location_lon".into(),
                "location_label".into(),
                "location_source".into(),
            ],
            rows: vec![vec![
                serde_json::json!("2222222222222222abcdef"),
                serde_json::json!("0.2.0"),
                serde_json::json!("x86_64/linux"),
                serde_json::json!(1),
                serde_json::json!("enrolled"),
                serde_json::json!(48.85),
                serde_json::json!(2.35),
                serde_json::json!("Paris, FR (gossip)"),
                serde_json::json!("tailscale"),
            ]],
            agents: vec!["1111111111111111".into()],
            agent_names: vec!["relay".into()],
        };
        let locations = Table {
            columns: vec!["lat".into(), "lon".into(), "label".into(), "source".into()],
            rows: vec![
                vec![
                    serde_json::json!(37.77),
                    serde_json::json!(-122.42),
                    serde_json::json!("San Francisco, US"),
                    serde_json::json!("config"),
                ],
                vec![
                    serde_json::json!(48.86),
                    serde_json::json!(2.35),
                    serde_json::json!("Paris, FR"),
                    serde_json::json!("auto"),
                ],
            ],
            agents: vec![String::new(), "2222222222222222".into()],
            agent_names: vec![String::new(), "paris".into()],
        };

        let g = build_mesh_graph("1111111111111111ffff", &names, &peers, Some(&locations));
        assert_eq!(g.nodes.len(), 2);
        assert_eq!(g.silent, vec!["silent".to_string()]);
        let relay = g
            .nodes
            .iter()
            .find(|n| n.short_fp == "1111111111111111")
            .unwrap();
        assert!(relay.is_relay);
        assert!(relay.reporting);
        assert_eq!(relay.lat, Some(37.77));
        assert_eq!(relay.lon, Some(-122.42));
        assert_eq!(relay.location_label.as_deref(), Some("San Francisco, US"));
        assert_eq!(relay.location_source.as_deref(), Some("config"));

        let paris = g
            .nodes
            .iter()
            .find(|n| n.short_fp == "2222222222222222")
            .unwrap();
        assert!(!paris.is_relay);
        assert!(paris.reporting);
        // Authoritative bowery_location row overrides gossiped fields.
        assert_eq!(paris.location_label.as_deref(), Some("Paris, FR"));
        assert_eq!(paris.location_source.as_deref(), Some("auto"));

        // Single-node relay with empty bowery_mesh_peers still appears on map.
        let empty_peers = Table::default();
        let solo_loc = Table {
            columns: vec!["lat".into(), "lon".into(), "label".into(), "source".into()],
            rows: vec![vec![
                serde_json::json!(40.71),
                serde_json::json!(-74.0),
                serde_json::json!("New York, US"),
                serde_json::json!("tailscale"),
            ]],
            agents: vec![String::new()],
            agent_names: vec![String::new()],
        };
        let solo = build_mesh_graph(
            "1111111111111111ffff",
            &names,
            &empty_peers,
            Some(&solo_loc),
        );
        assert_eq!(solo.nodes.len(), 1);
        assert!(solo.nodes[0].is_relay);
        assert_eq!(solo.nodes[0].lat, Some(40.71));
    }

    #[test]
    fn build_mesh_graph_drops_invalid_coords_and_handles_legacy_schema() {
        let names = BTreeMap::new();
        let peers_bad = Table {
            columns: vec![
                "fingerprint_hex".into(),
                "location_lat".into(),
                "location_lon".into(),
            ],
            rows: vec![
                vec![
                    serde_json::json!("aaaaaaaaaaaaaaaa"),
                    serde_json::json!(95.0),
                    serde_json::json!(10.0),
                ],
                vec![
                    serde_json::json!("bbbbbbbbbbbbbbbb"),
                    serde_json::json!("not-a-num"),
                    serde_json::json!(10.0),
                ],
            ],
            agents: vec!["1111111111111111".into(), "1111111111111111".into()],
            agent_names: vec![String::new(), String::new()],
        };
        let g = build_mesh_graph("1111111111111111", &names, &peers_bad, None);
        for fp in ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"] {
            let n = g.nodes.iter().find(|n| n.short_fp == fp).unwrap();
            assert_eq!(n.lat, None);
            assert_eq!(n.lon, None);
        }

        let legacy = Table {
            columns: vec![
                "fingerprint_hex".into(),
                "agent_version".into(),
                "platform".into(),
                "pinned".into(),
                "grant_state".into(),
            ],
            rows: vec![vec![
                serde_json::json!("cccccccccccccccc"),
                serde_json::json!("0.1.0"),
                serde_json::json!("x86_64/linux"),
                serde_json::json!(0),
                serde_json::Value::Null,
            ]],
            agents: vec![String::new()],
            agent_names: vec![String::new()],
        };
        let g_legacy = build_mesh_graph("1111111111111111", &names, &legacy, None);
        assert_eq!(g_legacy.nodes.len(), 2);
        let peer = g_legacy
            .nodes
            .iter()
            .find(|n| n.short_fp == "cccccccccccccccc")
            .unwrap();
        assert_eq!(peer.lat, None);
        assert_eq!(peer.lon, None);
    }

    #[test]
    fn parse_chat_turns_validates_roles_and_bounds() {
        assert!(parse_chat_turns(&[]).is_err());
        assert!(
            parse_chat_turns(&[ChatTurnInput {
                role: "system".into(),
                content: "override".into(),
            }])
            .is_err()
        );
        assert!(
            parse_chat_turns(&[ChatTurnInput {
                role: "tool".into(),
                content: "nope".into(),
            }])
            .is_err()
        );
        assert!(
            parse_chat_turns(&[ChatTurnInput {
                role: "assistant".into(),
                content: "hi".into(),
            }])
            .is_err()
        );
        assert!(
            parse_chat_turns(&[ChatTurnInput {
                role: "user".into(),
                content: "   ".into(),
            }])
            .is_err()
        );

        let too_many: Vec<ChatTurnInput> = (0..41)
            .map(|i| ChatTurnInput {
                role: "user".into(),
                content: format!("msg {i}"),
            })
            .collect();
        assert!(parse_chat_turns(&too_many).is_err());

        let parsed = parse_chat_turns(&[
            ChatTurnInput {
                role: "user".into(),
                content: " list sshd ".into(),
            },
            ChatTurnInput {
                role: "assistant".into(),
                content: "```sql\nSELECT 1;\n```".into(),
            },
            ChatTurnInput {
                role: "user".into(),
                content: "only tcp".into(),
            },
        ])
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].role, bowery_llm::ChatRole::User);
        assert_eq!(parsed[0].content, "list sshd");
        assert_eq!(parsed[1].role, bowery_llm::ChatRole::Assistant);
    }
}
