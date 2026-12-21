//! Mesh map pane — visualizes the relay's 1-hop neighborhood as a
//! Braille world map above a synchronized peer list.
//!
//! Queries `bowery_mesh_peers` (including location columns) and the
//! relay's own `bowery_location` row. When talking to older agents that
//! predate location gossip, falls back transparently to the legacy
//! 6-column `bowery_mesh_peers` query and omits the relay self-marker.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Duration;

use bowery_cli::exec::{self, CollectSink};
use bowery_proto::SqlValueKind;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::widgets::canvas::{Canvas, Line as CanvasLine, Map, MapResolution};
use tokio::sync::mpsc;

use crate::app::{EngineEvent, Relay};
use crate::browse::Browser;
use crate::theme;

/// Current discovery query including optional self-discovered location columns.
const MAP_SQL_WITH_LOC: &str = "SELECT fingerprint_hex, whisper_addr, agent_version, platform, \
                                pinned, has_role_vector, has_bloom_advert, \
                                location_lat, location_lon, location_label, location_source \
                                FROM bowery_mesh_peers ORDER BY fingerprint_hex";

/// Fallback query for older agents that predate `location_*` columns.
const MAP_SQL_LEGACY: &str = "SELECT fingerprint_hex, whisper_addr, agent_version, pinned, \
                              has_role_vector, has_bloom_advert \
                              FROM bowery_mesh_peers ORDER BY fingerprint_hex";

/// Self-location query on the connected relay.
const SELF_LOC_SQL: &str = "SELECT lat, lon, label, source FROM bowery_location LIMIT 1";

const WORLD_X_BOUNDS: [f64; 2] = [-180.0, 180.0];
const WORLD_Y_BOUNDS: [f64; 2] = [-60.0, 80.0];
const MIN_MAP_CONTENT_HEIGHT: u16 = 14;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MapLocation {
    pub(crate) lat: f64,
    pub(crate) lon: f64,
    pub(crate) label: String,
    pub(crate) source: String,
}

#[derive(Debug)]
pub(crate) struct MapSnapshot {
    pub(crate) peers: CollectSink,
    pub(crate) relay_location: Option<MapLocation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ZoomMode {
    #[default]
    Auto,
    World,
    Fleet,
}

#[derive(Debug, Default)]
pub(crate) struct MapPane {
    pub(crate) snapshot: Option<MapSnapshot>,
    pub(crate) loading: bool,
    pub(crate) error: Option<String>,
    pub(crate) loaded_once: bool,
    /// Last relay we mapped — used for the root label.
    pub(crate) snapshot_relay: Option<Relay>,
    zoom: ZoomMode,
    /// Cursor over the peer rows (not the rendered header/trailer lines).
    browser: Browser,
}

struct LocatedNode {
    label: String,
    lat: f64,
    lon: f64,
    pinned: bool,
    selected: bool,
    is_relay: bool,
}

impl MapPane {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn ensure_loaded(
        &mut self,
        relay: Relay,
        operator_key: std::path::PathBuf,
        engine_tx: mpsc::Sender<EngineEvent>,
    ) {
        if self.loaded_once || self.loading {
            return;
        }
        self.refresh(relay, operator_key, engine_tx);
    }

    pub(crate) fn refresh(
        &mut self,
        relay: Relay,
        operator_key: std::path::PathBuf,
        engine_tx: mpsc::Sender<EngineEvent>,
    ) {
        self.loading = true;
        self.error = None;
        self.snapshot_relay = Some(relay.clone());
        tokio::spawn(async move {
            let mut peers_sink = CollectSink::default();
            let mut outcome = exec::sql(
                operator_key.clone(),
                relay.addr,
                relay.fp_hex.clone(),
                relay.pubkey_b64.clone(),
                Vec::new(),
                MAP_SQL_WITH_LOC.to_string(),
                Duration::from_secs(10),
                false,
                false,
                &mut peers_sink,
            )
            .await;

            // Backwards compatibility with older agents lacking location_* columns.
            if let Err(ref e) = outcome
                && format!("{e:#}").contains("no such column")
            {
                peers_sink = CollectSink::default();
                outcome = exec::sql(
                    operator_key.clone(),
                    relay.addr,
                    relay.fp_hex.clone(),
                    relay.pubkey_b64.clone(),
                    Vec::new(),
                    MAP_SQL_LEGACY.to_string(),
                    Duration::from_secs(10),
                    false,
                    false,
                    &mut peers_sink,
                )
                .await;
            }

            let event = match outcome {
                Ok(()) => {
                    let relay_location = fetch_relay_location(&operator_key, &relay).await;
                    EngineEvent::MapDone {
                        result: Ok(MapSnapshot {
                            peers: peers_sink,
                            relay_location,
                        }),
                    }
                }
                Err(e) => EngineEvent::MapDone {
                    result: Err(format!("{e:#}")),
                },
            };
            let _ = engine_tx.send(event).await;
        });
    }

    pub(crate) fn on_done(&mut self, result: Result<MapSnapshot, String>) {
        self.loading = false;
        self.loaded_once = true;
        match result {
            Ok(snapshot) => {
                self.snapshot = Some(snapshot);
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
    }

    pub(crate) fn toggle_zoom(&mut self) {
        self.zoom = match self.zoom {
            ZoomMode::World => ZoomMode::Fleet,
            ZoomMode::Fleet => ZoomMode::World,
            ZoomMode::Auto => {
                if self.auto_is_fleet() {
                    ZoomMode::World
                } else {
                    ZoomMode::Fleet
                }
            }
        };
    }

    fn auto_is_fleet(&self) -> bool {
        let Some(snap) = &self.snapshot else {
            return false;
        };
        let pts = collect_located_points(snap, &HashMap::new(), None, None);
        has_distinct_points(&pts)
    }

    fn effective_zoom(&self, pts: &[LocatedNode]) -> ZoomMode {
        match self.zoom {
            ZoomMode::World => ZoomMode::World,
            ZoomMode::Fleet => ZoomMode::Fleet,
            ZoomMode::Auto => {
                if has_distinct_points(pts) {
                    ZoomMode::Fleet
                } else {
                    ZoomMode::World
                }
            }
        }
    }

    pub(crate) fn render(
        &mut self,
        f: &mut Frame<'_>,
        area: Rect,
        peer_names: &HashMap<String, String>,
        relay_name: Option<&str>,
    ) {
        let Some(snap) = &self.snapshot else {
            let title = if self.loading {
                "Map (loading…)".to_string()
            } else if self.error.is_some() {
                "Map (error — press r to retry)".to_string()
            } else {
                "Map".to_string()
            };
            let block = crate::panes::pane_block(title);
            let inner = block.inner(area);
            f.render_widget(block, area);
            if let Some(e) = &self.error {
                f.render_widget(Paragraph::new(e.clone()).style(theme::error()), inner);
            } else {
                f.render_widget(
                    Paragraph::new("press 3 to load / r to refresh").style(theme::dim()),
                    inner,
                );
            }
            return;
        };

        self.browser.set_len(snap.peers.rows.len());
        let points = collect_located_points(snap, peer_names, relay_name, self.browser.selected());
        let located_count = points.iter().filter(|p| !p.is_relay).count();
        let zoom_eff = self.effective_zoom(&points);
        let zoom_label = match zoom_eff {
            ZoomMode::Fleet => "fleet",
            ZoomMode::World | ZoomMode::Auto => "world",
        };
        let title = if self.error.is_some() {
            "Map (error — press r to retry)".to_string()
        } else {
            format!(
                "Map (1-hop · {} peers · {located_count} located · {zoom_label} · r refreshes)",
                snap.peers.rows.len()
            )
        };
        let block = crate::panes::pane_block(title);
        let inner = block.inner(area);
        f.render_widget(block, area);

        if let Some(e) = &self.error {
            f.render_widget(Paragraph::new(e.clone()).style(theme::error()), inner);
            return;
        }

        let (content_area, hint_area) = crate::panes::split_hint(inner);

        if content_area.height >= MIN_MAP_CONTENT_HEIGHT {
            let map_pct = 58u16;
            let list_min = 5u16.min(content_area.height.saturating_sub(4));
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(map_pct), Constraint::Min(list_min)])
                .split(content_area);

            render_world_canvas(f, chunks[0], &points, zoom_eff);

            let list_block = crate::panes::pane_block("Peers");
            let list_inner = list_block.inner(chunks[1]);
            f.render_widget(list_block, chunks[1]);
            let lines = build_tree(
                snap,
                self.snapshot_relay.as_ref(),
                peer_names,
                relay_name,
                self.browser.selected(),
            );
            f.render_widget(Paragraph::new(lines), list_inner);
        } else {
            let lines = build_tree(
                snap,
                self.snapshot_relay.as_ref(),
                peer_names,
                relay_name,
                self.browser.selected(),
            );
            f.render_widget(Paragraph::new(lines), content_area);
        }

        f.render_widget(
            Paragraph::new("↑↓ move  ⏎ peer detail  z zoom (world/fleet)  r refresh")
                .style(theme::hint()),
            hint_area,
        );
    }

    /// Full-screen detail for the selected mesh peer: every column of
    /// its `bowery_mesh_peers` row, including full fingerprint and
    /// discovered coordinates.
    pub(crate) fn render_detail(&mut self, f: &mut Frame<'_>, area: Rect) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        crate::panes::render_sink_detail(
            f,
            area,
            &snapshot.peers,
            &mut self.browser,
            "Mesh peer",
            "pivots:  n alerts it raised   m its mesh-peer row",
        );
    }

    pub(crate) fn browser_mut(&mut self) -> &mut Browser {
        &mut self.browser
    }

    pub(crate) fn has_rows(&self) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|s| !s.peers.rows.is_empty())
    }

    /// Fingerprint of the selected peer, for cross-pane pivots.
    pub(crate) fn selected_fingerprint(&self) -> Option<String> {
        let snapshot = self.snapshot.as_ref()?;
        let row = snapshot.peers.rows.get(self.browser.selected()?)?;
        column_text(&snapshot.peers, row, "fingerprint_hex")
    }
}

async fn fetch_relay_location(
    operator_key: &std::path::Path,
    relay: &Relay,
) -> Option<MapLocation> {
    let mut sink = CollectSink::default();
    let outcome = exec::sql(
        operator_key.to_path_buf(),
        relay.addr,
        relay.fp_hex.clone(),
        relay.pubkey_b64.clone(),
        Vec::new(),
        SELF_LOC_SQL.to_string(),
        Duration::from_secs(5),
        false,
        false,
        &mut sink,
    )
    .await;
    if outcome.is_err() {
        return None;
    }
    let row = sink.rows.first()?;
    let lat = column_f64(&sink, row, "lat")?;
    let lon = column_f64(&sink, row, "lon")?;
    if !valid_coords(lat, lon) {
        return None;
    }
    Some(MapLocation {
        lat,
        lon,
        label: column_text(&sink, row, "label").unwrap_or_default(),
        source: column_text(&sink, row, "source").unwrap_or_default(),
    })
}

fn valid_coords(lat: f64, lon: f64) -> bool {
    lat.is_finite()
        && (-90.0..=90.0).contains(&lat)
        && lon.is_finite()
        && (-180.0..=180.0).contains(&lon)
}

fn has_distinct_points(pts: &[LocatedNode]) -> bool {
    if pts.len() < 2 {
        return false;
    }
    let first = &pts[0];
    pts.iter()
        .skip(1)
        .any(|p| (p.lat - first.lat).abs() > 0.2 || (p.lon - first.lon).abs() > 0.2)
}

fn compute_bounds(pts: &[LocatedNode], mode: ZoomMode) -> ([f64; 2], [f64; 2]) {
    if mode == ZoomMode::World || pts.is_empty() {
        return (WORLD_X_BOUNDS, WORLD_Y_BOUNDS);
    }
    let mut min_lat = f64::INFINITY;
    let mut max_lat = f64::NEG_INFINITY;
    let mut min_lon = f64::INFINITY;
    let mut max_lon = f64::NEG_INFINITY;
    for p in pts {
        min_lat = min_lat.min(p.lat);
        max_lat = max_lat.max(p.lat);
        min_lon = min_lon.min(p.lon);
        max_lon = max_lon.max(p.lon);
    }
    let lat_span = (max_lat - min_lat).max(1.0);
    let lon_span = (max_lon - min_lon).max(1.0);
    let pad_lat = (lat_span * 0.25).max(10.0);
    let pad_lon = (lon_span * 0.25).max(15.0);

    let mut y0 = min_lat - pad_lat;
    let mut y1 = max_lat + pad_lat;
    let mut x0 = min_lon - pad_lon;
    let mut x1 = max_lon + pad_lon;

    // Keep roughly a 2:1 lon:lat aspect ratio so coastlines don't look squashed.
    let w = x1 - x0;
    let h = y1 - y0;
    if w < h * 2.0 {
        let extra = (h * 2.0 - w) * 0.5;
        x0 -= extra;
        x1 += extra;
    } else if h < w * 0.5 {
        let extra = (w * 0.5 - h) * 0.5;
        y0 -= extra;
        y1 += extra;
    }

    (
        [x0.max(-180.0), x1.min(180.0)],
        [y0.max(-75.0), y1.min(85.0)],
    )
}

fn collect_located_points(
    snap: &MapSnapshot,
    peer_names: &HashMap<String, String>,
    relay_name: Option<&str>,
    selected: Option<usize>,
) -> Vec<LocatedNode> {
    let mut nodes = Vec::new();
    if let Some(rl) = &snap.relay_location
        && valid_coords(rl.lat, rl.lon)
    {
        nodes.push(LocatedNode {
            label: relay_name.unwrap_or("relay").to_string(),
            lat: rl.lat,
            lon: rl.lon,
            pinned: true,
            selected: false,
            is_relay: true,
        });
    }

    for (i, row) in snap.peers.rows.iter().enumerate() {
        let Some(lat) = column_f64(&snap.peers, row, "location_lat") else {
            continue;
        };
        let Some(lon) = column_f64(&snap.peers, row, "location_lon") else {
            continue;
        };
        if !valid_coords(lat, lon) {
            continue;
        }
        let fp = column_text(&snap.peers, row, "fingerprint_hex").unwrap_or_default();
        let name = peer_names
            .get(&fp.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| fp.chars().take(8).collect());
        let pinned = column_text(&snap.peers, row, "pinned").is_some_and(|v| v == "1");
        nodes.push(LocatedNode {
            label: name,
            lat,
            lon,
            pinned,
            selected: selected == Some(i),
            is_relay: false,
        });
    }
    nodes
}

fn render_world_canvas(f: &mut Frame<'_>, area: Rect, points: &[LocatedNode], zoom_mode: ZoomMode) {
    let (x_bounds, y_bounds) = compute_bounds(points, zoom_mode);
    let y_span = (y_bounds[1] - y_bounds[0]).max(1.0);
    let relay = points.iter().find(|p| p.is_relay);

    let label_offsets = compute_label_offsets(points, y_span);

    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds(x_bounds)
        .y_bounds(y_bounds)
        .paint(|ctx| {
            ctx.draw(&Map {
                color: Color::DarkGray,
                resolution: MapResolution::High,
            });

            if let Some(r) = relay {
                for p in points.iter().filter(|n| !n.is_relay) {
                    let color = if p.selected {
                        Color::Yellow
                    } else if p.pinned {
                        Color::Cyan
                    } else {
                        Color::DarkGray
                    };
                    ctx.draw(&CanvasLine {
                        x1: r.lon,
                        y1: r.lat,
                        x2: p.lon,
                        y2: p.lat,
                        color,
                    });
                }
            }

            ctx.layer();

            // Non-selected peers first.
            for (p, y_off) in points.iter().zip(label_offsets.iter()) {
                if p.is_relay || p.selected {
                    continue;
                }
                let (glyph, color) = if p.pinned {
                    ("●", Color::Green)
                } else {
                    ("○", Color::Yellow)
                };
                ctx.print(
                    p.lon,
                    (p.lat + y_off).clamp(y_bounds[0], y_bounds[1]),
                    Span::styled(format!("{glyph} {}", p.label), Style::default().fg(color)),
                );
            }

            // Relay marker on top of normal peers.
            for (p, y_off) in points.iter().zip(label_offsets.iter()) {
                if !p.is_relay {
                    continue;
                }
                ctx.print(
                    p.lon,
                    (p.lat + y_off).clamp(y_bounds[0], y_bounds[1]),
                    Span::styled(
                        format!("◆ {}", p.label),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                );
            }

            // Selected peer always rendered last so cursor highlight is visible.
            for (p, y_off) in points.iter().zip(label_offsets.iter()) {
                if !p.selected {
                    continue;
                }
                ctx.print(
                    p.lon,
                    (p.lat + y_off).clamp(y_bounds[0], y_bounds[1]),
                    Span::styled(
                        format!("★ {}", p.label),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                );
            }
        });

    f.render_widget(canvas, area);
}

fn compute_label_offsets(points: &[LocatedNode], y_span: f64) -> Vec<f64> {
    let mut offsets = vec![0.0; points.len()];
    let step = y_span * 0.06;
    for i in 0..points.len() {
        let mut cluster_rank = 0usize;
        for j in 0..i {
            if (points[i].lat - points[j].lat).abs() <= 1.5
                && (points[i].lon - points[j].lon).abs() <= 1.5
            {
                cluster_rank += 1;
            }
        }
        if cluster_rank > 0 {
            let sign = if cluster_rank % 2 == 1 { 1.0 } else { -1.0 };
            #[allow(clippy::cast_precision_loss)]
            let mag = cluster_rank.div_ceil(2) as f64;
            offsets[i] = sign * mag * step;
        }
    }
    offsets
}

fn format_relay_root_line(
    snap: &MapSnapshot,
    relay: Option<&Relay>,
    relay_name: Option<&str>,
) -> String {
    relay.map_or_else(
        || "◆ relay (unknown)".to_string(),
        |r| {
            let fp_short: String = r.fp_hex.chars().take(16).collect();
            let display = relay_name.map_or_else(
                || format!("{fp_short}…"),
                |name| format!("{name} ({fp_short}…)"),
            );
            let mut s = format!("◆ relay  {display}  {}", r.addr);
            if let Some(rl) = &snap.relay_location
                && !rl.label.is_empty()
            {
                if rl.source.is_empty() {
                    let _ = write!(s, "  · {}", rl.label);
                } else {
                    let _ = write!(s, "  · {} ({})", rl.label, rl.source);
                }
            }
            s
        },
    )
}

fn format_peer_tree_line(
    peers: &CollectSink,
    row: &bowery_cli::exec::CollectedRow,
    peer_names: &HashMap<String, String>,
    is_last: bool,
) -> Line<'static> {
    let glyph = if is_last { "└── " } else { "├── " };
    let fp = column_text(peers, row, "fingerprint_hex").unwrap_or_default();
    let fp_short: String = fp.chars().take(16).collect();
    let display = peer_names
        .get(&fp.to_ascii_lowercase())
        .map_or_else(|| format!("{fp_short}…"), |n| format!("{n} ({fp_short}…)"));
    let addr = column_text(peers, row, "whisper_addr").unwrap_or_default();
    let version = column_text(peers, row, "agent_version").unwrap_or_default();
    let pinned = column_text(peers, row, "pinned").is_some_and(|v| v == "1");
    let loc_label =
        column_text(peers, row, "location_label").filter(|s| !s.is_empty() && s != "NULL");
    let loc_source =
        column_text(peers, row, "location_source").filter(|s| !s.is_empty() && s != "NULL");

    let (mark, mark_style) = if pinned {
        ("◆ ", Style::default().fg(Color::Green))
    } else {
        ("◇ ", Style::default().fg(Color::Yellow))
    };
    let mut trailer = display;
    if !addr.is_empty() {
        let _ = write!(trailer, "  {addr}");
    }
    if !version.is_empty() {
        let _ = write!(trailer, "  v{version}");
    }
    if let Some(label) = loc_label {
        if let Some(src) = loc_source {
            let _ = write!(trailer, "  · {label} ({src})");
        } else {
            let _ = write!(trailer, "  · {label}");
        }
    } else if column_f64(peers, row, "location_lat").is_some() {
        trailer.push_str("  · located");
    } else {
        trailer.push_str("  · unlocated");
    }
    if !pinned {
        trailer.push_str("  (unpinned)");
    }

    Line::from(vec![
        Span::raw(glyph.to_string()),
        Span::styled(mark.to_string(), mark_style),
        Span::raw(trailer),
    ])
}

fn build_tree(
    snap: &MapSnapshot,
    relay: Option<&Relay>,
    peer_names: &HashMap<String, String>,
    relay_name: Option<&str>,
    selected: Option<usize>,
) -> Vec<Line<'static>> {
    let root = format_relay_root_line(snap, relay, relay_name);
    let mut lines: Vec<Line<'static>> = vec![Line::from(Span::styled(
        root,
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    ))];

    if snap.peers.rows.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no peers discovered on the mesh)".to_string(),
            theme::dim(),
        )));
        return lines;
    }

    let last_idx = snap.peers.rows.len() - 1;
    for (i, row) in snap.peers.rows.iter().enumerate() {
        let line = format_peer_tree_line(&snap.peers, row, peer_names, i == last_idx);
        lines.push(if selected == Some(i) {
            line.style(theme::selected_row())
        } else {
            line
        });
    }

    let pinned_count = snap
        .peers
        .rows
        .iter()
        .filter(|r| column_text(&snap.peers, r, "pinned").is_some_and(|v| v == "1"))
        .count();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "{} peer(s) discovered, {} pinned  ·  ◆ relay/pinned  ◇ unpinned  ●/○/★ map pins",
            snap.peers.rows.len(),
            pinned_count
        ),
        theme::dim(),
    )));

    lines
}

/// Look a text value up by column name rather than position.
fn column_text(
    sink: &CollectSink,
    row: &bowery_cli::exec::CollectedRow,
    column: &str,
) -> Option<String> {
    let idx = sink.columns.iter().position(|c| c == column)?;
    let val = row.values.get(idx)?;
    val.value.as_ref()?;
    Some(crate::panes::query::render_value(val))
}

fn column_f64(
    sink: &CollectSink,
    row: &bowery_cli::exec::CollectedRow,
    column: &str,
) -> Option<f64> {
    let idx = sink.columns.iter().position(|c| c == column)?;
    match row.values.get(idx)?.value.as_ref()? {
        SqlValueKind::Real(v) => Some(*v),
        #[allow(clippy::cast_precision_loss)]
        SqlValueKind::Integer(v) => Some(*v as f64),
        SqlValueKind::Text(s) => s.parse::<f64>().ok(),
        SqlValueKind::Blob(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panes::tests::text_row;
    use bowery_proto::SqlValue;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn snapshot_with_locations() -> MapSnapshot {
        let mut r1 = text_row(&[
            "aa".repeat(32).as_str(),
            "100.1.2.3:9902",
            "0.2.0",
            "x86_64/linux",
            "1",
            "1",
            "1",
        ]);
        r1.values.push(SqlValue {
            value: Some(SqlValueKind::Real(48.9)),
        });
        r1.values.push(SqlValue {
            value: Some(SqlValueKind::Real(2.4)),
        });
        r1.values.push(SqlValue {
            value: Some(SqlValueKind::Text("Paris, FR".into())),
        });
        r1.values.push(SqlValue {
            value: Some(SqlValueKind::Text("tailscale".into())),
        });

        let mut r2 = text_row(&[
            "bb".repeat(32).as_str(),
            "100.1.2.4:9902",
            "0.2.0",
            "aarch64/linux",
            "0",
            "0",
            "0",
        ]);
        r2.values.push(SqlValue { value: None });
        r2.values.push(SqlValue { value: None });
        r2.values.push(SqlValue { value: None });
        r2.values.push(SqlValue { value: None });

        MapSnapshot {
            peers: CollectSink {
                columns: [
                    "fingerprint_hex",
                    "whisper_addr",
                    "agent_version",
                    "platform",
                    "pinned",
                    "has_role_vector",
                    "has_bloom_advert",
                    "location_lat",
                    "location_lon",
                    "location_label",
                    "location_source",
                ]
                .iter()
                .map(|c| (*c).to_string())
                .collect(),
                rows: vec![r1, r2],
            },
            relay_location: Some(MapLocation {
                lat: 25.8,
                lon: -80.2,
                label: "Miami, US".into(),
                source: "tailscale".into(),
            }),
        }
    }

    #[test]
    fn tree_distinguishes_pinned_from_discovered() {
        let lines = build_tree(
            &snapshot_with_locations(),
            None,
            &HashMap::new(),
            None,
            Some(0),
        );
        let text: String = lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.to_string()))
            .collect::<String>();
        assert!(
            text.contains("(unpinned)"),
            "unpinned peer unmarked: {text}"
        );
        assert!(text.contains("100.1.2.3:9902"), "addr missing: {text}");
        assert!(text.contains("Paris, FR"), "location label missing: {text}");
        assert!(
            text.contains("unlocated"),
            "unlocated label missing: {text}"
        );
        assert!(
            text.contains("2 peer(s) discovered, 1 pinned"),
            "summary wrong: {text}"
        );
    }

    #[test]
    fn column_lookup_is_by_name_not_position() {
        let mut s = snapshot_with_locations();
        s.peers.columns.swap(0, 4); // fingerprint_hex <-> pinned
        for r in &mut s.peers.rows {
            r.values.swap(0, 4);
        }
        let lines = build_tree(&s, None, &HashMap::new(), None, None);
        let text: String = lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.to_string()))
            .collect::<String>();
        assert!(
            text.contains("aaaaaaaaaaaaaaaa"),
            "fingerprint must still be found after a column swap: {text}"
        );
    }

    #[test]
    fn empty_snapshot_renders_without_panicking() {
        let empty = MapSnapshot {
            peers: CollectSink::default(),
            relay_location: None,
        };
        let lines = build_tree(&empty, None, &HashMap::new(), None, None);
        assert!(lines.len() >= 2, "root + empty notice");
    }

    #[test]
    fn bounds_compute_world_and_fleet_views() {
        let pts = vec![
            LocatedNode {
                label: "hawk2".into(),
                lat: 25.8,
                lon: -80.2,
                pinned: true,
                selected: false,
                is_relay: true,
            },
            LocatedNode {
                label: "otter1".into(),
                lat: 25.8,
                lon: -80.2,
                pinned: true,
                selected: false,
                is_relay: false,
            },
        ];
        assert!(!has_distinct_points(&pts));
        let (wx, wy) = compute_bounds(&pts, ZoomMode::World);
        assert!((wx[0] - WORLD_X_BOUNDS[0]).abs() < 1e-9);
        assert!((wx[1] - WORLD_X_BOUNDS[1]).abs() < 1e-9);
        assert!((wy[0] - WORLD_Y_BOUNDS[0]).abs() < 1e-9);
        assert!((wy[1] - WORLD_Y_BOUNDS[1]).abs() < 1e-9);

        let (fx, fy) = compute_bounds(&pts, ZoomMode::Fleet);
        assert!(fx[0] < -80.2 && fx[1] > -80.2);
        assert!(fy[0] < 25.8 && fy[1] > 25.8);
    }

    #[test]
    fn renders_braille_world_map_and_small_fallback() {
        let mut pane = MapPane::new();
        pane.snapshot_relay = Some(Relay {
            addr: "100.117.62.35:9902".parse().unwrap(),
            fp_hex: "4d67".repeat(16),
            pubkey_b64: String::new(),
        });
        pane.on_done(Ok(snapshot_with_locations()));

        let mut names = HashMap::new();
        names.insert("aa".repeat(32), "dartagnan".to_string());

        let mut term = Terminal::new(TestBackend::new(100, 36)).unwrap();
        term.draw(|f| pane.render(f, f.area(), &names, Some("hawk2")))
            .unwrap();
        let buf: String = term
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(buf.contains("dartagnan"), "peer name missing on map view");
        assert!(buf.contains("Miami, US"), "relay location missing");
        assert!(buf.contains("Paris, FR"), "peer location missing");
        assert!(buf.contains("fleet"), "auto-zoom should pick fleet bounds");

        pane.toggle_zoom();
        let mut term_world = Terminal::new(TestBackend::new(100, 36)).unwrap();
        term_world
            .draw(|f| pane.render(f, f.area(), &names, Some("hawk2")))
            .unwrap();
        let buf_world: String = term_world
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(
            buf_world.contains("world"),
            "toggle_zoom should switch to world"
        );

        // Small height falls back to list-only without panicking.
        let mut term_small = Terminal::new(TestBackend::new(80, 10)).unwrap();
        term_small
            .draw(|f| pane.render(f, f.area(), &names, Some("hawk2")))
            .unwrap();
    }
}
