//! The browser console, compiled into the binary.
//!
//! `include_str!` rather than a directory read at runtime: the binary
//! is scp'd to whichever box holds the operator key, and a console
//! that needs its asset directory copied alongside it is a console
//! that will one day be served half-missing. It also means there is
//! nothing on disk next to the key for a local process to rewrite.

pub(crate) const INDEX_HTML: &str = include_str!("../web/index.html");
pub(crate) const APP_CSS: &str = include_str!("../web/app.css");
pub(crate) const WORLD_JS: &str = include_str!("../web/world.js");
pub(crate) const APP_JS: &str = include_str!("../web/app.js");

#[cfg(test)]
mod tests {
    use super::*;

    /// The page fetches nothing from anywhere.
    ///
    /// An operator investigating a compromise must not announce to a
    /// third party the moment they opened an alert, and the host may
    /// have no route out at all — which is a normal state for the
    /// machines this watches. The notification email holds the same
    /// line for the same reasons; this is that rule applied to the
    /// console.
    #[test]
    fn nothing_in_the_page_reaches_off_the_box() {
        for (what, text) in [
            ("index.html", INDEX_HTML),
            ("app.css", APP_CSS),
            ("world.js", WORLD_JS),
            ("app.js", APP_JS),
        ] {
            // The SVG and XHTML namespaces are identifiers, not
            // addresses: `createElementNS` compares them as strings
            // and no browser ever resolves them. Stripping them keeps
            // the check honest rather than forcing the code to avoid
            // spelling a namespace correctly.
            let lower = text
                .to_ascii_lowercase()
                .replace("http://www.w3.org/2000/svg", "")
                .replace("http://www.w3.org/1999/xhtml", "");
            for probe in [
                "http://",
                "https://",
                "//cdn",
                "fonts.googleapis",
                "unpkg",
                "jsdelivr",
                "cdnjs",
                "@import url(",
            ] {
                assert!(
                    !lower.contains(probe),
                    "{what} reaches off the box: found {probe:?}"
                );
            }
        }
    }

    /// Every pane the terminal console has, the browser has.
    #[test]
    fn the_panes_match_the_terminal_console() {
        for pane in [
            "query", "alerts", "mesh", "audit", "peers", "silences", "doctor", "chat", "help",
        ] {
            assert!(
                INDEX_HTML.contains(&format!("data-pane=\"{pane}\"")),
                "no {pane} pane in the page"
            );
        }
    }

    /// The Hunt pane is the one the browser has and the terminal does
    /// not.
    ///
    /// Kept out of `the_panes_match_the_terminal_console` deliberately:
    /// that test is about parity and this is a deliberate addition, so
    /// folding it in would quietly redefine what parity means.
    #[test]
    fn the_hunt_pane_exists_and_is_wired() {
        assert!(INDEX_HTML.contains("data-pane=\"hunt\""), "no hunt pane");
        assert!(
            APP_JS.contains("/api/hunts"),
            "the hunt pane never loads any"
        );
        assert!(
            APP_JS.contains("fillHunt"),
            "a hunt must be rendered before it runs against every host"
        );
    }

    /// The assets are actually wired, not empty files that compile.
    #[test]
    fn the_assets_are_not_empty() {
        assert!(INDEX_HTML.contains("<html"), "index is not a document");
        assert!(APP_CSS.len() > 500, "stylesheet looks empty");
        assert!(WORLD_JS.len() > 10_000, "world coastlines look empty");
        assert!(
            WORLD_JS.contains("WORLD_LAND_PATH"),
            "world.js does not define WORLD_LAND_PATH"
        );
        assert!(APP_JS.contains("fetch("), "the page never talks to the API");
    }

    /// The mesh world map is wired offline with no innerHTML assignments.
    #[test]
    fn the_mesh_world_map_is_wired() {
        assert!(
            INDEX_HTML.contains("/world.js"),
            "index.html must load /world.js"
        );
        assert!(
            INDEX_HTML.contains("id=\"mesh-view-map\""),
            "missing world map view toggle"
        );
        assert!(
            INDEX_HTML.contains("id=\"mesh-view-graph\""),
            "missing topology graph view toggle"
        );
        assert!(
            INDEX_HTML.contains("id=\"mesh-unlocated\""),
            "missing unlocated nodes bar"
        );
        assert!(
            APP_JS.contains("drawWorldMap"),
            "app.js missing drawWorldMap"
        );
        assert!(
            APP_JS.contains("WORLD_LAND_PATH"),
            "app.js does not reference WORLD_LAND_PATH"
        );
        assert!(
            !APP_JS.contains(".innerHTML"),
            "app.js must not assign to .innerHTML"
        );
    }

    /// The Chat pane is wired to `/api/chat` with no innerHTML assignments.
    #[test]
    fn the_chat_pane_is_wired() {
        for id in [
            "id=\"c-log\"",
            "id=\"c-input\"",
            "id=\"c-send\"",
            "id=\"c-backend\"",
        ] {
            assert!(INDEX_HTML.contains(id), "index.html missing {id}");
        }
        assert!(
            !INDEX_HTML.contains("Not wired in this build"),
            "stale placeholder notice still present in index.html"
        );
        assert!(APP_JS.contains("/api/chat"), "app.js must call /api/chat");
        assert!(
            !APP_JS.contains(".innerHTML"),
            "app.js must not assign to .innerHTML"
        );
    }
}
