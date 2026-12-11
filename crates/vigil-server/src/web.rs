//! Serves the React UI built from `web/` (`npm run build` → `web/dist`).
//!
//! Any path that is not an API route or a file falls back to `index.html`,
//! so client-side routes like `/events/EVT-0001` work on reload.
//! `VIGIL_WEB_DIR` overrides the directory (default `web/dist`, relative to
//! the working directory).

use std::path::PathBuf;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::Html;
use axum::routing::any;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::{info, warn};

pub fn web_dir() -> PathBuf {
    std::env::var("VIGIL_WEB_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("web/dist"))
}

/// Adds the UI as the router's fallback. Unknown `/api/...` paths get a 404
/// instead of the HTML page.
pub fn with_ui<S: Clone + Send + Sync + 'static>(router: Router<S>) -> Router<S> {
    let router = router.route("/api/{*rest}", any(|| async { (StatusCode::NOT_FOUND, "no such API route") }));
    let dir = web_dir();
    let index = dir.join("index.html");
    if !index.is_file() {
        warn!(dir = %dir.display(), "web UI not built; run `npm run build` in web/");
        return router.fallback(|| async { (StatusCode::NOT_FOUND, Html(MISSING)) });
    }
    info!(dir = %dir.display(), "serving web UI");
    // index.html must be re-read on each visit so a new build shows up;
    // hashed files under assets/ can be cached forever.
    let index = ServeFile::new(index);
    let serve = ServeDir::new(&dir).append_index_html_on_directories(false).fallback(index.clone());
    let no_cache = SetResponseHeaderLayer::if_not_present(header::CACHE_CONTROL, header::HeaderValue::from_static("no-cache"));
    let assets = ServeDir::new(dir.join("assets"));
    let immutable = SetResponseHeaderLayer::overriding(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    router
        .nest_service("/assets", tower::ServiceBuilder::new().layer(immutable).service(assets))
        .fallback_service(tower::ServiceBuilder::new().layer(no_cache).service(serve))
}

const MISSING: &str = "<!doctype html><meta charset=utf-8><title>Vigil</title>\
<p>웹 화면이 아직 빌드되지 않았습니다. <code>web/</code>에서 <code>npm run build</code>를 실행하세요.\
 예전 화면은 <a href=/legacy>/legacy</a>에 있습니다.</p>";

