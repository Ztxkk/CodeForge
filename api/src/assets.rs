//! The dashboard, built into the binary.

use axum::http::{StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};

include!(concat!(env!("OUT_DIR"), "/dashboard.rs"));

const MISSING: &str = "<!DOCTYPE html><html lang=\"en\"><meta charset=\"utf-8\"><title>CodeForge</title>\
    <p>This build of CodeForge contains no dashboard. Run <code>npm ci</code> and <code>npm run build</code> \
    in the directory <code>dashboard</code>, then build CodeForge again. \
    The API is available at <a href=\"/api/v1/health\">/api/v1</a>.</p>";

/// Files by name. Every other address belongs to a page of the dashboard.
pub async fn serve(uri: Uri) -> Response {
    let name = uri.path().trim_start_matches('/');
    let find = |name: &str| FILES.iter().find(|(n, _)| *n == name).map(|(_, bytes)| *bytes);
    if let Some(bytes) = find(name).filter(|_| name != "index.html") {
        // The build puts a hash of the content into these names.
        let cache = if name.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
        return ([(header::CONTENT_TYPE, media_type(name)), (header::CACHE_CONTROL, cache)], bytes).into_response();
    }
    if name.starts_with("assets/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    match find("index.html") {
        Some(bytes) => {
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], bytes)
                .into_response()
        }
        None => Html(MISSING).into_response(),
    }
}

fn media_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map_or("", |(_, extension)| extension) {
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "json" | "webmanifest" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
