//! Platform operator console (`/console`) shipped as a single static HTML
//! shell with the controller binary.
//!
//! The shell itself carries no data and is served unauthenticated, matching
//! the gateway console in `meow-api`: the operator enters an RBAC Bearer token
//! (kept in `sessionStorage` only) and every `/api/v1/billing/*` call is
//! authenticated and authorized by the existing billing router. No new API
//! surface is added here.

use axum::response::Html;
use axum::routing::get;
use axum::Router;

const CONSOLE_HTML: &str = include_str!("../static/console.html");

pub async fn serve_console() -> Html<&'static str> {
    Html(CONSOLE_HTML)
}

/// Router for the operator console. Mount with `Router::merge` in the
/// controller runtime alongside the control-plane and billing routers.
pub fn console_router() -> Router {
    Router::new()
        .route("/console", get(serve_console))
        .route("/console/", get(serve_console))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn console_shell_is_served_unauthenticated() {
        let app = console_router();
        for uri in ["/console", "/console/"] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{uri}");
            let content_type = res
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                content_type.starts_with("text/html"),
                "{uri}: {content_type}"
            );
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(body.contains("平台运营后台"), "{uri} missing title");
            assert!(body.contains("/api/v1/billing/"), "{uri} missing API usage");
        }
    }
}
