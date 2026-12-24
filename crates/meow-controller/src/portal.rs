//! Contributor portal (`/portal`) shipped as a single static HTML shell with
//! the controller binary.
//!
//! The shell carries no data and is served unauthenticated: a contributor
//! enters the read-only wallet token (`wlt-…`) handed to the desktop GUI on
//! join (kept in `sessionStorage` only), and every call is scoped and
//! authenticated by the wallet endpoints in `meow-billing`. The portal never
//! uses operator RBAC tokens and never touches admin-only routes.

use axum::response::Html;
use axum::routing::get;
use axum::Router;

const PORTAL_HTML: &str = include_str!("../static/portal.html");

pub async fn serve_portal() -> Html<&'static str> {
    Html(PORTAL_HTML)
}

/// Router for the contributor portal. Mount with `Router::merge` in the
/// controller runtime alongside the control-plane and billing routers.
pub fn portal_router() -> Router {
    Router::new()
        .route("/portal", get(serve_portal))
        .route("/portal/", get(serve_portal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn portal_shell_is_served_unauthenticated() {
        let app = portal_router();
        for uri in ["/portal", "/portal/"] {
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
            assert!(body.contains("贡献者门户"), "{uri} missing title");
            assert!(
                body.contains("/api/v1/billing/wallet/"),
                "{uri} missing API usage"
            );
            // The portal must not reference operator-only billing routes.
            assert!(
                !body.contains("/api/v1/billing/invites"),
                "{uri} leaks admin API"
            );
        }
    }
}
