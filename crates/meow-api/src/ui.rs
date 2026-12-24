use axum::response::Html;

const UI_HTML: &str = include_str!("../static/index.html");

pub async fn serve_ui() -> Html<&'static str> {
    Html(UI_HTML)
}

/// Operator console for the residential edge gateway (`/gateway`), mounted
/// only in builds with the `iroh` feature. Like `/ui`, the shell itself is
/// unauthenticated: it locks behind the controller API secret and sends it as
/// `Authorization: Bearer` on every `/api/iroh/*` call.
#[cfg(feature = "iroh")]
const GATEWAY_HTML: &str = include_str!("../static/gateway.html");

#[cfg(feature = "iroh")]
pub async fn serve_gateway() -> Html<&'static str> {
    Html(GATEWAY_HTML)
}
