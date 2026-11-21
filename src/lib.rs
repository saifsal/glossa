//! Glossa — Every word, understood.
//!
//! A browser PDF reader with define/translate lookups. PDF bytes stay on the
//! device; only selected text reaches [`lookup`].

#[macro_use]
mod contract;
pub mod assets;
pub mod lookup;
pub mod ratelimit;

use askama::Template;
use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use ratelimit::RateLimiter;
use std::sync::LazyLock;
use std::time::Duration;

pub const LOOKUP_RATE_LIMIT: u32 = 60;
pub const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_BODY_BYTES: usize = 16 * 1024;

const APP_CSS_PLACEHOLDER: &str = "<!--glossa:app.css-->";
const ASSET_VERSION_PLACEHOLDER: &str = "__ASSET_VERSION__";

static CONTENT_SECURITY_POLICY: LazyLock<HeaderValue> = LazyLock::new(|| {
    let style_hash = assets::app_css_sha256_base64();
    HeaderValue::from_str(&format!(
        "default-src 'none'; \
         script-src 'self' 'wasm-unsafe-eval'; \
         worker-src 'self'; connect-src 'self'; \
         style-src 'self' 'sha256-{style_hash}'; \
         img-src 'self' data: blob:; font-src 'self' data:; \
         media-src https://api.dictionaryapi.dev; form-action 'self'; \
         frame-ancestors 'none'; base-uri 'none'"
    ))
    .expect("CSP is visible ASCII")
});

const SECURITY_HEADERS: [(&str, &str); 5] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    ),
];

#[derive(Clone)]
pub struct AppState {
    pub http: reqwest::Client,
    pub lookup: lookup::LookupEndpoints,
}

impl AppState {
    pub fn try_new() -> Result<Self, Box<dyn std::error::Error>> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            http,
            lookup: lookup::LookupEndpoints::default(),
        })
    }
}

#[derive(Template)]
#[template(path = "reader.html")]
struct ReaderTemplate {
    languages: &'static [lookup::Language],
}

/// Full router: health, assets, reader, and lookup APIs.
///
/// ```
/// use glossa::{app, AppState};
/// use axum::body::Body;
/// use axum::http::{Request, StatusCode};
/// use tower::ServiceExt;
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let response = app(AppState::try_new().unwrap())
///     .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
///     .await
///     .unwrap();
/// assert_eq!(response.status(), StatusCode::OK);
/// # });
/// ```
pub fn app(state: AppState) -> Router {
    let api = lookup::router(state.http, state.lookup).layer(middleware::from_fn_with_state(
        RateLimiter::new(LOOKUP_RATE_LIMIT, RATE_WINDOW),
        ratelimit::limit,
    ));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/", get(reader))
        .route("/static/{*path}", get(assets::static_asset))
        .route("/favicon.svg", get(assets::favicon))
        .nest("/api", api)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::map_response(security_headers))
}

async fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        CONTENT_SECURITY_POLICY.clone(),
    );
    for (name, value) in SECURITY_HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}

/// The reader page has no per-request data, so it is rendered once.
static READER_HTML: LazyLock<Option<String>> = LazyLock::new(|| {
    let template = ReaderTemplate {
        languages: lookup::LANGUAGES,
    };
    match template.render() {
        Ok(body) => Some(
            body.replace(
                APP_CSS_PLACEHOLDER,
                &format!("<style>{}</style>", assets::APP_CSS),
            )
            .replace(ASSET_VERSION_PLACEHOLDER, assets::ASSET_VERSION),
        ),
        Err(error) => {
            eprintln!("template render failed: {error}");
            None
        }
    }
});

async fn reader() -> Response {
    match READER_HTML.as_deref() {
        Some(body) => Html(body).into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
