//! Glossa — Every word, understood.
//!
//! A browser PDF reader with define/translate lookups. PDF bytes stay on the
//! device; only selected text reaches [`lookup`]. The reader and the lookup
//! API require an account ([`auth`]).

#[macro_use]
mod contract;
pub mod assets;
pub mod auth;
pub mod jwt;
pub mod lookup;
pub mod mailer;
pub mod oidc;
pub mod ratelimit;
pub mod sync;
pub mod sys;

use askama::Template;
use auth::{AuthDb, SessionUser};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use axum_extra::extract::cookie::CookieJar;
use ratelimit::RateLimiter;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

pub const LOOKUP_RATE_LIMIT: u32 = 60;
pub const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_BODY_BYTES: usize = 16 * 1024;

const APP_CSS_PLACEHOLDER: &str = "<!--glossa:app.css-->";
const ASSET_VERSION_PLACEHOLDER: &str = "__ASSET_VERSION__";

/// The Content-Security-Policy. `form_origin` (the authcraft provider, when
/// configured) is added to `form-action`, because "Connect authcraft" is a
/// form whose answer redirects there and browsers apply `form-action` to that
/// redirect.
pub fn content_security_policy(form_origin: Option<&str>) -> HeaderValue {
    let style_hash = assets::app_css_sha256_base64();
    let form_action = match form_origin {
        Some(origin) => format!("'self' {origin}"),
        None => "'self'".to_string(),
    };
    HeaderValue::from_str(&format!(
        "default-src 'none'; \
         script-src 'self' 'wasm-unsafe-eval'; \
         worker-src 'self'; connect-src 'self'; \
         style-src 'self' 'sha256-{style_hash}'; \
         img-src 'self' data: blob:; font-src 'self' data:; \
         media-src https://api.dictionaryapi.dev; form-action {form_action}; \
         frame-ancestors 'none'; base-uri 'none'"
    ))
    .expect("CSP is visible ASCII")
}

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
    pub auth: AuthDb,
    pub sync: sync::SyncDb,
    /// "Sign in with authcraft", when configured ([`oidc`]).
    pub authcraft: Option<oidc::Authcraft>,
    csp: HeaderValue,
}

impl AppState {
    /// Build the HTTP client and open SQLite accounts at `data_dir/glossa.db`.
    pub fn try_new(
        data_dir: impl AsRef<Path>,
        secure_cookies: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let data_dir = data_dir.as_ref();
        std::fs::create_dir_all(data_dir)?;
        let db = data_dir.join("glossa.db");
        let auth = AuthDb::open(&db, secure_cookies)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        let sync =
            sync::SyncDb::open(&db).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            http,
            lookup: lookup::LookupEndpoints::default(),
            auth,
            sync,
            authcraft: None,
            csp: content_security_policy(None),
        })
    }

    /// Enables "Sign in with authcraft" (identity table in `data_dir/glossa.db`).
    pub fn with_authcraft(
        mut self,
        data_dir: impl AsRef<Path>,
        cfg: oidc::AuthcraftConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let authcraft =
            oidc::Authcraft::open(cfg, &data_dir.as_ref().join("glossa.db"), self.http.clone())?;
        self.csp = content_security_policy(Some(&authcraft.origin()));
        self.authcraft = Some(authcraft);
        Ok(self)
    }
}

#[derive(Template)]
#[template(path = "reader.html")]
struct ReaderTemplate<'a> {
    languages: &'static [lookup::Language],
    name: &'a str,
    csrf: &'a str,
}

/// Full router: health, assets, and account pages are public; the reader
/// and the lookup API need a session.
///
/// ```
/// use glossa::{app, AppState};
/// use axum::body::Body;
/// use axum::http::{Request, StatusCode};
/// use tower::ServiceExt;
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let dir = std::env::temp_dir().join(format!("glossa-doctest-{}", std::process::id()));
/// let _ = std::fs::remove_dir_all(&dir);
/// let response = app(AppState::try_new(&dir, false).unwrap())
///     .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
///     .await
///     .unwrap();
/// assert_eq!(response.status(), StatusCode::OK);
/// let _ = std::fs::remove_dir_all(&dir);
/// # });
/// ```
pub fn app(state: AppState) -> Router {
    let api = lookup::router(state.http.clone(), state.lookup.clone())
        .layer(middleware::from_fn_with_state(
            RateLimiter::new(LOOKUP_RATE_LIMIT, RATE_WINDOW),
            ratelimit::limit,
        ))
        .merge(sync::router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_api,
        ));
    let pages = Router::new()
        .route("/", get(reader))
        .merge(oidc::account_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth_middleware,
        ));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/static/{*path}", get(assets::static_asset))
        .route("/favicon.svg", get(assets::favicon))
        .merge(auth::routes())
        .merge(oidc::routes())
        .merge(pages)
        .nest("/api", api)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::map_response_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

/// Like [`auth::require_auth_middleware`], but answers `fetch` calls with a
/// 401 JSON body instead of a redirect.
async fn require_auth_api(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let jar = CookieJar::from_headers(req.headers());
    match auth::session_from_jar(&state.auth, &jar) {
        Some(session) => {
            req.extensions_mut().insert(session);
            next.run(req).await
        }
        None => (
            StatusCode::UNAUTHORIZED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({ "status": "error", "error": "signed out" })),
        )
            .into_response(),
    }
}

async fn security_headers(State(state): State<AppState>, mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, state.csp.clone());
    for (name, value) in SECURITY_HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}

/// Render a template, or log and return 500.
///
/// Substitutes the inlined stylesheet and asset-version placeholders so every
/// page shares one CSS copy without a render-blocking request.
pub(crate) fn render(template: impl Template) -> Response {
    match template.render() {
        Ok(body) => {
            static STYLE: LazyLock<String> =
                LazyLock::new(|| format!("<style>{}</style>", assets::APP_CSS));
            let body = body
                .replace(APP_CSS_PLACEHOLDER, &STYLE)
                .replace(ASSET_VERSION_PLACEHOLDER, assets::ASSET_VERSION);
            Html(body).into_response()
        }
        Err(error) => {
            eprintln!("template render failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The reader shows who is signed in and carries their CSRF token, so it is
/// rendered per request and never cached.
async fn reader(Extension(session): Extension<SessionUser>) -> Response {
    let mut response = render(ReaderTemplate {
        languages: lookup::LANGUAGES,
        name: &session.user.name,
        csrf: &session.csrf,
    });
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}
