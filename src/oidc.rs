//! "Sign in with authcraft": an OpenID Connect relying party for
//! <https://authcraft.accumu.cc>.
//!
//! - Authorization code flow with PKCE (S256), `state`, and `nonce`. Each
//!   flow's `state` is bound to this browser by a short-lived
//!   `glossa_oidc` cookie, so a callback started elsewhere is refused.
//! - glossa authenticates to the token endpoint with `private_key_jwt`
//!   (RFC 7523): an Ed25519 key whose public half is registered with
//!   authcraft. No shared secret exists.
//! - The ID token is verified against the provider's JWKS (EdDSA, `kid`) and
//!   its `iss`, `aud`, `exp`, `iat`, and `nonce`; the authorization response
//!   must carry RFC 9207 `iss`.
//! - Accounts are never created or matched by email. A signed-in user
//!   connects authcraft from the account page; afterwards "Sign in with
//!   authcraft" finds the account by `(issuer, sub)`.
//!
//! Sessions are started with the same rows and token format as
//! [`crate::auth`], which is shared with accumu.cc and is not changed here;
//! `tests/oidc.rs` checks that `auth` accepts them.

use crate::auth::{self, constant_time_eq, SessionUser};
use crate::jwt;
use crate::AppState;
use askama::Template;
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Form, Router};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use ring::signature::Ed25519KeyPair;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a started sign-in may take.
const FLOW_SECS: i64 = 10 * 60;
/// Lifetime of a client assertion.
const ASSERTION_SECS: i64 = 60;
/// Accepted clock difference for `iat`.
const CLOCK_SKEW_SECS: i64 = 120;
/// Same as `auth::SESSION_DAYS` (private there): sessions last 14 days.
const SESSION_SECS: i64 = 14 * 86400;
/// Minimum time between JWKS refreshes triggered by an unknown `kid`.
const JWKS_REFRESH_SECS: i64 = 60;
const FLOW_COOKIE: &str = "glossa_oidc";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_b64url(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("OS random source");
    jwt::b64url_encode(&buf)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Settings for [`Authcraft`].
pub struct AuthcraftConfig {
    /// The provider's issuer, e.g. `https://authcraft.accumu.cc`.
    pub issuer: String,
    /// This app's client ID at the provider.
    pub client_id: String,
    /// The registered redirect URI (`<public url>/auth/authcraft/callback`).
    pub redirect_uri: String,
    /// Ed25519 PKCS#8 private key registered as `private_key_jwt` (v2 as
    /// written by `--authcraft-keygen`, or v1 as written by
    /// `openssl genpkey -algorithm ed25519 -outform DER`). PEM
    /// (`BEGIN PRIVATE KEY`) is also accepted and decoded to DER.
    pub signing_key_pkcs8: Vec<u8>,
    /// Mark the flow cookie Secure.
    pub secure_cookies: bool,
}

struct Provider {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    keys: HashMap<String, Vec<u8>>,
    keys_fetched_at: i64,
}

#[derive(Clone, Debug)]
enum Intent {
    Login,
    Link { user_id: i64 },
}

struct Pending {
    intent: Intent,
    nonce: String,
    code_verifier: String,
    browser_hash: String,
    created_at: i64,
}

/// The identity authcraft vouched for in a verified ID token.
#[derive(Debug, Clone)]
pub struct Identity {
    pub subject: String,
    pub email: Option<String>,
}

/// Why a sign-in failed; the message is safe to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcError {
    Expired,
    Denied,
    Provider,
    NotLinked,
    LinkedElsewhere,
    AlreadyLinked,
    Unverified,
    SignedOut,
}

impl OidcError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Expired => "This sign-in expired or was started in another browser. Try again.",
            Self::Denied => "authcraft did not complete the sign-in.",
            Self::Provider => "authcraft could not be reached or answered unexpectedly. Try again later.",
            Self::NotLinked => "No Glossa account is connected to this authcraft account yet. Log in with your email and password, then connect authcraft from your account page.",
            Self::LinkedElsewhere => "This authcraft account is already connected to another Glossa account.",
            Self::AlreadyLinked => "This Glossa account is already connected to authcraft. Disconnect it first.",
            Self::Unverified => "Confirm your Glossa email address first.",
            Self::SignedOut => "Log in to Glossa first, then connect authcraft from your account page.",
        }
    }
}

struct Inner {
    cfg: AuthcraftConfig,
    key: Ed25519KeyPair,
    kid: String,
    http: reqwest::Client,
    conn: Mutex<Connection>,
    provider: RwLock<Option<Arc<Provider>>>,
    pending: Mutex<HashMap<String, Pending>>,
}

/// The relying party. Clones share state.
#[derive(Clone)]
pub struct Authcraft {
    inner: Arc<Inner>,
}

impl Authcraft {
    /// Opens the identity table in `db` (glossa.db) and loads the key.
    pub fn open(cfg: AuthcraftConfig, db: &Path, http: reqwest::Client) -> Result<Self, String> {
        let issuer_ok = cfg.issuer.starts_with("https://")
            || cfg.issuer.starts_with("http://127.0.0.1")
            || cfg.issuer.starts_with("http://localhost");
        if !issuer_ok || cfg.issuer.ends_with('/') {
            return Err(format!(
                "authcraft issuer must be https without a trailing slash: {}",
                cfg.issuer
            ));
        }
        // v1 documents (OpenSSL) carry no public key to cross-check; v2 ones
        // are still checked. PEM from a bare `openssl genpkey` is normalised.
        let der = pkcs8_der(&cfg.signing_key_pkcs8)?;
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map_err(|_| "authcraft key: not an Ed25519 PKCS#8 key".to_string())?;
        let kid = jwt::public_jwk(&key)["kid"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let conn = Connection::open(db).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "
            PRAGMA foreign_keys=ON;
            PRAGMA busy_timeout=5000;
            CREATE TABLE IF NOT EXISTS oidc_identities (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                issuer TEXT NOT NULL,
                subject TEXT NOT NULL,
                email TEXT,
                linked_at INTEGER NOT NULL,
                PRIMARY KEY (issuer, subject),
                UNIQUE (user_id, issuer)
            );
            ",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                key,
                kid,
                http,
                conn: Mutex::new(conn),
                provider: RwLock::new(None),
                pending: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// The public JWK to register with authcraft for this client.
    pub fn public_jwk(&self) -> Value {
        jwt::public_jwk(&self.inner.key)
    }

    /// The provider's issuer.
    pub fn issuer(&self) -> &str {
        &self.inner.cfg.issuer
    }

    /// The provider origin, for CSP `form-action`.
    pub fn origin(&self) -> String {
        let issuer = &self.inner.cfg.issuer;
        match issuer
            .find("://")
            .and_then(|i| issuer[i + 3..].find('/').map(|j| i + 3 + j))
        {
            Some(end) => issuer[..end].to_owned(),
            None => issuer.clone(),
        }
    }

    // ---- provider metadata ----

    async fn fetch_json(&self, url: &str) -> Result<Value, OidcError> {
        let response = self
            .inner
            .http
            .get(url)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|_| OidcError::Provider)?;
        if !response.status().is_success() {
            return Err(OidcError::Provider);
        }
        response.json().await.map_err(|_| OidcError::Provider)
    }

    /// Discovery (OIDC Discovery 1.0) and JWKS, cached. `refresh_keys`
    /// re-fetches the JWKS when it is older than [`JWKS_REFRESH_SECS`].
    async fn provider(&self, refresh_keys: bool) -> Result<Arc<Provider>, OidcError> {
        let cached = self.inner.provider.read().ok().and_then(|p| p.clone());
        if let Some(p) = &cached {
            if !refresh_keys || now() - p.keys_fetched_at < JWKS_REFRESH_SECS {
                return Ok(p.clone());
            }
        }
        let (authorization_endpoint, token_endpoint, jwks_uri) = match &cached {
            Some(p) => (
                p.authorization_endpoint.clone(),
                p.token_endpoint.clone(),
                p.jwks_uri.clone(),
            ),
            None => {
                let issuer = &self.inner.cfg.issuer;
                let doc = self
                    .fetch_json(&format!("{issuer}/.well-known/openid-configuration"))
                    .await?;
                // OIDC Discovery §4.3: the issuer must match exactly.
                if doc.get("issuer").and_then(Value::as_str) != Some(issuer.as_str()) {
                    return Err(OidcError::Provider);
                }
                let field = |name: &str| {
                    doc.get(name)
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or(OidcError::Provider)
                };
                (
                    field("authorization_endpoint")?,
                    field("token_endpoint")?,
                    field("jwks_uri")?,
                )
            }
        };
        let jwks = self.fetch_json(&jwks_uri).await?;
        let provider = Arc::new(Provider {
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
            keys: jwt::ed25519_keys(&jwks),
            keys_fetched_at: now(),
        });
        if let Ok(mut slot) = self.inner.provider.write() {
            *slot = Some(provider.clone());
        }
        Ok(provider)
    }

    // ---- the flow ----

    /// Starts a sign-in: returns the authorization URL and the raw browser
    /// binding value for the flow cookie.
    async fn start(&self, intent: Intent) -> Result<(String, String), OidcError> {
        let provider = self.provider(false).await?;
        let state = random_b64url(16);
        let nonce = random_b64url(16);
        let code_verifier = random_b64url(32);
        let browser = random_b64url(16);
        let challenge = jwt::b64url_encode(&Sha256::digest(code_verifier.as_bytes()));
        {
            let mut pending = self.inner.pending.lock().map_err(|_| OidcError::Provider)?;
            let cutoff = now() - FLOW_SECS;
            pending.retain(|_, p| p.created_at > cutoff);
            pending.insert(
                state.clone(),
                Pending {
                    intent,
                    nonce: nonce.clone(),
                    code_verifier,
                    browser_hash: hex(&Sha256::digest(browser.as_bytes())),
                    created_at: now(),
                },
            );
        }
        let cfg = &self.inner.cfg;
        let mut url = reqwest::Url::parse(&provider.authorization_endpoint)
            .map_err(|_| OidcError::Provider)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &cfg.client_id)
            .append_pair("redirect_uri", &cfg.redirect_uri)
            .append_pair("scope", "openid email profile")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok((url.to_string(), browser))
    }

    fn client_assertion(&self, audience: &str) -> String {
        let cfg = &self.inner.cfg;
        let now = now();
        jwt::sign_compact(
            &self.inner.key,
            &serde_json::json!({
                "alg": "EdDSA",
                "kid": self.inner.kid,
                "typ": "client-authentication+jwt",
            }),
            &serde_json::json!({
                "iss": cfg.client_id,
                "sub": cfg.client_id,
                "aud": audience,
                "jti": random_b64url(16),
                "iat": now,
                "exp": now + ASSERTION_SECS,
            }),
        )
    }

    /// Exchanges the code and verifies the ID token.
    async fn redeem(&self, code: &str, pending: &Pending) -> Result<Identity, OidcError> {
        let provider = self.provider(false).await?;
        let cfg = &self.inner.cfg;
        let assertion = self.client_assertion(&cfg.issuer);
        let response = self
            .inner
            .http
            .post(&provider.token_endpoint)
            .timeout(Duration::from_secs(10))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &cfg.redirect_uri),
                ("client_id", &cfg.client_id),
                ("code_verifier", &pending.code_verifier),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &assertion),
            ])
            .send()
            .await
            .map_err(|_| OidcError::Provider)?;
        if !response.status().is_success() {
            return Err(OidcError::Provider);
        }
        let body: Value = response.json().await.map_err(|_| OidcError::Provider)?;
        let id_token = body
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or(OidcError::Provider)?;
        self.verify_id_token(id_token, &pending.nonce).await
    }

    async fn verify_id_token(&self, token: &str, nonce: &str) -> Result<Identity, OidcError> {
        let mut provider = self.provider(false).await?;
        let mut verified = jwt::verify_eddsa(token, &provider.keys);
        if verified == Err(jwt::JwtError::UnknownKey) {
            // The provider may have rotated its key.
            provider = self.provider(true).await?;
            verified = jwt::verify_eddsa(token, &provider.keys);
        }
        let (_, claims) = verified.map_err(|_| OidcError::Provider)?;
        let cfg = &self.inner.cfg;
        let s = |name: &str| claims.get(name).and_then(Value::as_str);
        let n = |name: &str| claims.get(name).and_then(Value::as_i64);
        let aud_ok = match claims.get("aud") {
            Some(Value::String(a)) => *a == cfg.client_id,
            Some(Value::Array(list)) => {
                list.iter().any(|a| a.as_str() == Some(&cfg.client_id))
                    && (list.len() == 1 || s("azp") == Some(&cfg.client_id))
            }
            _ => false,
        };
        let now = now();
        let ok = s("iss") == Some(&cfg.issuer)
            && aud_ok
            && n("exp").is_some_and(|exp| exp > now)
            && n("iat").is_some_and(|iat| iat <= now + CLOCK_SKEW_SECS)
            && s("nonce").is_some_and(|got| constant_time_eq(got, nonce))
            && s("sub").is_some_and(|sub| !sub.is_empty() && sub.len() <= 255);
        if !ok {
            return Err(OidcError::Provider);
        }
        Ok(Identity {
            subject: s("sub").unwrap_or_default().to_owned(),
            email: s("email").map(str::to_owned),
        })
    }

    // ---- accounts ----

    /// The authcraft identity connected to `user_id`, if any.
    pub fn linked_identity(&self, user_id: i64) -> Option<Identity> {
        let conn = self.inner.conn.lock().ok()?;
        conn.query_row(
            "SELECT subject, email FROM oidc_identities WHERE user_id = ?1 AND issuer = ?2",
            params![user_id, self.inner.cfg.issuer],
            |r| {
                Ok(Identity {
                    subject: r.get(0)?,
                    email: r.get(1)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    fn link(&self, user_id: i64, identity: &Identity) -> Result<(), OidcError> {
        let conn = self.inner.conn.lock().map_err(|_| OidcError::Provider)?;
        let issuer = &self.inner.cfg.issuer;
        let owner: Option<i64> = conn
            .query_row(
                "SELECT user_id FROM oidc_identities WHERE issuer = ?1 AND subject = ?2",
                params![issuer, identity.subject],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| OidcError::Provider)?;
        match owner {
            Some(id) if id == user_id => return Ok(()),
            Some(_) => return Err(OidcError::LinkedElsewhere),
            None => {}
        }
        conn.execute(
            "INSERT INTO oidc_identities (user_id, issuer, subject, email, linked_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![user_id, issuer, identity.subject, identity.email, now()],
        )
        .map_err(|_| OidcError::AlreadyLinked)?;
        Ok(())
    }

    /// Disconnects authcraft from `user_id`.
    pub fn unlink(&self, user_id: i64) -> Result<(), OidcError> {
        let conn = self.inner.conn.lock().map_err(|_| OidcError::Provider)?;
        conn.execute(
            "DELETE FROM oidc_identities WHERE user_id = ?1 AND issuer = ?2",
            params![user_id, self.inner.cfg.issuer],
        )
        .map_err(|_| OidcError::Provider)?;
        Ok(())
    }

    /// Starts a glossa session for the account linked to `identity`; returns
    /// the raw session cookie value. Same rows and token format as
    /// `auth::start_session`.
    fn login(&self, identity: &Identity) -> Result<String, OidcError> {
        let conn = self.inner.conn.lock().map_err(|_| OidcError::Provider)?;
        let row: Option<(i64, bool)> = conn
            .query_row(
                "SELECT u.id, u.email_verified_at IS NOT NULL
                 FROM oidc_identities i JOIN users u ON u.id = i.user_id
                 WHERE i.issuer = ?1 AND i.subject = ?2",
                params![self.inner.cfg.issuer, identity.subject],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| OidcError::Provider)?;
        let (user_id, verified) = row.ok_or(OidcError::NotLinked)?;
        if !verified {
            return Err(OidcError::Unverified);
        }
        let mut raw = [0u8; 32];
        let mut csrf = [0u8; 16];
        getrandom::fill(&mut raw).expect("OS random source");
        getrandom::fill(&mut csrf).expect("OS random source");
        let (raw, csrf) = (hex(&raw), hex(&csrf));
        let now = now();
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])
            .map_err(|_| OidcError::Provider)?;
        conn.execute(
            "INSERT INTO sessions (user_id, token_hash, csrf, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                user_id,
                hex(&Sha256::digest(raw.as_bytes())),
                csrf,
                now + SESSION_SECS
            ],
        )
        .map_err(|_| OidcError::Provider)?;
        Ok(raw)
    }

    fn take_pending(&self, state: &str, browser: Option<&str>) -> Result<Pending, OidcError> {
        let pending = self
            .inner
            .pending
            .lock()
            .map_err(|_| OidcError::Provider)?
            .remove(state)
            .ok_or(OidcError::Expired)?;
        let browser_ok = browser.is_some_and(|b| {
            constant_time_eq(&hex(&Sha256::digest(b.as_bytes())), &pending.browser_hash)
        });
        if !browser_ok || now() - pending.created_at > FLOW_SECS {
            return Err(OidcError::Expired);
        }
        Ok(pending)
    }

    fn flow_cookie(&self, value: String, max_age: i64) -> Cookie<'static> {
        let mut cookie = Cookie::build((FLOW_COOKIE, value))
            .path("/auth/authcraft")
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(cookie::time::Duration::seconds(max_age))
            .build();
        if self.inner.cfg.secure_cookies {
            cookie.set_secure(true);
        }
        cookie
    }
}

// ---- HTTP ----

#[derive(Template)]
#[template(path = "account.html")]
struct AccountTemplate<'a> {
    name: &'a str,
    email: &'a str,
    csrf: &'a str,
    enabled: bool,
    connected: Option<String>,
    notice: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "notice.html")]
struct NoticeTemplate<'a> {
    title: &'a str,
    message: &'a str,
}

fn notice(status: StatusCode, title: &str, message: &str) -> Response {
    let mut response = crate::render(NoticeTemplate { title, message });
    *response.status_mut() = status;
    response
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}

/// Public routes: the sign-in start and the callback.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/authcraft", get(login_start))
        .route("/auth/authcraft/callback", get(callback))
}

/// Routes that need a session (mounted behind `auth::require_auth_middleware`).
pub fn account_routes() -> Router<AppState> {
    Router::new()
        .route("/account", get(account))
        .route("/auth/authcraft/link", post(link_start))
        .route("/auth/authcraft/unlink", post(unlink))
}

#[derive(Deserialize)]
struct AccountQuery {
    notice: Option<String>,
}

async fn account(
    State(state): State<AppState>,
    Extension(session): Extension<SessionUser>,
    Query(q): Query<AccountQuery>,
) -> Response {
    let connected = state.authcraft.as_ref().and_then(|a| {
        a.linked_identity(session.user.id)
            .map(|i| i.email.unwrap_or(i.subject))
    });
    let notice = match q.notice.as_deref() {
        Some("linked") => Some("authcraft is connected. You can now sign in with authcraft."),
        Some("unlinked") => Some("authcraft is disconnected."),
        _ => None,
    };
    no_store(crate::render(AccountTemplate {
        name: &session.user.name,
        email: &session.user.email,
        csrf: &session.csrf,
        enabled: state.authcraft.is_some(),
        connected,
        notice,
    }))
}

fn not_configured() -> Response {
    notice(
        StatusCode::NOT_FOUND,
        "Sign in with authcraft",
        "Sign in with authcraft is not set up on this server.",
    )
}

fn redirect_with_flow(
    authcraft: &Authcraft,
    jar: CookieJar,
    url: String,
    browser: String,
) -> Response {
    let jar = jar.add(authcraft.flow_cookie(browser, FLOW_SECS));
    no_store((jar, Redirect::to(&url)).into_response())
}

async fn login_start(State(state): State<AppState>, jar: CookieJar) -> Response {
    let Some(authcraft) = state.authcraft.clone() else {
        return not_configured();
    };
    if auth::session_from_jar(&state.auth, &jar).is_some() {
        return Redirect::to("/").into_response();
    }
    match authcraft.start(Intent::Login).await {
        Ok((url, browser)) => redirect_with_flow(&authcraft, jar, url, browser),
        Err(err) => notice(
            StatusCode::BAD_GATEWAY,
            "Sign in with authcraft",
            err.message(),
        ),
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn link_start(
    State(state): State<AppState>,
    Extension(session): Extension<SessionUser>,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> Response {
    let Some(authcraft) = state.authcraft.clone() else {
        return not_configured();
    };
    if !auth::csrf_matches(&session, &form.csrf) {
        return notice(
            StatusCode::FORBIDDEN,
            "Connect authcraft",
            "The form expired. Reload the account page and try again.",
        );
    }
    match authcraft
        .start(Intent::Link {
            user_id: session.user.id,
        })
        .await
    {
        Ok((url, browser)) => redirect_with_flow(&authcraft, jar, url, browser),
        Err(err) => notice(StatusCode::BAD_GATEWAY, "Connect authcraft", err.message()),
    }
}

async fn unlink(
    State(state): State<AppState>,
    Extension(session): Extension<SessionUser>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let Some(authcraft) = state.authcraft.clone() else {
        return not_configured();
    };
    if !auth::csrf_matches(&session, &form.csrf) {
        return notice(
            StatusCode::FORBIDDEN,
            "Disconnect authcraft",
            "The form expired. Reload the account page and try again.",
        );
    }
    match authcraft.unlink(session.user.id) {
        Ok(()) => Redirect::to("/account?notice=unlinked").into_response(),
        Err(err) => notice(
            StatusCode::SERVICE_UNAVAILABLE,
            "Disconnect authcraft",
            err.message(),
        ),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(authcraft) = state.authcraft.clone() else {
        return not_configured();
    };
    let browser = jar.get(FLOW_COOKIE).map(|c| c.value().to_owned());
    let jar = jar.add(authcraft.flow_cookie(String::new(), 0));
    let fail = |jar: CookieJar, err: OidcError| {
        let status = match err {
            OidcError::Provider => StatusCode::BAD_GATEWAY,
            _ => StatusCode::BAD_REQUEST,
        };
        (jar, notice(status, "Sign in with authcraft", err.message())).into_response()
    };
    let Some(state_param) = q.state.as_deref() else {
        return fail(jar, OidcError::Expired);
    };
    let pending = match authcraft.take_pending(state_param, browser.as_deref()) {
        Ok(p) => p,
        Err(err) => return fail(jar, err),
    };
    // RFC 9207: the response must come from our provider (mix-up defense).
    if q.iss.as_deref() != Some(authcraft.issuer()) {
        return fail(jar, OidcError::Provider);
    }
    if q.error.is_some() {
        return fail(jar, OidcError::Denied);
    }
    let Some(code) = q.code.as_deref() else {
        return fail(jar, OidcError::Denied);
    };
    let identity = match authcraft.redeem(code, &pending).await {
        Ok(i) => i,
        Err(err) => return fail(jar, err),
    };
    match pending.intent {
        Intent::Login => match authcraft.login(&identity) {
            Ok(raw) => {
                let jar = jar.add(state.auth.session_cookie(&raw));
                no_store((jar, Redirect::to("/")).into_response())
            }
            Err(err) => fail(jar, err),
        },
        Intent::Link { user_id } => {
            // The browser must still be signed in as the account that started.
            let same_user =
                auth::session_from_jar(&state.auth, &jar).is_some_and(|s| s.user.id == user_id);
            if !same_user {
                return fail(jar, OidcError::SignedOut);
            }
            match authcraft.link(user_id, &identity) {
                Ok(()) => (jar, Redirect::to("/account?notice=linked")).into_response(),
                Err(err) => fail(jar, err),
            }
        }
    }
}

/// DER PKCS#8 bytes, or the same key wrapped as PEM (`BEGIN PRIVATE KEY`).
fn pkcs8_der(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) if s.trim_start().starts_with("-----BEGIN ") => s,
        _ => return Ok(bytes.to_vec()),
    };
    let mut b64 = String::new();
    let mut in_body = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            in_body = true;
            continue;
        }
        if line.starts_with("-----END ") {
            break;
        }
        if in_body {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return Err("authcraft key: empty PEM body".into());
    }
    // Standard base64 → the unpadded base64url decoder already in jwt.
    let urlsafe = b64
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    crate::jwt::b64url_decode(&urlsafe).ok_or_else(|| "authcraft key: invalid PEM base64".into())
}

/// Writes a new Ed25519 PKCS#8 key to `path` (mode 0400, must not exist) and
/// returns the public JWK to register with authcraft.
pub fn keygen(path: &Path) -> Result<Value, String> {
    use std::io::Write;
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .map_err(|_| "key generation failed".to_string())?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "bad key".to_string())?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o400);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(pkcs8.as_ref()).map_err(|e| e.to_string())?;
    Ok(jwt::public_jwk(&pair))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8410 §10.3 example private key: a PKCS#8 v1 document, the format
    /// `openssl genpkey -algorithm ed25519 -outform DER` writes.
    const RFC8410_V1: &str = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

    fn std_b64(s: &str) -> Vec<u8> {
        jwt::b64url_decode(&s.replace('+', "-").replace('/', "_")).unwrap()
    }

    #[test]
    fn loads_openssl_v1_keys() {
        let dir = std::env::temp_dir().join(format!("glossa-oidc-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rp = Authcraft::open(
            AuthcraftConfig {
                issuer: "https://authcraft.example".into(),
                client_id: "glossa".into(),
                redirect_uri: "https://glossa.example/auth/authcraft/callback".into(),
                signing_key_pkcs8: std_b64(RFC8410_V1),
                secure_cookies: true,
            },
            &dir.join("glossa.db"),
            reqwest::Client::new(),
        )
        .unwrap();
        let jwk = rp.public_jwk();
        // RFC 8410 §10.3: the matching public key.
        assert_eq!(jwk["x"], "Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE");
        assert_eq!(rp.origin(), "https://authcraft.example");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn loads_openssl_pem_keys() {
        let dir = std::env::temp_dir().join(format!("glossa-oidc-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            RFC8410_V1
        );
        let rp = Authcraft::open(
            AuthcraftConfig {
                issuer: "https://authcraft.example".into(),
                client_id: "glossa".into(),
                redirect_uri: "https://glossa.example/auth/authcraft/callback".into(),
                signing_key_pkcs8: pem.into_bytes(),
                secure_cookies: true,
            },
            &dir.join("glossa.db"),
            reqwest::Client::new(),
        )
        .unwrap();
        assert_eq!(
            rp.public_jwk()["x"],
            "Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_bad_issuers_and_keys() {
        let dir = std::env::temp_dir().join(format!("glossa-oidc-unit2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = |issuer: &str, key: Vec<u8>| AuthcraftConfig {
            issuer: issuer.into(),
            client_id: "glossa".into(),
            redirect_uri: "https://glossa.example/cb".into(),
            signing_key_pkcs8: key,
            secure_cookies: true,
        };
        let db = dir.join("glossa.db");
        for issuer in ["http://authcraft.example", "https://authcraft.example/"] {
            assert!(Authcraft::open(
                cfg(issuer, std_b64(RFC8410_V1)),
                &db,
                reqwest::Client::new()
            )
            .is_err());
        }
        assert!(Authcraft::open(
            cfg("https://a.example", vec![1, 2, 3]),
            &db,
            reqwest::Client::new()
        )
        .is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
