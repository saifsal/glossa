//! "Sign in with authcraft" against a local fake provider: connect from the
//! account page, then sign in; refusals for unbound callbacks, wrong `iss`,
//! wrong `nonce`, forged ID tokens, identities linked elsewhere, and CSRF.
//!
//! The fake's token endpoint checks PKCE and verifies glossa's
//! `private_key_jwt` assertion with the registered public key, so the happy
//! path passes only if glossa signs correctly.

use axum::body::{to_bytes, Body};
use axum::extract::{Form, State};
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing;
use axum::{Json, Router};
use glossa::auth::cookie_header;
use glossa::jwt;
use glossa::{app, AppState};
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// What the fake provider puts in the next ID token for a code.
#[derive(Clone)]
struct Grant {
    challenge: String,
    nonce: String,
    sub: String,
    forge: bool,
}

#[derive(Clone)]
struct Fake {
    issuer: Arc<Mutex<String>>,
    key: Arc<Ed25519KeyPair>,
    rogue: Arc<Ed25519KeyPair>,
    client_keys: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    grants: Arc<Mutex<HashMap<String, Grant>>>,
}

fn new_pair() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

async fn discovery(State(f): State<Fake>) -> Json<Value> {
    let iss = f.issuer.lock().unwrap().clone();
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "jwks_uri": format!("{iss}/jwks"),
    }))
}

async fn jwks(State(f): State<Fake>) -> Json<Value> {
    Json(json!({ "keys": [jwt::public_jwk(&f.key)] }))
}

async fn token(
    State(f): State<Fake>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let iss = f.issuer.lock().unwrap().clone();
    let deny = |why: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": why }))).into_response();
    let field = |k: &str| form.get(k).cloned().unwrap_or_default();
    if field("grant_type") != "authorization_code" || field("client_id") != "glossa" {
        return deny("invalid_request");
    }
    // private_key_jwt (RFC 7523).
    let keys = f.client_keys.lock().unwrap().clone();
    let Ok((header, claims)) = jwt::verify_eddsa(&field("client_assertion"), &keys) else {
        return deny("invalid_client");
    };
    let ok = field("client_assertion_type")
        == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        && header["typ"] == "client-authentication+jwt"
        && claims["iss"] == "glossa"
        && claims["sub"] == "glossa"
        && claims["aud"] == iss.as_str();
    if !ok {
        return deny("invalid_client");
    }
    let Some(grant) = f.grants.lock().unwrap().remove(&field("code")) else {
        return deny("invalid_grant");
    };
    let challenge = jwt::b64url_encode(&Sha256::digest(field("code_verifier").as_bytes()));
    if challenge != grant.challenge {
        return deny("invalid_grant");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let signer = if grant.forge { &f.rogue } else { &f.key };
    let kid = jwt::public_jwk(&f.key)["kid"].clone();
    let id_token = jwt::sign_compact(
        signer,
        &json!({ "alg": "EdDSA", "kid": kid, "typ": "JWT" }),
        &json!({
            "iss": iss, "aud": "glossa", "sub": grant.sub, "nonce": grant.nonce,
            "iat": now, "exp": now + 300, "email": format!("{}@authcraft.example", grant.sub),
        }),
    );
    Json(json!({ "access_token": "unused", "token_type": "Bearer", "id_token": id_token }))
        .into_response()
}

async fn start_fake() -> Fake {
    let fake = Fake {
        issuer: Arc::default(),
        key: Arc::new(new_pair()),
        rogue: Arc::new(new_pair()),
        client_keys: Arc::default(),
        grants: Arc::default(),
    };
    let router = Router::new()
        .route("/.well-known/openid-configuration", routing::get(discovery))
        .route("/jwks", routing::get(jwks))
        .route("/token", routing::post(token))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    *fake.issuer.lock().unwrap() = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    fake
}

struct Env {
    fake: Fake,
    state: AppState,
    /// A signed-in, verified glossa user (raw session value).
    session: String,
}

async fn env() -> Env {
    let fake = start_fake().await;
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("glossa-oidc-test-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("authcraft-key");
    let jwk = glossa::oidc::keygen(&key_path).unwrap();
    fake.client_keys
        .lock()
        .unwrap()
        .extend(jwt::ed25519_keys(&json!({ "keys": [jwk] })));
    let issuer = fake.issuer.lock().unwrap().clone();
    let state = AppState::try_new(&dir, false)
        .unwrap()
        .with_authcraft(
            &dir,
            glossa::oidc::AuthcraftConfig {
                issuer,
                client_id: "glossa".into(),
                redirect_uri: "https://glossa.example/auth/authcraft/callback".into(),
                signing_key_pkcs8: std::fs::read(&key_path).unwrap(),
                secure_cookies: false,
            },
        )
        .unwrap();
    let session = state
        .auth
        .test_session("reader@example.com", "Reader", "password123");
    Env {
        fake,
        state,
        session,
    }
}

struct Resp {
    status: StatusCode,
    location: Option<String>,
    cookies: HashMap<String, String>,
    headers: axum::http::HeaderMap,
    body: String,
}

async fn send(state: &AppState, req: Request<Body>) -> Resp {
    let response = app(state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let location = headers
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned());
    let cookies = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| {
            let first = v.to_str().ok()?.split(';').next()?;
            let (k, v) = first.split_once('=')?;
            Some((k.to_owned(), v.to_owned()))
        })
        .collect();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Resp {
        status,
        location,
        cookies,
        headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

fn get(uri: &str, cookies: &[String]) -> Request<Body> {
    let mut b = Request::builder().uri(uri).header("host", "localhost");
    if !cookies.is_empty() {
        b = b.header("cookie", cookies.join("; "));
    }
    b.body(Body::empty()).unwrap()
}

fn post(uri: &str, body: String, cookies: &[String]) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "localhost")
        .header("content-type", "application/x-www-form-urlencoded");
    if !cookies.is_empty() {
        b = b.header("cookie", cookies.join("; "));
    }
    b.body(Body::from(body)).unwrap()
}

fn query(url: &str, name: &str) -> String {
    let parsed = reqwest::Url::parse(url).unwrap();
    parsed
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| panic!("{name} missing in {url}"))
}

/// Plays authcraft's part: approves the authorization request at `authorize`
/// for `sub` and returns the callback URI glossa receives.
fn approve(env: &Env, authorize: &str, sub: &str, tweak: impl FnOnce(&mut Grant)) -> String {
    let issuer = env.fake.issuer.lock().unwrap().clone();
    assert!(
        authorize.starts_with(&format!("{issuer}/authorize?")),
        "{authorize}"
    );
    assert_eq!(query(authorize, "code_challenge_method"), "S256");
    assert_eq!(query(authorize, "client_id"), "glossa");
    let mut grant = Grant {
        challenge: query(authorize, "code_challenge"),
        nonce: query(authorize, "nonce"),
        sub: sub.to_owned(),
        forge: false,
    };
    tweak(&mut grant);
    let code = format!("code-{}", COUNTER.fetch_add(1, Ordering::SeqCst));
    env.fake.grants.lock().unwrap().insert(code.clone(), grant);
    let state = query(authorize, "state");
    format!(
        "/auth/authcraft/callback?code={code}&state={state}&iss={}",
        url_encode(&issuer)
    )
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn csrf(env: &Env) -> String {
    env.state.auth.user_from_token(&env.session).unwrap().csrf
}

/// Connects authcraft identity `sub` to the signed-in test user.
async fn connect(env: &Env, sub: &str) -> Resp {
    let session = cookie_header(&env.session);
    let start = send(
        &env.state,
        post(
            "/auth/authcraft/link",
            format!("csrf={}", csrf(env)),
            std::slice::from_ref(&session),
        ),
    )
    .await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.body);
    let flow = format!("glossa_oidc={}", start.cookies["glossa_oidc"]);
    let callback = approve(env, start.location.as_deref().unwrap(), sub, |_| {});
    send(&env.state, get(&callback, &[session, flow])).await
}

#[tokio::test]
async fn connect_then_sign_in_with_authcraft() {
    let env = env().await;
    let session = cookie_header(&env.session);

    let page = send(&env.state, get("/account", std::slice::from_ref(&session))).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Connect authcraft"));

    let linked = connect(&env, "sub-1").await;
    assert_eq!(
        linked.location.as_deref(),
        Some("/account?notice=linked"),
        "{}",
        linked.body
    );
    let page = send(&env.state, get("/account", &[session])).await;
    assert!(page.body.contains("sub-1@authcraft.example"));
    assert!(page.body.contains("Disconnect authcraft"));

    // A different browser, signed out: "Sign in with authcraft".
    let start = send(&env.state, get("/auth/authcraft", &[])).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    let flow = format!("glossa_oidc={}", start.cookies["glossa_oidc"]);
    let callback = approve(&env, start.location.as_deref().unwrap(), "sub-1", |_| {});
    let done = send(&env.state, get(&callback, &[flow])).await;
    assert_eq!(done.location.as_deref(), Some("/"), "{}", done.body);
    let new_session = done
        .cookies
        .get("glossa_session")
        .expect("session cookie")
        .clone();

    // The session it started is a normal glossa session.
    let reader = send(&env.state, get("/", &[cookie_header(&new_session)])).await;
    assert_eq!(reader.status, StatusCode::OK);
    assert!(reader.body.contains("Reader"));
}

#[tokio::test]
async fn sign_in_without_a_connected_account_is_refused() {
    let env = env().await;
    let start = send(&env.state, get("/auth/authcraft", &[])).await;
    let flow = format!("glossa_oidc={}", start.cookies["glossa_oidc"]);
    let callback = approve(&env, start.location.as_deref().unwrap(), "stranger", |_| {});
    let done = send(&env.state, get(&callback, &[flow])).await;
    assert_eq!(done.status, StatusCode::BAD_REQUEST);
    assert!(done.body.contains("No Glossa account is connected"));
    assert!(!done.cookies.contains_key("glossa_session"));
}

#[tokio::test]
async fn callbacks_must_be_bound_and_from_the_provider() {
    let env = env().await;
    // No flow cookie: a callback started in another browser.
    let start = send(&env.state, get("/auth/authcraft", &[])).await;
    let callback = approve(&env, start.location.as_deref().unwrap(), "sub-1", |_| {});
    let unbound = send(&env.state, get(&callback, &[])).await;
    assert_eq!(unbound.status, StatusCode::BAD_REQUEST);
    assert!(unbound
        .body
        .contains("expired or was started in another browser"));

    // Wrong RFC 9207 iss.
    let start = send(&env.state, get("/auth/authcraft", &[])).await;
    let flow = format!("glossa_oidc={}", start.cookies["glossa_oidc"]);
    let callback = approve(&env, start.location.as_deref().unwrap(), "sub-1", |_| {});
    let mixed = callback.replace("iss=http", "iss=https%3A%2F%2Fevil.example%2Fhttp");
    let res = send(&env.state, get(&mixed, &[flow])).await;
    assert_eq!(res.status, StatusCode::BAD_GATEWAY);

    // The provider reports an error.
    let start = send(&env.state, get("/auth/authcraft", &[])).await;
    let flow = format!("glossa_oidc={}", start.cookies["glossa_oidc"]);
    let issuer = env.fake.issuer.lock().unwrap().clone();
    let state = query(start.location.as_deref().unwrap(), "state");
    let denied = format!(
        "/auth/authcraft/callback?error=access_denied&state={state}&iss={}",
        url_encode(&issuer)
    );
    let res = send(&env.state, get(&denied, &[flow])).await;
    assert!(res.body.contains("did not complete"));
}

#[tokio::test]
async fn bad_id_tokens_are_refused() {
    let env = env().await;
    connect(&env, "sub-1").await;
    for tweak in [
        (|g: &mut Grant| g.nonce = "replayed-nonce".into()) as fn(&mut Grant),
        |g: &mut Grant| g.forge = true,
    ] {
        let start = send(&env.state, get("/auth/authcraft", &[])).await;
        let flow = format!("glossa_oidc={}", start.cookies["glossa_oidc"]);
        let callback = approve(&env, start.location.as_deref().unwrap(), "sub-1", tweak);
        let res = send(&env.state, get(&callback, &[flow])).await;
        assert_eq!(res.status, StatusCode::BAD_GATEWAY);
        assert!(!res.cookies.contains_key("glossa_session"));
    }
}

#[tokio::test]
async fn an_identity_connects_to_one_account_only() {
    let env = env().await;
    connect(&env, "shared-sub").await;
    let other = env
        .state
        .auth
        .test_session("other@example.com", "Other", "password123");
    let other_env = Env {
        fake: env.fake.clone(),
        state: env.state.clone(),
        session: other,
    };
    let res = connect(&other_env, "shared-sub").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res
        .body
        .contains("already connected to another Glossa account"));
}

#[tokio::test]
async fn connect_and_disconnect_need_csrf() {
    let env = env().await;
    let session = cookie_header(&env.session);
    let forged = send(
        &env.state,
        post(
            "/auth/authcraft/link",
            "csrf=wrong".into(),
            std::slice::from_ref(&session),
        ),
    )
    .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);

    connect(&env, "sub-9").await;
    let forged = send(
        &env.state,
        post(
            "/auth/authcraft/unlink",
            "csrf=wrong".into(),
            std::slice::from_ref(&session),
        ),
    )
    .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    let ok = send(
        &env.state,
        post(
            "/auth/authcraft/unlink",
            format!("csrf={}", csrf(&env)),
            std::slice::from_ref(&session),
        ),
    )
    .await;
    assert_eq!(ok.location.as_deref(), Some("/account?notice=unlinked"));
    let page = send(&env.state, get("/account", &[session])).await;
    assert!(page.body.contains("Connect authcraft"));
}

#[tokio::test]
async fn csp_allows_forms_to_reach_the_provider_only_when_configured() {
    let env = env().await;
    let issuer = env.fake.issuer.lock().unwrap().clone();
    let res = send(&env.state, get("/login", &[])).await;
    let csp = res.headers["content-security-policy"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains(&format!("form-action 'self' {issuer};")),
        "{csp}"
    );
    assert!(
        res.body.contains("/auth/authcraft"),
        "login page links to authcraft"
    );

    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("glossa-oidc-plain-{n}-{}", std::process::id()));
    let plain = AppState::try_new(&dir, false).unwrap();
    let res = send(&plain, get("/login", &[])).await;
    assert!(res.headers["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("form-action 'self';"));
    let start = send(&plain, get("/auth/authcraft", &[])).await;
    assert_eq!(start.status, StatusCode::NOT_FOUND);
}
