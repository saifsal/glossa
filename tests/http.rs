//! Integration tests against the full Axum router: gating, account flows,
//! and the signed-in reader (no live network calls).

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use glossa::auth::cookie_header;
use glossa::{app, AppState};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_state() -> (AppState, String) {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("glossa-http-test-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = AppState::try_new(&dir, false).expect("state");
    let cookie = state
        .auth
        .test_session("reader@example.com", "Reader", "password123");
    (state, cookie)
}

async fn body_string(response: axum::response::Response) -> String {
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

fn get_authed(uri: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header("host", "localhost")
        .header("cookie", cookie_header(cookie))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn public_routes_need_no_session() {
    let (state, _) = test_state();
    let router = app(state);
    for uri in [
        "/healthz",
        "/favicon.svg",
        "/static/app.js",
        "/login",
        "/register",
        "/forgot",
    ] {
        let response = router.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
    }
}

#[tokio::test]
async fn reader_redirects_to_login_when_signed_out() {
    let (state, _) = test_state();
    let response = app(state).oneshot(get("/")).await.unwrap();
    assert!(response.status().is_redirection());
    assert_eq!(response.headers()["location"], "/login");
}

#[tokio::test]
async fn lookup_api_answers_401_when_signed_out() {
    let (state, _) = test_state();
    let router = app(state);
    for uri in [
        "/api/define?q=word",
        "/api/translate?q=word&from=en&lang=da",
    ] {
        let response = router.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(body_string(response).await.contains("signed out"));
    }
}

#[tokio::test]
async fn signed_in_reader_shows_account_and_is_not_cached() {
    let (state, cookie) = test_state();
    let csrf = state.auth.user_from_token(&cookie).unwrap().csrf;
    let response = app(state).oneshot(get_authed("/", &cookie)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "private, no-store");
    let html = body_string(response).await;
    assert!(html.contains("Reader"));
    assert!(html.contains(&format!("name=\"csrf\" value=\"{csrf}\"")));
    assert!(html.contains("action=\"/logout\""));
    assert!(html.contains("<style>"), "inline CSS substituted");
    assert!(!html.contains("__ASSET_VERSION__"));
}

#[tokio::test]
async fn auth_pages_carry_security_headers() {
    let (state, _) = test_state();
    let response = app(state).oneshot(get("/login")).await.unwrap();
    let headers = response.headers();
    assert_eq!(headers["x-frame-options"], "DENY");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    assert!(headers["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("form-action 'self'"));
    assert_eq!(headers["cache-control"], "no-store");
    let html = body_string(response).await;
    assert!(html.contains("Glossa"));
    assert!(html.contains("Every word, understood."));
}

#[tokio::test]
async fn app_state_rejects_unusable_data_dir() {
    let file = std::env::temp_dir().join(format!("glossa-not-a-dir-{}", std::process::id()));
    std::fs::write(&file, b"x").unwrap();
    assert!(AppState::try_new(&file, false).is_err());
    let _ = std::fs::remove_file(&file);
}

fn fresh_router() -> (AppState, axum::Router) {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("glossa-auth-flow-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut state = AppState::try_new(&dir, false).unwrap();
    state.auth = state.auth.with_public_url("https://glossa.test");
    let router = app(state.clone());
    (state, router)
}

fn post(uri: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "localhost")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header("host", "localhost")
        .body(Body::empty())
        .unwrap()
}

/// The token from the newest queued email linking to `path`.
fn mailed_token(state: &AppState, path: &str) -> String {
    let needle = format!("https://glossa.test{path}?token=");
    let row = state
        .auth
        .outbox()
        .pending()
        .into_iter()
        .rev()
        .find(|row| row.email.text.contains(&needle))
        .expect("mailed link");
    let start = row.email.text.find(&needle).unwrap() + needle.len();
    row.email.text[start..start + 64].to_string()
}

fn session_cookie(response: &axum::response::Response) -> String {
    let header = response
        .headers()
        .get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .unwrap();
    let pair = header.split(';').next().unwrap();
    pair.split_once('=').unwrap().1.to_string()
}

#[tokio::test]
async fn register_verify_and_login_flow() {
    let (state, router) = fresh_router();

    let register = router
        .clone()
        .oneshot(post(
            "/register",
            "name=Ada&email=ada@example.com&password=password123",
        ))
        .await
        .unwrap();
    assert_eq!(register.status(), StatusCode::OK);
    assert!(register.headers().get("set-cookie").is_none());
    assert_eq!(register.headers()["cache-control"], "no-store");
    assert!(body_string(register).await.contains("Check your inbox"));

    // Logging in before confirming sends a new link instead of a session.
    let early = router
        .clone()
        .oneshot(post("/login", "email=ada@example.com&password=password123"))
        .await
        .unwrap();
    assert!(early.headers().get("set-cookie").is_none());
    assert!(body_string(early)
        .await
        .contains("Confirm your email address first"));

    let token = mailed_token(&state, "/verify");

    // Following the link only shows a form; it does not use the token.
    let page = router
        .clone()
        .oneshot(get(&format!("/verify?token={token}")))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert!(page.headers().get("set-cookie").is_none());
    assert!(body_string(page).await.contains(&token));

    let confirm = router
        .clone()
        .oneshot(post("/verify", &format!("token={token}")))
        .await
        .unwrap();
    assert!(confirm.status().is_redirection());
    let cookie = session_cookie(&confirm);
    let home = router
        .clone()
        .oneshot(get_authed("/", &cookie))
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);

    // The link is single use.
    let again = router
        .clone()
        .oneshot(post("/verify", &format!("token={token}")))
        .await
        .unwrap();
    assert!(body_string(again).await.contains("invalid or has expired"));

    let login = router
        .oneshot(post("/login", "email=ada@example.com&password=password123"))
        .await
        .unwrap();
    assert!(login.status().is_redirection());
    assert!(login.headers().get("set-cookie").is_some());
}

#[tokio::test]
async fn register_answer_does_not_reveal_existing_accounts() {
    let (state, router) = fresh_router();
    state
        .auth
        .test_session("taken@example.com", "Taken", "password123");
    let taken = router
        .clone()
        .oneshot(post(
            "/register",
            "name=X&email=taken@example.com&password=password123",
        ))
        .await
        .unwrap();
    let fresh = router
        .oneshot(post(
            "/register",
            "name=X&email=fresh@example.com&password=password123",
        ))
        .await
        .unwrap();
    assert_eq!(taken.status(), fresh.status());
    assert_eq!(body_string(taken).await, body_string(fresh).await);
}

#[tokio::test]
async fn forgot_and_reset_flow_ends_old_sessions() {
    let (state, router) = fresh_router();
    let old = state
        .auth
        .test_session("reset@example.com", "Reset", "password123");

    let unknown = router
        .clone()
        .oneshot(post("/forgot", "email=ghost@example.com"))
        .await
        .unwrap();
    let known = router
        .clone()
        .oneshot(post("/forgot", "email=reset@example.com"))
        .await
        .unwrap();
    assert_eq!(body_string(unknown).await, body_string(known).await);

    let token = mailed_token(&state, "/reset");
    let form = router
        .clone()
        .oneshot(get(&format!("/reset?token={token}")))
        .await
        .unwrap();
    assert!(body_string(form).await.contains("Choose a new password"));

    let weak = router
        .clone()
        .oneshot(post("/reset", &format!("token={token}&password=short")))
        .await
        .unwrap();
    assert!(body_string(weak).await.contains("at least 8 characters"));

    let reset = router
        .clone()
        .oneshot(post(
            "/reset",
            &format!("token={token}&password=brand-new-pass"),
        ))
        .await
        .unwrap();
    assert!(reset.status().is_redirection());
    let fresh = session_cookie(&reset);

    let old_home = router.clone().oneshot(get_authed("/", &old)).await.unwrap();
    assert_eq!(old_home.headers()["location"], "/login");
    let new_home = router
        .clone()
        .oneshot(get_authed("/", &fresh))
        .await
        .unwrap();
    assert_eq!(new_home.status(), StatusCode::OK);

    let used = router
        .oneshot(get(&format!("/reset?token={token}")))
        .await
        .unwrap();
    assert!(body_string(used).await.contains("invalid or has expired"));
}

#[tokio::test]
async fn bad_links_show_recovery_forms() {
    let (_, router) = fresh_router();
    for uri in [
        "/verify",
        "/verify?token=nope",
        "/reset?token=nope",
        "/reset",
    ] {
        let response = router.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert!(body_string(response)
            .await
            .contains("invalid or has expired"));
    }
    let unknown = format!("token={}", "a".repeat(64));
    for uri in ["/verify", "/reset"] {
        let body = if uri == "/reset" {
            format!("{unknown}&password=password123")
        } else {
            unknown.clone()
        };
        let response = router.clone().oneshot(post(uri, &body)).await.unwrap();
        assert!(response.headers().get("set-cookie").is_none());
        assert!(body_string(response)
            .await
            .contains("invalid or has expired"));
    }
    let malformed = router
        .clone()
        .oneshot(post("/verify", "token=zz"))
        .await
        .unwrap();
    assert!(body_string(malformed)
        .await
        .contains("invalid or has expired"));
    let malformed = router
        .oneshot(post("/reset", "token=zz&password=password123"))
        .await
        .unwrap();
    assert!(body_string(malformed)
        .await
        .contains("invalid or has expired"));
}

#[tokio::test]
async fn recovery_pages_render() {
    let (_, router) = fresh_router();
    for (uri, text) in [
        ("/forgot", "Send reset link"),
        ("/verify/resend", "Send link"),
        ("/register", "Create account"),
        ("/login", "Forgot password?"),
    ] {
        let response = router.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(body_string(response).await.contains(text), "{uri}");
    }
}

#[tokio::test]
async fn resend_sends_a_new_link_for_unverified_accounts() {
    let (state, router) = fresh_router();
    state
        .auth
        .register("wait@example.com", "W", "password123")
        .unwrap();
    let first = mailed_token(&state, "/verify");
    let response = router
        .oneshot(post("/verify/resend", "email=wait@example.com"))
        .await
        .unwrap();
    assert!(body_string(response).await.contains("Check your inbox"));
    assert_ne!(mailed_token(&state, "/verify"), first);
}

#[tokio::test]
async fn recovery_posts_are_rate_limited_per_ip() {
    let (_, router) = fresh_router();
    let mut last = StatusCode::OK;
    for _ in 0..25 {
        let mut request = post("/forgot", "email=someone@example.com");
        request
            .headers_mut()
            .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        last = router.clone().oneshot(request).await.unwrap().status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let mut last = StatusCode::OK;
    for i in 0..12 {
        let mut request = post(
            "/register",
            &format!("name=N&email=n{i}@example.com&password=password123"),
        );
        request
            .headers_mut()
            .insert("x-forwarded-for", "203.0.113.10".parse().unwrap());
        last = router.clone().oneshot(request).await.unwrap().status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let mut request = post("/verify/resend", "email=n1@example.com");
    request
        .headers_mut()
        .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
    assert_eq!(
        router.oneshot(request).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn register_rejects_weak_password_with_form() {
    let (_, router) = fresh_router();
    let response = router
        .oneshot(post(
            "/register",
            "name=A&email=a@example.com&password=short",
        ))
        .await
        .unwrap();
    let html = body_string(response).await;
    assert!(html.contains("at least 8 characters"));
    assert!(html.contains("Create account"));
}

#[tokio::test]
async fn logout_requires_matching_csrf() {
    let (state, cookie) = test_state();
    let csrf = state.auth.user_from_token(&cookie).unwrap().csrf;
    let router = app(state.clone());
    let mut wrong = post("/logout", "csrf=wrong");
    wrong
        .headers_mut()
        .insert("cookie", cookie_header(&cookie).parse().unwrap());
    router.clone().oneshot(wrong).await.unwrap();
    assert!(state.auth.user_from_token(&cookie).is_some());
    let mut right = post("/logout", &format!("csrf={csrf}"));
    right
        .headers_mut()
        .insert("cookie", cookie_header(&cookie).parse().unwrap());
    let response = router.oneshot(right).await.unwrap();
    assert_eq!(response.headers()["location"], "/login");
    assert!(state.auth.user_from_token(&cookie).is_none());
}
