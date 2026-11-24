//! Settings and reading-position sync through the full router.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use glossa::auth::cookie_header;
use glossa::sync::{DocHash, Position, MAX_POSITIONS};
use glossa::{app, AppState};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

static N: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    state: AppState,
    router: axum::Router,
    cookie: String,
    csrf: String,
}

fn fixture() -> Fixture {
    let n = N.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("glossa-sync-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = AppState::try_new(&dir, false).unwrap();
    let cookie = state
        .auth
        .test_session("sync@example.com", "Sync", "password123");
    let csrf = state.auth.user_from_token(&cookie).unwrap().csrf;
    Fixture {
        router: app(state.clone()),
        state,
        cookie,
        csrf,
    }
}

fn hash(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie_header(cookie));
    }
    if let Some(csrf) = csrf {
        request = request.header("x-csrf-token", csrf);
    }
    let request = match body {
        Some(body) => request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, cache, json)
}

fn prefs() -> Value {
    json!({ "language": "fr", "source_language": "en", "recent": ["fr", "da"], "mode": "definition", "zoom": 1.5 })
}

#[tokio::test]
async fn prefs_round_trip_with_csrf() {
    let f = fixture();
    let (status, cache, body) =
        send(&f.router, "GET", "/api/prefs", Some(&f.cookie), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache.as_deref(), Some("no-store"));
    assert_eq!(body["prefs"], Value::Null);

    let (status, ..) = send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(prefs()),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, body) = send(&f.router, "GET", "/api/prefs", Some(&f.cookie), None, None).await;
    assert_eq!(body["prefs"], prefs());
}

#[tokio::test]
async fn writes_need_the_session_csrf_token() {
    let f = fixture();
    for csrf in [None, Some("wrong")] {
        let (status, ..) = send(
            &f.router,
            "PUT",
            "/api/prefs",
            Some(&f.cookie),
            csrf,
            Some(prefs()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, ..) = send(
            &f.router,
            "PUT",
            &format!("/api/positions/{}", hash(1)),
            Some(&f.cookie),
            csrf,
            Some(json!({ "page": 2, "scale": null })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn invalid_prefs_and_positions_are_rejected() {
    let f = fixture();
    let bad_prefs =
        json!({ "language": "xx", "source_language": "en", "recent": [], "mode": "translation" });
    let (status, ..) = send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(bad_prefs),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_mode =
        json!({ "language": "da", "source_language": "en", "recent": [], "mode": "shout" });
    let (status, ..) = send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(bad_mode),
    )
    .await;
    assert!(status.is_client_error());

    for (uri, body) in [
        (
            format!("/api/positions/{}", hash(1)),
            json!({ "page": 0, "scale": null }),
        ),
        (
            format!("/api/positions/{}", hash(1)),
            json!({ "page": 1, "scale": 7.0 }),
        ),
        (
            "/api/positions/not-a-hash".to_string(),
            json!({ "page": 1, "scale": null }),
        ),
    ] {
        let (status, ..) = send(
            &f.router,
            "PUT",
            &uri,
            Some(&f.cookie),
            Some(&f.csrf),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}");
    }
    let (status, ..) = send(
        &f.router,
        "GET",
        "/api/positions/NOTHEX",
        Some(&f.cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn positions_round_trip_per_document() {
    let f = fixture();
    let uri = format!("/api/positions/{}", hash(7));
    let (_, _, body) = send(&f.router, "GET", &uri, Some(&f.cookie), None, None).await;
    assert_eq!(body["position"], Value::Null);
    let (status, ..) = send(
        &f.router,
        "PUT",
        &uri,
        Some(&f.cookie),
        Some(&f.csrf),
        Some(json!({ "page": 12, "scale": 1.257 })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, cache, body) = send(&f.router, "GET", &uri, Some(&f.cookie), None, None).await;
    assert_eq!(cache.as_deref(), Some("no-store"));
    assert_eq!(body["position"], json!({ "page": 12, "scale": 1.26 }));
    let (status, ..) = send(
        &f.router,
        "PUT",
        &uri,
        Some(&f.cookie),
        Some(&f.csrf),
        Some(json!({ "page": 13, "scale": null })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, body) = send(&f.router, "GET", &uri, Some(&f.cookie), None, None).await;
    assert_eq!(body["position"], json!({ "page": 13, "scale": null }));
}

#[tokio::test]
async fn accounts_do_not_see_each_others_data() {
    let f = fixture();
    let uri = format!("/api/positions/{}", hash(3));
    send(
        &f.router,
        "PUT",
        &uri,
        Some(&f.cookie),
        Some(&f.csrf),
        Some(json!({ "page": 5, "scale": null })),
    )
    .await;
    send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(prefs()),
    )
    .await;
    let other = f
        .state
        .auth
        .test_session("other@example.com", "Other", "password123");
    let (_, _, body) = send(&f.router, "GET", &uri, Some(&other), None, None).await;
    assert_eq!(body["position"], Value::Null);
    let (_, _, body) = send(&f.router, "GET", "/api/prefs", Some(&other), None, None).await;
    assert_eq!(body["prefs"], Value::Null);
}

#[tokio::test]
async fn sync_needs_a_session() {
    let f = fixture();
    let (status, ..) = send(&f.router, "GET", "/api/prefs", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, ..) = send(
        &f.router,
        "PUT",
        &format!("/api/positions/{}", hash(1)),
        None,
        Some(&f.csrf),
        Some(json!({ "page": 1, "scale": null })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sync_is_rate_limited_per_client() {
    let f = fixture();
    let mut last = StatusCode::OK;
    for _ in 0..=glossa::sync::SYNC_RATE_LIMIT {
        last = send(&f.router, "GET", "/api/prefs", Some(&f.cookie), None, None)
            .await
            .0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn reader_carries_csrf_meta_for_sync() {
    let f = fixture();
    let request = Request::get("/")
        .header("cookie", cookie_header(&f.cookie))
        .body(Body::empty())
        .unwrap();
    let response = f.router.clone().oneshot(request).await.unwrap();
    let bytes = to_bytes(response.into_body(), 4 << 20).await.unwrap();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(html.contains(&format!(
        "<meta name=\"csrf-token\" content=\"{}\" />",
        f.csrf
    )));
    assert!(html.contains("/static/sync.js?v="));
}

#[test]
fn only_the_most_recent_positions_are_kept() {
    let f = fixture();
    let user = f.state.auth.user_from_token(&f.cookie).unwrap().user.id;
    let total = MAX_POSITIONS + 3;
    for i in 0..total {
        let doc = DocHash::parse(&format!("{i:064x}")).unwrap();
        f.state
            .sync
            .save_position(
                user,
                &doc,
                Position {
                    page: 1,
                    scale: None,
                },
            )
            .unwrap();
    }
    let first = DocHash::parse(&format!("{:064x}", 0)).unwrap();
    let last = DocHash::parse(&format!("{:064x}", total - 1)).unwrap();
    assert!(
        f.state.sync.position(user, &first).is_none(),
        "oldest evicted"
    );
    assert!(f.state.sync.position(user, &last).is_some());
}

#[tokio::test]
async fn zoom_is_saved_per_account_and_validated() {
    let f = fixture();
    let fit = json!({ "language": "da", "source_language": "en", "recent": [], "mode": "translation", "zoom": null });
    let (status, ..) = send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(fit.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, body) = send(&f.router, "GET", "/api/prefs", Some(&f.cookie), None, None).await;
    assert_eq!(body["prefs"], fit);

    let zoomed = json!({ "language": "da", "source_language": "en", "recent": [], "mode": "translation", "zoom": 1.257 });
    send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(zoomed),
    )
    .await;
    let (_, _, body) = send(&f.router, "GET", "/api/prefs", Some(&f.cookie), None, None).await;
    assert_eq!(body["prefs"]["zoom"], json!(1.26));

    let too_big = json!({ "language": "da", "source_language": "en", "recent": [], "mode": "translation", "zoom": 4.0 });
    let (status, ..) = send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(too_big),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Clients from before zoom existed still save.
    let legacy =
        json!({ "language": "da", "source_language": "en", "recent": [], "mode": "translation" });
    let (status, ..) = send(
        &f.router,
        "PUT",
        "/api/prefs",
        Some(&f.cookie),
        Some(&f.csrf),
        Some(legacy),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn file_key_is_stable_per_account_and_private() {
    let f = fixture();
    let (status, cache, first) = send(
        &f.router,
        "GET",
        "/api/file-key",
        Some(&f.cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache.as_deref(), Some("no-store"));
    let key = first["key"].as_str().unwrap();
    let id = first["id"].as_str().unwrap();
    assert_eq!(key.len(), 64);
    assert!(key.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(id.len(), 32);
    assert!(!key.starts_with(id), "the slot id does not reveal the key");

    let (_, _, again) = send(
        &f.router,
        "GET",
        "/api/file-key",
        Some(&f.cookie),
        None,
        None,
    )
    .await;
    assert_eq!(again, first, "same key on every visit");

    let other = f
        .state
        .auth
        .test_session("keys@example.com", "Keys", "password123");
    let (_, _, theirs) = send(&f.router, "GET", "/api/file-key", Some(&other), None, None).await;
    assert_ne!(theirs["key"], first["key"]);
    assert_ne!(theirs["id"], first["id"]);

    let (status, ..) = send(&f.router, "GET", "/api/file-key", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
