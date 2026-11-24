//! Outbox delivery against a local fake of Resend.

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static FIXTURE_N: AtomicU64 = AtomicU64::new(0);

// ---- Resend (outbox delivery) ----

/// What the fake Resend saw.
#[derive(Default)]
struct ResendSeen {
    requests: std::sync::Mutex<Vec<(HashMap<String, String>, Value)>>,
}

/// A fake Resend that answers by recipient: `limit@` gets 429 with
/// `Retry-After`, `bad@` gets 422, `down@` gets 503, everyone else 200.
async fn start_fake_resend() -> (String, Arc<ResendSeen>) {
    use axum::http::HeaderMap;
    use axum::routing::post;
    let seen = Arc::new(ResendSeen::default());
    let state = seen.clone();
    let router = Router::new()
        .route(
            "/emails",
            post(
                |State(seen): State<Arc<ResendSeen>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let headers: HashMap<String, String> = headers
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                        .collect();
                    let to = body["to"][0].as_str().unwrap_or("").to_string();
                    seen.requests.lock().unwrap().push((headers, body));
                    if to.starts_with("limit@") {
                        (
                            StatusCode::TOO_MANY_REQUESTS,
                            [(header::RETRY_AFTER, "120")],
                            "slow down",
                        )
                            .into_response()
                    } else if to.starts_with("bad@") {
                        (StatusCode::UNPROCESSABLE_ENTITY, "invalid `to`").into_response()
                    } else if to.starts_with("down@") {
                        StatusCode::SERVICE_UNAVAILABLE.into_response()
                    } else {
                        Json(json!({ "id": "fake-id" })).into_response()
                    }
                },
            ),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, seen)
}

fn resend_mailer(endpoint: String) -> glossa::mailer::Mailer {
    glossa::mailer::Mailer::Resend(glossa::mailer::ResendConfig {
        http: reqwest::Client::new(),
        endpoint,
        api_key: "re_test_key".into(),
        from: "Glossa <noreply@accumu.cc>".into(),
        reply_to: Some("owner@example.com".into()),
    })
}

fn mail_db() -> glossa::auth::AuthDb {
    let n = FIXTURE_N.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("glossa-mail-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    glossa::auth::AuthDb::open(dir.join("glossa.db"), false)
        .unwrap()
        .with_public_url("https://glossa.accumu.cc")
}

#[tokio::test]
async fn outbox_delivers_through_resend_and_classifies_failures() {
    let (base, seen) = start_fake_resend().await;
    let mailer = resend_mailer(format!("{base}/emails"));
    let auth = mail_db();
    for who in ["ok", "limit", "bad", "down"] {
        auth.register(&format!("{who}@example.com"), "N", "password123")
            .unwrap();
    }
    let outbox = auth.outbox();
    assert_eq!(glossa::mailer::deliver_due(&outbox, &mailer).await, 4);

    let requests = seen.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 4);
    let (headers, body) = &requests[0];
    assert_eq!(headers["authorization"], "Bearer re_test_key");
    assert!(headers["idempotency-key"].starts_with("outbox-"));
    assert_eq!(body["from"], "Glossa <noreply@accumu.cc>");
    assert_eq!(body["reply_to"], "owner@example.com");
    assert_eq!(body["to"][0], "ok@example.com");
    assert!(body["text"]
        .as_str()
        .unwrap()
        .contains("https://glossa.accumu.cc/verify?token="));
    assert!(body["html"].as_str().unwrap().contains("<a href="));

    // Sent and rejected rows are gone; 429 and 503 wait for a retry.
    let left: Vec<String> = outbox.pending().into_iter().map(|r| r.email.to).collect();
    assert_eq!(left, vec!["limit@example.com", "down@example.com"]);
    assert!(outbox.pending().iter().all(|r| r.attempts == 1));
    // Not due yet, so a second pass sends nothing.
    assert_eq!(glossa::mailer::deliver_due(&outbox, &mailer).await, 0);
}

#[tokio::test]
async fn outbox_drops_mail_after_max_attempts() {
    let (base, _) = start_fake_resend().await;
    let mailer = resend_mailer(format!("{base}/emails"));
    let auth = mail_db();
    auth.register("down@example.com", "N", "password123")
        .unwrap();
    let outbox = auth.outbox();
    for _ in 0..glossa::mailer::MAX_ATTEMPTS {
        assert_eq!(glossa::mailer::deliver_due(&outbox, &mailer).await, 1);
        // Make the retry due now.
        outbox.make_all_due_for_tests();
    }
    assert!(outbox.pending().is_empty());
}

#[tokio::test]
async fn outbox_retries_when_resend_is_unreachable() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/emails", closed.local_addr().unwrap());
    drop(closed);
    let auth = mail_db();
    auth.register("ok@example.com", "N", "password123").unwrap();
    let outbox = auth.outbox();
    glossa::mailer::deliver_due(&outbox, &resend_mailer(endpoint)).await;
    let row = &outbox.pending()[0];
    assert_eq!(row.attempts, 1);
}

#[tokio::test]
async fn mail_worker_sends_queued_mail_in_the_background() {
    let (base, seen) = start_fake_resend().await;
    let auth = mail_db();
    let worker = tokio::spawn(glossa::mailer::run(
        auth.outbox(),
        resend_mailer(format!("{base}/emails")),
    ));
    auth.register("ok@example.com", "N", "password123").unwrap();
    for _ in 0..100 {
        if auth.outbox().pending().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    worker.abort();
    assert!(auth.outbox().pending().is_empty());
    assert_eq!(seen.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn log_mailer_accepts_everything() {
    let auth = mail_db();
    auth.register("ok@example.com", "N", "password123").unwrap();
    let outbox = auth.outbox();
    glossa::mailer::deliver_due(&outbox, &glossa::mailer::Mailer::Log).await;
    assert!(outbox.pending().is_empty());
}
