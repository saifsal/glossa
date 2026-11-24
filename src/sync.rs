//! Per-account settings and reading positions, so a reader picks up where
//! they left off on another device.
//!
//! What reaches the server: preferences (languages, recent languages, lookup
//! mode, zoom) and, per document, a SHA-256 of the PDF computed in the browser
//! plus the page and zoom. The PDF itself never leaves the device.
//!
//! The server also holds one random file key per account ([`SyncDb::file_key`]).
//! The browser encrypts its local copy of the PDF with it, so that copy can
//! only be read while that account is signed in.
//!
//! Every input is parsed into a type that can only hold valid values before it
//! is stored ([`Prefs`], [`Position`], [`DocHash`]). Writes need the session's
//! CSRF token in the `X-CSRF-Token` header. Answers are `no-store`.

use crate::auth::{csrf_matches, SessionUser};
use crate::lookup;
use crate::ratelimit::{client_key, RateLimiter};
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Reading positions kept per account; the least recently updated go first.
pub const MAX_POSITIONS: i64 = 500;
/// Languages remembered in the "recent" list (the client keeps 4).
const MAX_RECENT: usize = 4;
pub const MIN_SCALE: f64 = 0.35;
pub const MAX_SCALE: f64 = 2.5;
/// Highest page number accepted (far beyond any real PDF).
const MAX_PAGE: u32 = 100_000;
/// Sync requests per client per minute (writes are debounced client-side).
pub const SYNC_RATE_LIMIT: u32 = 120;

/// Reader preferences, as the reader keeps them in localStorage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Prefs {
    pub language: String,
    pub source_language: String,
    pub recent: Vec<String>,
    pub mode: Mode,
    /// Zoom for documents with no saved position; `None` fits the width.
    /// Older saved preferences have no zoom.
    #[serde(default)]
    pub zoom: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Translation,
    Definition,
}

impl Prefs {
    /// Accept only known language codes and a bounded recent list.
    ///
    /// ```
    /// use glossa::sync::{Mode, Prefs};
    /// let ok = Prefs { language: "da".into(), source_language: "en".into(), recent: vec!["da".into()], mode: Mode::Translation, zoom: Some(1.25) };
    /// assert!(ok.clone().validate().is_some());
    /// let bad = Prefs { language: "xx".into(), ..ok };
    /// assert!(bad.validate().is_none());
    /// ```
    pub fn validate(self) -> Option<Self> {
        let known = |code: &str| lookup::language(code).is_some();
        let ok = known(&self.language)
            && known(&self.source_language)
            && self.recent.len() <= MAX_RECENT
            && self.recent.iter().all(|code| known(code));
        if !ok {
            return None;
        }
        let zoom = match self.zoom {
            None => None,
            Some(z) => Some(valid_scale(z)?),
        };
        Some(Self { zoom, ..self })
    }
}

/// Where a reader was in one document. `scale` is `None` when the page
/// follows the window width.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Position {
    pub page: u32,
    pub scale: Option<f64>,
}

impl Position {
    /// Page 1..=100000; scale finite and within the reader's zoom range,
    /// rounded to hundredths as the reader does.
    ///
    /// ```
    /// use glossa::sync::Position;
    /// assert_eq!(Position { page: 3, scale: Some(1.234) }.validate(), Some(Position { page: 3, scale: Some(1.23) }));
    /// assert!(Position { page: 0, scale: None }.validate().is_none());
    /// assert!(Position { page: 1, scale: Some(9.0) }.validate().is_none());
    /// ```
    pub fn validate(self) -> Option<Self> {
        if !(1..=MAX_PAGE).contains(&self.page) {
            return None;
        }
        let scale = match self.scale {
            None => None,
            Some(s) => Some(valid_scale(s)?),
        };
        Some(Self {
            page: self.page,
            scale,
        })
    }
}

/// A zoom level rounded to hundredths, if finite and within the reader's range.
fn valid_scale(s: f64) -> Option<f64> {
    if !s.is_finite() {
        return None;
    }
    let rounded = (s * 100.0).round() / 100.0;
    (MIN_SCALE..=MAX_SCALE)
        .contains(&rounded)
        .then_some(rounded)
}

/// A document fingerprint: SHA-256 as 64 lowercase hex characters.
///
/// ```
/// use glossa::sync::DocHash;
/// assert!(DocHash::parse(&"0f".repeat(32)).is_some());
/// assert!(DocHash::parse("../etc/passwd").is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocHash(String);

impl DocHash {
    pub fn parse(raw: &str) -> Option<Self> {
        let bytes = raw.as_bytes();
        let ok = bytes.len() == 64
            && bytes
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
        ok.then(|| Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Storage for [`Prefs`] and [`Position`]s, in the accounts database.
#[derive(Clone)]
pub struct SyncDb {
    conn: Arc<Mutex<Connection>>,
    limiter: RateLimiter,
}

impl SyncDb {
    /// Open the database the accounts live in (open [`crate::auth::AuthDb`]
    /// first, so `users` exists) and create the sync tables.
    pub fn open(path: impl AsRef<FsPath>) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "
            PRAGMA foreign_keys=ON;
            PRAGMA busy_timeout=5000;
            CREATE TABLE IF NOT EXISTS user_prefs (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                prefs_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reading_positions (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                doc_hash TEXT NOT NULL,
                page INTEGER NOT NULL,
                scale REAL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (user_id, doc_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_positions_recent
                ON reading_positions(user_id, updated_at);
            CREATE TABLE IF NOT EXISTS user_file_keys (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                file_key TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            ",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            limiter: RateLimiter::new(SYNC_RATE_LIMIT, Duration::from_secs(60)),
        })
    }

    /// The account's file key (32 random bytes as hex), created on first use,
    /// and a short id derived from it. The browser files its encrypted PDF
    /// under the id, so each account on a browser has its own slot.
    pub fn file_key(&self, user_id: i64) -> Result<(String, String), String> {
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        let mut fresh = [0u8; 32];
        getrandom::fill(&mut fresh).map_err(|e| e.to_string())?;
        let fresh: String = fresh.iter().map(|b| format!("{b:02x}")).collect();
        conn.execute(
            "INSERT OR IGNORE INTO user_file_keys(user_id, file_key, created_at) VALUES (?1, ?2, ?3)",
            params![user_id, fresh, now()],
        )
        .map_err(|e| e.to_string())?;
        let key: String = conn
            .query_row(
                "SELECT file_key FROM user_file_keys WHERE user_id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let id = Sha256::digest(format!("glossa-file-slot:{key}").as_bytes())
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok((key, id))
    }

    pub fn prefs(&self, user_id: i64) -> Option<Prefs> {
        let conn = self.conn.lock().ok()?;
        let json: String = conn
            .query_row(
                "SELECT prefs_json FROM user_prefs WHERE user_id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()
            .ok()??;
        serde_json::from_str::<Prefs>(&json).ok()?.validate()
    }

    pub fn save_prefs(&self, user_id: i64, prefs: &Prefs) -> Result<(), String> {
        let json = serde_json::to_string(prefs).map_err(|e| e.to_string())?;
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO user_prefs(user_id, prefs_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET prefs_json = excluded.prefs_json, updated_at = excluded.updated_at",
            params![user_id, json, now()],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn position(&self, user_id: i64, doc: &DocHash) -> Option<Position> {
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT page, scale FROM reading_positions WHERE user_id = ?1 AND doc_hash = ?2",
            params![user_id, doc.as_str()],
            |r| {
                Ok(Position {
                    page: r.get(0)?,
                    scale: r.get(1)?,
                })
            },
        )
        .optional()
        .ok()?
        .and_then(Position::validate)
    }

    /// Store a position and keep only the [`MAX_POSITIONS`] most recent.
    pub fn save_position(
        &self,
        user_id: i64,
        doc: &DocHash,
        position: Position,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock().map_err(|e| e.to_string())?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO reading_positions(user_id, doc_hash, page, scale, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(user_id, doc_hash) DO UPDATE SET
                page = excluded.page, scale = excluded.scale, updated_at = excluded.updated_at",
            params![user_id, doc.as_str(), position.page, position.scale, now()],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM reading_positions WHERE user_id = ?1 AND doc_hash NOT IN (
                SELECT doc_hash FROM reading_positions WHERE user_id = ?1
                ORDER BY updated_at DESC, rowid DESC LIMIT ?2)",
            params![user_id, MAX_POSITIONS],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }
}

/// `/prefs` and `/positions/{hash}`, nested under `/api` behind the session
/// check.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/prefs", get(get_prefs).put(put_prefs))
        .route("/positions/{hash}", get(get_position).put(put_position))
        .route("/file-key", get(get_file_key))
}

async fn get_file_key(
    Extension(session): Extension<SessionUser>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers, &session, false) {
        return response;
    }
    match state.sync.file_key(session.user.id) {
        Ok((key, id)) => answer(StatusCode::OK, json!({ "key": key, "id": id })),
        Err(error) => failed(error),
    }
}

fn answer(status: StatusCode, body: serde_json::Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn no_content() -> Response {
    (
        StatusCode::NO_CONTENT,
        [(header::CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

/// Rate limit and, for writes, CSRF. `Some` is the response to send instead.
fn guard(
    state: &AppState,
    headers: &HeaderMap,
    session: &SessionUser,
    write: bool,
) -> Option<Response> {
    if !state.sync.limiter.allow(&client_key(headers)) {
        return Some(answer(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "error": "too many requests" }),
        ));
    }
    if write {
        let token = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !csrf_matches(session, token) {
            return Some(answer(
                StatusCode::FORBIDDEN,
                json!({ "error": "bad csrf token" }),
            ));
        }
    }
    None
}

fn invalid() -> Response {
    answer(
        StatusCode::UNPROCESSABLE_ENTITY,
        json!({ "error": "invalid" }),
    )
}

fn failed(error: String) -> Response {
    eprintln!("sync write failed: {error}");
    answer(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "error": "not saved" }),
    )
}

async fn get_prefs(
    Extension(session): Extension<SessionUser>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers, &session, false) {
        return response;
    }
    answer(
        StatusCode::OK,
        json!({ "prefs": state.sync.prefs(session.user.id) }),
    )
}

async fn put_prefs(
    Extension(session): Extension<SessionUser>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(prefs): Json<Prefs>,
) -> Response {
    if let Some(response) = guard(&state, &headers, &session, true) {
        return response;
    }
    let Some(prefs) = prefs.validate() else {
        return invalid();
    };
    match state.sync.save_prefs(session.user.id, &prefs) {
        Ok(()) => no_content(),
        Err(error) => failed(error),
    }
}

async fn get_position(
    Extension(session): Extension<SessionUser>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> Response {
    if let Some(response) = guard(&state, &headers, &session, false) {
        return response;
    }
    let Some(doc) = DocHash::parse(&hash) else {
        return invalid();
    };
    answer(
        StatusCode::OK,
        json!({ "position": state.sync.position(session.user.id, &doc) }),
    )
}

async fn put_position(
    Extension(session): Extension<SessionUser>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(hash): Path<String>,
    Json(position): Json<Position>,
) -> Response {
    if let Some(response) = guard(&state, &headers, &session, true) {
        return response;
    }
    let (Some(doc), Some(position)) = (DocHash::parse(&hash), position.validate()) else {
        return invalid();
    };
    match state.sync.save_position(session.user.id, &doc, position) {
        Ok(()) => no_content(),
        Err(error) => failed(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn validated_positions_stay_in_range(page in 0u32..200_000, scale in proptest::option::of(-5.0f64..10.0)) {
            if let Some(p) = (Position { page, scale }).validate() {
                prop_assert!((1..=MAX_PAGE).contains(&p.page));
                if let Some(s) = p.scale {
                    prop_assert!((MIN_SCALE..=MAX_SCALE).contains(&s));
                    prop_assert_eq!((s * 100.0).round() / 100.0, s);
                }
            }
        }

        #[test]
        fn doc_hash_accepts_only_64_lower_hex(raw in ".{0,80}") {
            let ok = raw.len() == 64
                && raw.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            prop_assert_eq!(DocHash::parse(&raw).is_some(), ok);
        }
    }

    #[test]
    fn non_finite_scale_is_rejected() {
        for scale in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(Position {
                page: 1,
                scale: Some(scale)
            }
            .validate()
            .is_none());
        }
    }

    #[test]
    fn prefs_zoom_is_optional_and_bounded() {
        let old: Prefs = serde_json::from_str(
            r#"{"language":"da","source_language":"en","recent":[],"mode":"translation"}"#,
        )
        .unwrap();
        assert_eq!(old.zoom, None);
        let ok = Prefs {
            zoom: Some(1.234),
            ..old.clone()
        }
        .validate()
        .unwrap();
        assert_eq!(ok.zoom, Some(1.23));
        assert!(Prefs {
            zoom: Some(9.0),
            ..old.clone()
        }
        .validate()
        .is_none());
        assert!(Prefs {
            zoom: Some(f64::NAN),
            ..old
        }
        .validate()
        .is_none());
    }

    #[test]
    fn recent_list_is_bounded() {
        let prefs = Prefs {
            language: "da".into(),
            source_language: "en".into(),
            recent: vec!["da".into(); MAX_RECENT + 1],
            mode: Mode::Definition,
            zoom: None,
        };
        assert!(prefs.validate().is_none());
    }
}
