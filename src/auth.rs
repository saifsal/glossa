//! Email/password accounts with hashed sessions, email verification, and
//! password reset by email.
//!
//! Password hashes go through system `libargon2` (see [`crate::sys`]). Mail is
//! queued in the same SQLite database and delivered by [`crate::mailer`].
//!
//! Rules that hold across the module:
//! - An account cannot sign in or use a session until its email is verified.
//! - Answers to `/register`, `/forgot`, and `/verify/resend` never reveal
//!   whether an address has an account; unknown emails still pay for Argon2.
//! - Email links carry single-use tokens; only their SHA-256 is stored. A GET
//!   never consumes a token (mail scanners follow links), only a POST does.
//! - Argon2 runs on the blocking pool and never while the SQLite mutex is held.

use crate::mailer::{escape_html, Email, Outbox};
use crate::ratelimit::{client_key, RateLimiter};
use askama::Template;
use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Form;
use axum::Router;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use cookie::time::Duration as CookieDuration;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---- App-specific settings (the rest of the file is shared with accumu.cc) ----

/// Product name used in page titles and email copy.
const APP_NAME: &str = "Glossa";
const COOKIE_NAME: &str = "glossa_session";
/// Link base used when `--public-url` is not given (local development).
const DEFAULT_PUBLIC_URL: &str = "http://localhost:8082";

// ---- Policy ----

const SESSION_DAYS: i64 = 14;
const MIN_PASSWORD: usize = 8;
/// Upper bound on password bytes, so Argon2 input stays small.
const MAX_PASSWORD: usize = 1024;
const MAX_EMAIL: usize = 254;
const MAX_NAME: usize = 80;
const LOGIN_WINDOW_SECS: i64 = 900;
const LOGIN_MAX_ATTEMPTS: u32 = 10;
/// Login-attempt entries kept before expired windows are swept.
const LOGIN_SWEEP_AT: usize = 4_096;
const VERIFY_TOKEN_SECS: i64 = 24 * 3600;
const RESET_TOKEN_SECS: i64 = 30 * 60;
/// Emails sent to one address per hour, across all kinds.
const MAIL_PER_ADDRESS_PER_HOUR: u32 = 3;
/// `/register` posts per client IP per hour.
const REGISTER_PER_IP_PER_HOUR: u32 = 10;
/// `/forgot` and `/verify/resend` posts per client IP per hour.
const RECOVERY_PER_IP_PER_HOUR: u32 = 20;
const HOUR: Duration = Duration::from_secs(3600);
/// Database layout version stored in `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 2;

/// A real Argon2 hash that no password matches; unknown emails are verified
/// against it so their response takes as long as a wrong password.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    let mut pad = [0u8; 16];
    let _ = getrandom::fill(&mut pad);
    crate::sys::hash_password(&hex(&pad)).unwrap_or_default()
});

#[derive(Clone)]
pub struct AuthDb {
    conn: Arc<Mutex<Connection>>,
    outbox: Outbox,
    secure_cookies: bool,
    public_url: Arc<str>,
    login_attempts: Arc<Mutex<HashMap<String, (u32, i64)>>>,
    mail_per_address: RateLimiter,
    register_per_ip: RateLimiter,
    recovery_per_ip: RateLimiter,
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct SessionUser {
    pub user: User,
    pub csrf: String,
}

/// What an email link is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Verify,
    Reset,
}

impl Purpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Reset => "reset",
        }
    }

    fn lifetime_secs(self) -> i64 {
        match self {
            Self::Verify => VERIFY_TOKEN_SECS,
            Self::Reset => RESET_TOKEN_SECS,
        }
    }
}

/// A raw email-link token: exactly 64 lowercase hex characters. Anything else
/// is rejected before it reaches the database.
///
/// ```
/// use glossa::auth::LinkToken;
/// assert!(LinkToken::parse(&"ab".repeat(32)).is_some());
/// assert!(LinkToken::parse("short").is_none());
/// assert!(LinkToken::parse(&"AB".repeat(32)).is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkToken(String);

impl LinkToken {
    pub fn parse(raw: &str) -> Option<Self> {
        is_token_bytes(raw.trim().as_bytes()).then(|| Self(raw.trim().to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// True for exactly 64 bytes of `[0-9a-f]`. An index loop, so Kani can prove it.
fn is_token_bytes(bytes: &[u8]) -> bool {
    if bytes.len() != 64 {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return false;
        }
        i += 1;
    }
    true
}

/// A password that meets the length policy (8 to 1024 bytes).
///
/// ```
/// use glossa::auth::NewPassword;
/// assert!(NewPassword::parse("password123").is_ok());
/// assert!(NewPassword::parse("short").is_err());
/// ```
pub struct NewPassword(String);

impl NewPassword {
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        if raw.len() < MIN_PASSWORD {
            Err(AuthError::WeakPassword)
        } else if raw.len() > MAX_PASSWORD {
            Err(AuthError::PasswordTooLong)
        } else {
            Ok(Self(raw.to_string()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A plausible, trimmed email address (contains `@`, at most 254 bytes, no
/// whitespace or control characters).
///
/// ```
/// use glossa::auth::EmailAddress;
/// assert_eq!(EmailAddress::parse("  a@example.com ").unwrap().as_str(), "a@example.com");
/// assert!(EmailAddress::parse("nope").is_none());
/// assert!(EmailAddress::parse("a b@example.com").is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailAddress(String);

impl EmailAddress {
    pub fn parse(raw: &str) -> Option<Self> {
        let email = raw.trim();
        let at = email.find('@')?;
        let ok = email.len() >= 3
            && email.len() <= MAX_EMAIL
            && at > 0
            && at + 1 < email.len()
            && !email.chars().any(|c| c.is_whitespace() || c.is_control());
        ok.then(|| Self(email.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn key(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_token(raw: &str) -> String {
    hex(&Sha256::digest(raw.as_bytes()))
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("OS random source");
    hex(&buf)
}

/// Compare secrets without an early exit on the first differing byte.
///
/// ```
/// use glossa::auth::constant_time_eq;
/// assert!(constant_time_eq("abc", "abc"));
/// assert!(!constant_time_eq("abc", "abd"));
/// assert!(!constant_time_eq("abc", "ab"));
/// ```
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Bring a database at any earlier layout up to [`SCHEMA_VERSION`].
fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let tx = conn.transaction()?;
    if version < 1 {
        // Version 0 databases from before versioning already have these.
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                csrf TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            ",
        )?;
    }
    if version < 2 {
        // Existing accounts stay unverified and must confirm on next login.
        tx.execute_batch(
            "
            ALTER TABLE users ADD COLUMN email_verified_at INTEGER;
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE TABLE auth_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                purpose TEXT NOT NULL CHECK (purpose IN ('verify', 'reset')),
                token_hash TEXT NOT NULL UNIQUE,
                -- Sign-up details applied when this verify link is used, so the
                -- password belongs to whoever registered from that link.
                password_hash TEXT,
                name TEXT,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX idx_auth_tokens_user ON auth_tokens(user_id, purpose);
            CREATE TABLE outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                to_addr TEXT NOT NULL,
                subject TEXT NOT NULL,
                text_body TEXT NOT NULL,
                html_body TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL,
                last_error TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX idx_outbox_due ON outbox(next_attempt_at);
            ",
        )?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()
}

/// Account row fields used by the flows.
struct Account {
    id: i64,
    email: String,
    password_hash: String,
    verified: bool,
}

fn find_account(conn: &Connection, email: &str) -> rusqlite::Result<Option<Account>> {
    conn.query_row(
        "SELECT id, email, password_hash, email_verified_at IS NOT NULL FROM users WHERE email = ?1",
        params![email],
        |r| {
            Ok(Account {
                id: r.get(0)?,
                email: r.get(1)?,
                password_hash: r.get(2)?,
                verified: r.get(3)?,
            })
        },
    )
    .optional()
}

/// Store a fresh token for `user_id`, replacing any earlier one of the same
/// purpose, and return the raw value for the link.
fn issue_token(
    tx: &Transaction,
    user_id: i64,
    purpose: Purpose,
    signup: Option<(&str, &str)>,
) -> rusqlite::Result<LinkToken> {
    let raw = random_hex(32);
    let now = now();
    tx.execute(
        "DELETE FROM auth_tokens WHERE user_id = ?1 AND purpose = ?2",
        params![user_id, purpose.as_str()],
    )?;
    tx.execute(
        "INSERT INTO auth_tokens(user_id, purpose, token_hash, password_hash, name, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            user_id,
            purpose.as_str(),
            hash_token(&raw),
            signup.map(|s| s.0),
            signup.map(|s| s.1),
            now + purpose.lifetime_secs(),
            now
        ],
    )?;
    Ok(LinkToken(raw))
}

/// Start a session for `user_id`; returns `(raw cookie value, csrf)`.
fn start_session(conn: &Connection, user_id: i64) -> rusqlite::Result<(String, String)> {
    let raw = random_hex(32);
    let csrf = random_hex(16);
    let now = now();
    // Expired sessions are never read again; drop them as new ones start.
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])?;
    conn.execute(
        "INSERT INTO sessions(user_id, token_hash, csrf, expires_at) VALUES (?1, ?2, ?3, ?4)",
        params![user_id, hash_token(&raw), csrf, now + SESSION_DAYS * 86400],
    )?;
    Ok((raw, csrf))
}

impl AuthDb {
    pub fn open(path: impl AsRef<Path>, secure_cookies: bool) -> Result<Self, String> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut conn = Connection::open(path).map_err(|e| e.to_string())?;
        migrate(&mut conn).map_err(|e| e.to_string())?;
        let conn = Arc::new(Mutex::new(conn));
        Ok(Self {
            outbox: Outbox::new(conn.clone()),
            conn,
            secure_cookies,
            public_url: Arc::from(DEFAULT_PUBLIC_URL),
            login_attempts: Arc::new(Mutex::new(HashMap::new())),
            mail_per_address: RateLimiter::new(MAIL_PER_ADDRESS_PER_HOUR, HOUR),
            register_per_ip: RateLimiter::new(REGISTER_PER_IP_PER_HOUR, HOUR),
            recovery_per_ip: RateLimiter::new(RECOVERY_PER_IP_PER_HOUR, HOUR),
        })
    }

    /// Set the absolute origin used in email links, e.g. `https://accumu.cc`.
    pub fn with_public_url(mut self, url: &str) -> Self {
        self.public_url = Arc::from(url.trim_end_matches('/'));
        self
    }

    /// The outbox this database queues mail in.
    pub fn outbox(&self) -> Outbox {
        self.outbox.clone()
    }

    fn login_rate_ok(&self, email: &str) -> bool {
        let key = email.trim().to_ascii_lowercase();
        let Ok(mut map) = self.login_attempts.lock() else {
            return false;
        };
        let now = now();
        if map.len() >= LOGIN_SWEEP_AT {
            map.retain(|_, (_, start)| now - *start < LOGIN_WINDOW_SECS);
        }
        match map.get(&key).copied() {
            Some((count, start)) if now - start < LOGIN_WINDOW_SECS => count < LOGIN_MAX_ATTEMPTS,
            _ => {
                map.insert(key, (0, now));
                true
            }
        }
    }

    fn record_login_failure(&self, email: &str) {
        let key = email.trim().to_ascii_lowercase();
        if let Ok(mut map) = self.login_attempts.lock() {
            let now = now();
            let entry = map.entry(key).or_insert((0, now));
            if now - entry.1 >= LOGIN_WINDOW_SECS {
                *entry = (1, now);
            } else {
                entry.0 = entry.0.saturating_add(1);
            }
        }
    }

    fn clear_login_failures(&self, email: &str) {
        let key = email.trim().to_ascii_lowercase();
        if let Ok(mut map) = self.login_attempts.lock() {
            map.remove(&key);
        }
    }

    /// Run `body` in one transaction. Mail it queued is announced to the
    /// worker after commit.
    fn transact<T>(
        &self,
        body: impl FnOnce(&Transaction) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        let result = {
            let mut conn = self.conn.lock().map_err(|_| AuthError::Internal)?;
            let tx = conn.transaction().map_err(|_| AuthError::Internal)?;
            let value = body(&tx)?;
            tx.commit().map_err(|_| AuthError::Internal)?;
            value
        };
        self.outbox.wake();
        Ok(result)
    }

    /// Queue `email` unless this address already got its hourly allowance.
    fn queue_mail(&self, tx: &Transaction, address: &EmailAddress, email: Email) {
        if self.mail_per_address.allow(&address.key()) {
            if let Err(error) = Outbox::queue(tx, &email) {
                eprintln!("could not queue mail: {error}");
            }
        }
    }

    fn link(&self, path: &str, token: &LinkToken) -> String {
        format!("{}{path}?token={}", self.public_url, token.as_str())
    }

    fn verify_email(&self, to: &str, token: &LinkToken) -> Email {
        let link = self.link("/verify", token);
        compose(
            to,
            &format!("Confirm your email for {APP_NAME}"),
            &[
                &format!(
                    "Confirm your email address to finish setting up your {APP_NAME} account:"
                ),
                &link,
                "The link expires in 24 hours. If you did not sign up, you can ignore this email.",
            ],
            Some(&link),
        )
    }

    fn already_registered_email(&self, to: &str) -> Email {
        let base = &self.public_url;
        compose(
            to,
            &format!("Your {APP_NAME} account"),
            &[
                &format!("Someone tried to create a {APP_NAME} account with this email address, but it already has one."),
                &format!("Log in: {base}/login"),
                &format!("Forgot your password? Reset it: {base}/forgot"),
                "If this was not you, you can ignore this email.",
            ],
            None,
        )
    }

    fn reset_email(&self, to: &str, token: &LinkToken) -> Email {
        let link = self.link("/reset", token);
        compose(
            to,
            &format!("Reset your {APP_NAME} password"),
            &[
                &format!("Use this link to choose a new {APP_NAME} password:"),
                &link,
                "The link expires in 30 minutes. If you did not ask for this, ignore this email; your password stays the same.",
            ],
            Some(&link),
        )
    }

    /// Sign up. Always succeeds for valid input, whatever the address's state:
    /// a new address gets an unverified account and a confirmation link, an
    /// unverified one gets a fresh link, and a verified one gets a notice. No
    /// session is created until the link is used.
    pub fn register(&self, email: &str, name: &str, password: &str) -> Result<(), AuthError> {
        let email = EmailAddress::parse(email).ok_or(AuthError::Invalid)?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME {
            return Err(AuthError::Invalid);
        }
        let password = NewPassword::parse(password)?;
        // Hash before looking anything up so every branch costs the same.
        let hash = crate::sys::hash_password(password.as_str()).map_err(|_| AuthError::Internal)?;
        self.transact(|tx| {
            match find_account(tx, email.as_str()).map_err(|_| AuthError::Internal)? {
                None => {
                    tx.execute(
                        "INSERT INTO users(email, name, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
                        params![email.as_str(), name, hash, now()],
                    )
                    .map_err(|_| AuthError::Internal)?;
                    let id = tx.last_insert_rowid();
                    let token = issue_token(tx, id, Purpose::Verify, Some((&hash, name)))
                        .map_err(|_| AuthError::Internal)?;
                    self.queue_mail(tx, &email, self.verify_email(email.as_str(), &token));
                }
                Some(account) if !account.verified => {
                    let token = issue_token(tx, account.id, Purpose::Verify, Some((&hash, name)))
                        .map_err(|_| AuthError::Internal)?;
                    self.queue_mail(tx, &email, self.verify_email(&account.email, &token));
                }
                Some(account) => {
                    self.queue_mail(tx, &email, self.already_registered_email(&account.email));
                }
            }
            Ok(())
        })
    }

    /// Use a verify link: mark the email verified, apply the sign-up details
    /// stored with the link, and start a session.
    pub fn verify(&self, token: &LinkToken) -> Result<(String, String), AuthError> {
        self.transact(|tx| {
            let row = tx
                .query_row(
                    "SELECT id, user_id, password_hash, name FROM auth_tokens
                     WHERE token_hash = ?1 AND purpose = 'verify' AND expires_at > ?2",
                    params![hash_token(token.as_str()), now()],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|_| AuthError::Internal)?;
            let Some((token_id, user_id, password_hash, name)) = row else {
                return Err(AuthError::BadLink);
            };
            tx.execute("DELETE FROM auth_tokens WHERE id = ?1", params![token_id])
                .map_err(|_| AuthError::Internal)?;
            tx.execute(
                "UPDATE users SET
                    email_verified_at = COALESCE(email_verified_at, ?2),
                    password_hash = COALESCE(?3, password_hash),
                    name = COALESCE(?4, name)
                 WHERE id = ?1",
                params![user_id, now(), password_hash, name],
            )
            .map_err(|_| AuthError::Internal)?;
            start_session(tx, user_id).map_err(|_| AuthError::Internal)
        })
    }

    /// Send a fresh verify link if `email` has an unverified account. Silent
    /// either way.
    pub fn resend_verification(&self, email: &str) -> Result<(), AuthError> {
        let Some(email) = EmailAddress::parse(email) else {
            return Ok(());
        };
        self.transact(|tx| {
            if let Some(account) =
                find_account(tx, email.as_str()).map_err(|_| AuthError::Internal)?
            {
                if !account.verified {
                    let token = issue_token(tx, account.id, Purpose::Verify, None)
                        .map_err(|_| AuthError::Internal)?;
                    self.queue_mail(tx, &email, self.verify_email(&account.email, &token));
                }
            }
            Ok(())
        })
    }

    /// Check a password and start a session; returns `(raw cookie value, csrf)`.
    /// A correct password on an unverified account sends a new link instead.
    pub fn login(&self, email: &str, password: &str) -> Result<(String, String), AuthError> {
        if !self.login_rate_ok(email) {
            return Err(AuthError::RateLimited);
        }
        let email_raw = email.trim();
        // Argon2 takes tens of milliseconds; verify without holding the
        // connection so session lookups on other requests are not stalled.
        let account = {
            let conn = self.conn.lock().map_err(|_| AuthError::Internal)?;
            find_account(&conn, email_raw).map_err(|_| AuthError::Internal)?
        };
        let Some(account) = account else {
            let _ = crate::sys::verify_password(password, &DUMMY_HASH);
            self.record_login_failure(email_raw);
            return Err(AuthError::Invalid);
        };
        if !crate::sys::verify_password(password, &account.password_hash) {
            self.record_login_failure(email_raw);
            return Err(AuthError::Invalid);
        }
        self.clear_login_failures(email_raw);
        if !account.verified {
            let address = EmailAddress(account.email.clone());
            self.transact(|tx| {
                let token = issue_token(tx, account.id, Purpose::Verify, None)
                    .map_err(|_| AuthError::Internal)?;
                self.queue_mail(tx, &address, self.verify_email(&account.email, &token));
                Ok(())
            })?;
            return Err(AuthError::Unverified);
        }
        let conn = self.conn.lock().map_err(|_| AuthError::Internal)?;
        start_session(&conn, account.id).map_err(|_| AuthError::Internal)
    }

    /// Email a reset link if `email` has an account. Silent either way.
    pub fn request_password_reset(&self, email: &str) -> Result<(), AuthError> {
        let Some(email) = EmailAddress::parse(email) else {
            return Ok(());
        };
        self.transact(|tx| {
            if let Some(account) =
                find_account(tx, email.as_str()).map_err(|_| AuthError::Internal)?
            {
                let token = issue_token(tx, account.id, Purpose::Reset, None)
                    .map_err(|_| AuthError::Internal)?;
                self.queue_mail(tx, &email, self.reset_email(&account.email, &token));
            }
            Ok(())
        })
    }

    /// Whether a reset link is still usable (for showing the form).
    pub fn reset_link_valid(&self, token: &LinkToken) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT 1 FROM auth_tokens WHERE token_hash = ?1 AND purpose = 'reset' AND expires_at > ?2",
            params![hash_token(token.as_str()), now()],
            |_| Ok(()),
        )
        .is_ok()
    }

    /// Use a reset link: set the password, sign out every existing session,
    /// mark the email verified (the link proves ownership), and start a new
    /// session.
    pub fn reset_password(
        &self,
        token: &LinkToken,
        password: &str,
    ) -> Result<(String, String), AuthError> {
        let password = NewPassword::parse(password)?;
        if !self.reset_link_valid(token) {
            return Err(AuthError::BadLink);
        }
        let hash = crate::sys::hash_password(password.as_str()).map_err(|_| AuthError::Internal)?;
        self.transact(|tx| {
            let user_id: Option<i64> = tx
                .query_row(
                    "SELECT user_id FROM auth_tokens
                     WHERE token_hash = ?1 AND purpose = 'reset' AND expires_at > ?2",
                    params![hash_token(token.as_str()), now()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| AuthError::Internal)?;
            let Some(user_id) = user_id else {
                return Err(AuthError::BadLink);
            };
            tx.execute(
                "UPDATE users SET password_hash = ?2,
                    email_verified_at = COALESCE(email_verified_at, ?3)
                 WHERE id = ?1",
                params![user_id, hash, now()],
            )
            .map_err(|_| AuthError::Internal)?;
            // Every outstanding link and session predates the new password.
            tx.execute(
                "DELETE FROM auth_tokens WHERE user_id = ?1",
                params![user_id],
            )
            .map_err(|_| AuthError::Internal)?;
            tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])
                .map_err(|_| AuthError::Internal)?;
            start_session(tx, user_id).map_err(|_| AuthError::Internal)
        })
    }

    pub fn user_from_token(&self, raw: &str) -> Option<SessionUser> {
        let token_hash = hash_token(raw);
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT u.id, u.email, u.name, s.csrf
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1 AND s.expires_at > ?2
               AND u.email_verified_at IS NOT NULL",
            params![token_hash, now()],
            |r| {
                Ok(SessionUser {
                    user: User {
                        id: r.get(0)?,
                        email: r.get(1)?,
                        name: r.get(2)?,
                    },
                    csrf: r.get(3)?,
                })
            },
        )
        .ok()
    }

    pub fn logout(&self, raw: &str) {
        let token_hash = hash_token(raw);
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                params![token_hash],
            );
        }
    }

    pub fn session_cookie(&self, raw: &str) -> Cookie<'static> {
        let mut cookie = Cookie::build((COOKIE_NAME, raw.to_string()))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(CookieDuration::days(SESSION_DAYS))
            .build();
        if self.secure_cookies {
            cookie.set_secure(true);
        }
        cookie
    }

    pub fn clear_cookie(&self) -> Cookie<'static> {
        let mut cookie = Cookie::build((COOKIE_NAME, ""))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(CookieDuration::seconds(0))
            .build();
        if self.secure_cookies {
            cookie.set_secure(true);
        }
        cookie
    }

    /// Create a verified user and a session for tests; returns the raw cookie
    /// value.
    pub fn test_session(&self, email: &str, name: &str, password: &str) -> String {
        let _ = self.register(email, name, password);
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "UPDATE users SET email_verified_at = ?2 WHERE email = ?1",
                params![email.trim(), now()],
            );
        }
        self.login(email, password).expect("test login").0
    }
}

/// Plain-text and HTML bodies from the same paragraphs. `button` turns the
/// matching paragraph into a link.
fn compose(to: &str, subject: &str, paragraphs: &[&str], button: Option<&str>) -> Email {
    let text = paragraphs.join("\n\n");
    let html_body: String = paragraphs
        .iter()
        .map(|p| {
            let escaped = escape_html(p);
            if Some(*p) == button {
                format!("<p><a href=\"{escaped}\">{escaped}</a></p>")
            } else {
                format!("<p>{escaped}</p>")
            }
        })
        .collect();
    Email {
        to: to.to_string(),
        subject: subject.to_string(),
        text: format!("{text}\n\n— {APP_NAME}\n"),
        html: format!(
            "<!DOCTYPE html><html><body style=\"font-family:sans-serif;line-height:1.5\">{html_body}<p>— {APP_NAME}</p></body></html>"
        ),
    }
}

#[derive(Debug)]
pub enum AuthError {
    Invalid,
    WeakPassword,
    PasswordTooLong,
    RateLimited,
    Unverified,
    BadLink,
    Internal,
}

impl AuthError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Invalid => "Invalid email or password.",
            Self::WeakPassword => "Password must be at least 8 characters.",
            Self::PasswordTooLong => "Password must be at most 1024 characters.",
            Self::RateLimited => "Too many attempts. Try again later.",
            Self::Unverified => {
                "Confirm your email address first. We have sent a new confirmation link to your inbox."
            }
            Self::BadLink => "This link is invalid or has expired.",
            Self::Internal => "Something went wrong. Try again.",
        }
    }
}

pub fn routes() -> Router<crate::AppState> {
    Router::new()
        .route("/login", get(login_get).post(login_post))
        .route("/register", get(register_get).post(register_post))
        .route("/logout", post(logout_post))
        .route("/verify", get(verify_get).post(verify_post))
        .route("/verify/resend", get(resend_get).post(resend_post))
        .route("/forgot", get(forgot_get).post(forgot_post))
        .route("/reset", get(reset_get).post(reset_post))
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct RegisterForm {
    name: String,
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct LogoutForm {
    csrf: String,
}

#[derive(Deserialize)]
struct EmailForm {
    email: String,
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct TokenForm {
    token: String,
}

#[derive(Deserialize)]
struct ResetForm {
    token: String,
    password: String,
}

pub fn session_from_jar(auth: &AuthDb, jar: &CookieJar) -> Option<SessionUser> {
    let raw = jar.get(COOKIE_NAME)?.value();
    auth.user_from_token(raw)
}

/// Whether a submitted CSRF value matches the session's, in constant time.
pub fn csrf_matches(session: &SessionUser, submitted: &str) -> bool {
    constant_time_eq(&session.csrf, submitted)
}

pub fn cookie_header(raw: &str) -> String {
    format!("{COOKIE_NAME}={raw}")
}

/// Run an Argon2-backed auth call on the blocking pool, off the async workers.
async fn blocking<T: Send + 'static>(
    auth: &AuthDb,
    call: impl FnOnce(&AuthDb) -> Result<T, AuthError> + Send + 'static,
) -> Result<T, AuthError> {
    let auth = auth.clone();
    tokio::task::spawn_blocking(move || call(&auth))
        .await
        .unwrap_or(Err(AuthError::Internal))
}

fn signed_in(jar: CookieJar, auth: &AuthDb, raw: &str) -> Response {
    let jar = jar.add(auth.session_cookie(raw));
    (jar, Redirect::to("/")).into_response()
}

async fn login_get(jar: CookieJar, State(state): State<crate::AppState>) -> Response {
    if session_from_jar(&state.auth, &jar).is_some() {
        return Redirect::to("/").into_response();
    }
    AuthPage::new(Kind::Login).into_response()
}

async fn login_post(
    jar: CookieJar,
    State(state): State<crate::AppState>,
    Form(form): Form<LoginForm>,
) -> Response {
    match blocking(&state.auth, move |auth| {
        auth.login(&form.email, &form.password)
    })
    .await
    {
        Ok((raw, _)) => signed_in(jar, &state.auth, &raw),
        Err(err) => AuthPage::new(Kind::Login).error(err).into_response(),
    }
}

async fn register_get(jar: CookieJar, State(state): State<crate::AppState>) -> Response {
    if session_from_jar(&state.auth, &jar).is_some() {
        return Redirect::to("/").into_response();
    }
    AuthPage::new(Kind::Register).into_response()
}

async fn register_post(
    headers: HeaderMap,
    State(state): State<crate::AppState>,
    Form(form): Form<RegisterForm>,
) -> Response {
    if !state.auth.register_per_ip.allow(&client_key(&headers)) {
        return too_many(Kind::Register);
    }
    let result = blocking(&state.auth, move |auth| {
        auth.register(&form.email, &form.name, &form.password)
    })
    .await;
    match result {
        Ok(()) => AuthPage::notice(
            "Check your inbox",
            "We have sent an email to that address. Open the link in it to confirm your account; it expires in 24 hours. If nothing arrives, check your spam folder.",
        )
        .into_response(),
        Err(err) => AuthPage::new(Kind::Register).error(err).into_response(),
    }
}

async fn logout_post(
    jar: CookieJar,
    State(state): State<crate::AppState>,
    Form(form): Form<LogoutForm>,
) -> Response {
    if let Some(session) = session_from_jar(&state.auth, &jar) {
        if csrf_matches(&session, &form.csrf) {
            if let Some(raw) = jar.get(COOKIE_NAME).map(|c| c.value().to_string()) {
                state.auth.logout(&raw);
            }
        }
    }
    let jar = jar.add(state.auth.clear_cookie());
    (jar, Redirect::to("/login")).into_response()
}

/// Show a one-button confirmation form. Following the link alone changes
/// nothing, so mail scanners cannot use it up.
async fn verify_get(Query(query): Query<TokenQuery>) -> Response {
    match query.token.as_deref().and_then(LinkToken::parse) {
        Some(token) => AuthPage::new(Kind::Verify).token(token).into_response(),
        None => AuthPage::new(Kind::Resend)
            .error(AuthError::BadLink)
            .into_response(),
    }
}

async fn verify_post(
    jar: CookieJar,
    State(state): State<crate::AppState>,
    Form(form): Form<TokenForm>,
) -> Response {
    let Some(token) = LinkToken::parse(&form.token) else {
        return AuthPage::new(Kind::Resend)
            .error(AuthError::BadLink)
            .into_response();
    };
    match blocking(&state.auth, move |auth| auth.verify(&token)).await {
        Ok((raw, _)) => signed_in(jar, &state.auth, &raw),
        Err(err) => AuthPage::new(Kind::Resend).error(err).into_response(),
    }
}

async fn resend_get() -> Response {
    AuthPage::new(Kind::Resend).into_response()
}

async fn resend_post(
    headers: HeaderMap,
    State(state): State<crate::AppState>,
    Form(form): Form<EmailForm>,
) -> Response {
    if !state.auth.recovery_per_ip.allow(&client_key(&headers)) {
        return too_many(Kind::Resend);
    }
    let _ = blocking(&state.auth, move |auth| {
        auth.resend_verification(&form.email)
    })
    .await;
    AuthPage::notice(
        "Check your inbox",
        "If that address has an account waiting for confirmation, we have sent a new link to it. The link expires in 24 hours.",
    )
    .into_response()
}

async fn forgot_get() -> Response {
    AuthPage::new(Kind::Forgot).into_response()
}

async fn forgot_post(
    headers: HeaderMap,
    State(state): State<crate::AppState>,
    Form(form): Form<EmailForm>,
) -> Response {
    if !state.auth.recovery_per_ip.allow(&client_key(&headers)) {
        return too_many(Kind::Forgot);
    }
    let _ = blocking(&state.auth, move |auth| {
        auth.request_password_reset(&form.email)
    })
    .await;
    AuthPage::notice(
        "Check your inbox",
        "If an account uses that address, we have sent it a link to reset the password. The link expires in 30 minutes.",
    )
    .into_response()
}

async fn reset_get(
    State(state): State<crate::AppState>,
    Query(query): Query<TokenQuery>,
) -> Response {
    match query.token.as_deref().and_then(LinkToken::parse) {
        Some(token) if state.auth.reset_link_valid(&token) => {
            AuthPage::new(Kind::Reset).token(token).into_response()
        }
        _ => AuthPage::new(Kind::Forgot)
            .error(AuthError::BadLink)
            .into_response(),
    }
}

async fn reset_post(
    jar: CookieJar,
    State(state): State<crate::AppState>,
    Form(form): Form<ResetForm>,
) -> Response {
    let Some(token) = LinkToken::parse(&form.token) else {
        return AuthPage::new(Kind::Forgot)
            .error(AuthError::BadLink)
            .into_response();
    };
    let retry = token.clone();
    match blocking(&state.auth, move |auth| {
        auth.reset_password(&token, &form.password)
    })
    .await
    {
        Ok((raw, _)) => signed_in(jar, &state.auth, &raw),
        Err(AuthError::BadLink) => AuthPage::new(Kind::Forgot)
            .error(AuthError::BadLink)
            .into_response(),
        Err(err) => AuthPage::new(Kind::Reset)
            .token(retry)
            .error(err)
            .into_response(),
    }
}

fn too_many(kind: Kind) -> Response {
    let mut response = AuthPage::new(kind)
        .error(AuthError::RateLimited)
        .into_response();
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    response
}

/// Redirect unauthenticated requests for gated routes. Otherwise the
/// [`SessionUser`] is added to the request extensions, so handlers take it with
/// `Extension<SessionUser>` instead of looking the session up again.
pub async fn require_auth_middleware(
    State(state): State<crate::AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let jar = CookieJar::from_headers(req.headers());
    match session_from_jar(&state.auth, &jar) {
        Some(session) => {
            req.extensions_mut().insert(session);
            next.run(req).await
        }
        None => Redirect::to("/login").into_response(),
    }
}

/// Which form the auth page shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Login,
    Register,
    Verify,
    Resend,
    Forgot,
    Reset,
    Notice,
}

#[derive(Template)]
#[template(path = "auth.html")]
struct AuthTemplate {
    app: &'static str,
    title: &'static str,
    kind: &'static str,
    error: Option<&'static str>,
    message: &'static str,
    token: String,
}

struct AuthPage {
    kind: Kind,
    title: &'static str,
    error: Option<&'static str>,
    message: &'static str,
    token: String,
}

impl AuthPage {
    fn new(kind: Kind) -> Self {
        let title = match kind {
            Kind::Login => "Log in",
            Kind::Register => "Create account",
            Kind::Verify => "Confirm your email",
            Kind::Resend => "Resend confirmation",
            Kind::Forgot => "Reset password",
            Kind::Reset => "Choose a new password",
            Kind::Notice => "",
        };
        Self {
            kind,
            title,
            error: None,
            message: "",
            token: String::new(),
        }
    }

    fn notice(title: &'static str, message: &'static str) -> Self {
        Self {
            title,
            message,
            ..Self::new(Kind::Notice)
        }
    }

    fn error(mut self, error: AuthError) -> Self {
        self.error = Some(error.message());
        self
    }

    fn token(mut self, token: LinkToken) -> Self {
        self.token = token.0;
        self
    }
}

impl IntoResponse for AuthPage {
    fn into_response(self) -> Response {
        let kind = match self.kind {
            Kind::Login => "login",
            Kind::Register => "register",
            Kind::Verify => "verify",
            Kind::Resend => "resend",
            Kind::Forgot => "forgot",
            Kind::Reset => "reset",
            Kind::Notice => "notice",
        };
        let mut response = crate::render(AuthTemplate {
            app: APP_NAME,
            title: self.title,
            kind,
            error: self.error,
            message: self.message,
            token: self.token,
        });
        // Auth pages can carry link tokens; keep them out of every cache.
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn temp_db(name: &str) -> AuthDb {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("glossa-auth-{name}-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        AuthDb::open(dir.join("glossa.db"), false)
            .unwrap()
            .with_public_url("https://example.test/")
    }

    fn count(auth: &AuthDb, sql: &str) -> i64 {
        let conn = auth.conn.lock().unwrap();
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// The token in the newest queued link to `path`.
    fn last_link(auth: &AuthDb, path: &str) -> LinkToken {
        let needle = format!("https://example.test{path}?token=");
        let mail = auth
            .outbox()
            .pending()
            .into_iter()
            .rev()
            .find(|row| row.email.text.contains(&needle))
            .expect("queued link");
        let start = mail.email.text.find(&needle).unwrap() + needle.len();
        LinkToken::parse(&mail.email.text[start..start + 64]).unwrap()
    }

    fn verified(auth: &AuthDb, email: &str, password: &str) -> String {
        auth.test_session(email, "User", password)
    }

    #[test]
    fn login_purges_expired_sessions() {
        let auth = temp_db("purge");
        verified(&auth, "a@example.com", "password123");
        let user: i64 = count(&auth, "SELECT id FROM users");
        auth.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO sessions(user_id, token_hash, csrf, expires_at) VALUES (?1, 'old', 'x', 1)",
                params![user],
            )
            .unwrap();
        let (raw, _) = auth.login("a@example.com", "password123").unwrap();
        assert_eq!(
            count(
                &auth,
                "SELECT COUNT(*) FROM sessions WHERE token_hash = 'old'"
            ),
            0
        );
        assert!(auth.user_from_token(&raw).is_some());
    }

    #[test]
    fn login_attempts_map_is_swept() {
        let auth = temp_db("sweep");
        {
            let mut map = auth.login_attempts.lock().unwrap();
            for i in 0..LOGIN_SWEEP_AT {
                map.insert(format!("{i}@example.com"), (1, 0));
            }
        }
        assert!(auth.login_rate_ok("fresh@example.com"));
        assert_eq!(auth.login_attempts.lock().unwrap().len(), 1);
    }

    #[test]
    fn rate_limit_is_per_case_folded_email() {
        let auth = temp_db("rate");
        verified(&auth, "b@example.com", "password123");
        for _ in 0..LOGIN_MAX_ATTEMPTS {
            assert!(matches!(
                auth.login("B@example.com", "wrong-pass"),
                Err(AuthError::Invalid)
            ));
        }
        assert!(matches!(
            auth.login("b@example.com", "password123"),
            Err(AuthError::RateLimited)
        ));
    }

    #[test]
    fn register_queues_link_and_creates_no_session() {
        let auth = temp_db("register");
        auth.register("new@example.com", "New", "password123")
            .unwrap();
        assert_eq!(count(&auth, "SELECT COUNT(*) FROM sessions"), 0);
        let mail = auth.outbox().pending();
        assert_eq!(mail.len(), 1);
        assert_eq!(mail[0].email.to, "new@example.com");
        assert!(mail[0]
            .email
            .html
            .contains("<a href=\"https://example.test/verify?token="));
        assert!(matches!(
            auth.login("new@example.com", "password123"),
            Err(AuthError::Unverified)
        ));
        assert_eq!(auth.outbox().pending().len(), 2, "login sent a new link");
    }

    #[test]
    fn verify_link_signs_in_once() {
        let auth = temp_db("verify");
        auth.register("v@example.com", "V", "password123").unwrap();
        let token = last_link(&auth, "/verify");
        let (raw, _) = auth.verify(&token).unwrap();
        assert_eq!(
            auth.user_from_token(&raw).unwrap().user.email,
            "v@example.com"
        );
        assert!(matches!(auth.verify(&token), Err(AuthError::BadLink)));
        assert!(auth.login("v@example.com", "password123").is_ok());
    }

    #[test]
    fn newest_link_wins_and_carries_its_password() {
        let auth = temp_db("relink");
        auth.register("r@example.com", "First", "first-password")
            .unwrap();
        let first = last_link(&auth, "/verify");
        auth.register("r@example.com", "Second", "second-password")
            .unwrap();
        let second = last_link(&auth, "/verify");
        assert!(matches!(auth.verify(&first), Err(AuthError::BadLink)));
        auth.verify(&second).unwrap();
        assert!(matches!(
            auth.login("r@example.com", "first-password"),
            Err(AuthError::Invalid)
        ));
        let (raw, _) = auth.login("r@example.com", "second-password").unwrap();
        assert_eq!(auth.user_from_token(&raw).unwrap().user.name, "Second");
    }

    #[test]
    fn registering_a_verified_address_sends_notice_only() {
        let auth = temp_db("taken");
        verified(&auth, "t@example.com", "password123");
        auth.register("T@example.com", "Intruder", "other-password")
            .unwrap();
        let mail = auth.outbox().pending();
        let last = mail.last().unwrap();
        assert!(last.email.text.contains("already has one"));
        assert!(!last.email.text.contains("token="));
        assert!(auth.login("t@example.com", "password123").is_ok());
        assert!(auth.login("t@example.com", "other-password").is_err());
    }

    #[test]
    fn expired_links_are_rejected() {
        let auth = temp_db("expired");
        auth.register("e@example.com", "E", "password123").unwrap();
        let token = last_link(&auth, "/verify");
        auth.conn
            .lock()
            .unwrap()
            .execute("UPDATE auth_tokens SET expires_at = 1", [])
            .unwrap();
        assert!(matches!(auth.verify(&token), Err(AuthError::BadLink)));
    }

    #[test]
    fn reset_replaces_password_and_ends_sessions() {
        let auth = temp_db("reset");
        let old = verified(&auth, "p@example.com", "password123");
        auth.request_password_reset("p@example.com").unwrap();
        let token = last_link(&auth, "/reset");
        assert!(auth.reset_link_valid(&token));
        assert!(matches!(
            auth.reset_password(&token, "short"),
            Err(AuthError::WeakPassword)
        ));
        let (fresh, _) = auth.reset_password(&token, "new-password").unwrap();
        assert!(auth.user_from_token(&old).is_none(), "old session ended");
        assert!(auth.user_from_token(&fresh).is_some());
        assert!(!auth.reset_link_valid(&token));
        assert!(auth.login("p@example.com", "password123").is_err());
        assert!(auth.login("p@example.com", "new-password").is_ok());
    }

    #[test]
    fn reset_verifies_an_unverified_account() {
        let auth = temp_db("reset-verify");
        auth.register("u@example.com", "U", "password123").unwrap();
        auth.request_password_reset("u@example.com").unwrap();
        let token = last_link(&auth, "/reset");
        let (raw, _) = auth.reset_password(&token, "new-password").unwrap();
        assert!(auth.user_from_token(&raw).is_some());
    }

    #[test]
    fn unknown_addresses_queue_nothing() {
        let auth = temp_db("unknown");
        auth.request_password_reset("ghost@example.com").unwrap();
        auth.resend_verification("ghost@example.com").unwrap();
        auth.request_password_reset("not an address").unwrap();
        assert!(auth.outbox().pending().is_empty());
        assert!(matches!(
            auth.login("ghost@example.com", "password123"),
            Err(AuthError::Invalid)
        ));
    }

    #[test]
    fn resend_only_targets_unverified_accounts() {
        let auth = temp_db("resend");
        verified(&auth, "done@example.com", "password123");
        auth.register("wait@example.com", "W", "password123")
            .unwrap();
        let before = auth.outbox().pending().len();
        auth.resend_verification("done@example.com").unwrap();
        assert_eq!(auth.outbox().pending().len(), before);
        auth.resend_verification("wait@example.com").unwrap();
        assert_eq!(auth.outbox().pending().len(), before + 1);
    }

    #[test]
    fn mail_per_address_is_capped() {
        let auth = temp_db("mailcap");
        auth.register("cap@example.com", "C", "password123")
            .unwrap();
        for _ in 0..10 {
            auth.request_password_reset("CAP@example.com").unwrap();
        }
        assert_eq!(
            auth.outbox().pending().len(),
            MAIL_PER_ADDRESS_PER_HOUR as usize
        );
    }

    #[test]
    fn version_zero_database_is_migrated_and_unverified() {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("glossa-auth-v0-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("glossa.db");
        let hash = crate::sys::hash_password("password123").unwrap();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL COLLATE NOCASE UNIQUE, name TEXT NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
                 CREATE TABLE sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE, csrf TEXT NOT NULL, expires_at INTEGER NOT NULL);
                 INSERT INTO sessions(user_id, token_hash, csrf, expires_at) VALUES (1, 'live', 'x', 99999999999);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO users(id, email, name, password_hash, created_at) VALUES (1, 'old@example.com', 'Old', ?1, 0)",
                params![hash],
            )
            .unwrap();
        }
        let auth = AuthDb::open(&path, false).unwrap();
        assert!(matches!(
            auth.login("old@example.com", "password123"),
            Err(AuthError::Unverified)
        ));
        // Reopening is a no-op once at the current version.
        drop(auth);
        let auth = AuthDb::open(&path, false).unwrap();
        assert_eq!(count(&auth, "PRAGMA user_version"), SCHEMA_VERSION);
        assert_eq!(count(&auth, "PRAGMA foreign_keys"), 1);
    }

    #[test]
    fn register_rejects_bad_input() {
        let auth = temp_db("input");
        assert!(matches!(
            auth.register("bad", "N", "password123"),
            Err(AuthError::Invalid)
        ));
        assert!(matches!(
            auth.register("a@example.com", " ", "password123"),
            Err(AuthError::Invalid)
        ));
        assert!(matches!(
            auth.register("a@example.com", "N", "short"),
            Err(AuthError::WeakPassword)
        ));
        assert!(matches!(
            auth.register("a@example.com", "N", &"x".repeat(MAX_PASSWORD + 1)),
            Err(AuthError::PasswordTooLong)
        ));
    }

    proptest! {
        #[test]
        fn link_token_accepts_only_64_lower_hex(raw in ".{0,80}") {
            let ok = raw.trim().len() == 64
                && raw.trim().bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            prop_assert_eq!(LinkToken::parse(&raw).is_some(), ok);
        }

        #[test]
        fn generated_tokens_parse(bytes in proptest::collection::vec(any::<u8>(), 32)) {
            prop_assert!(LinkToken::parse(&hex(&bytes)).is_some());
        }

        #[test]
        fn new_password_respects_bounds(len in 0usize..1100) {
            let raw = "p".repeat(len);
            let ok = (MIN_PASSWORD..=MAX_PASSWORD).contains(&len);
            prop_assert_eq!(NewPassword::parse(&raw).is_ok(), ok);
        }

        #[test]
        fn constant_time_eq_matches_eq(a in "[a-f0-9]{0,8}", b in "[a-f0-9]{0,8}") {
            prop_assert_eq!(constant_time_eq(&a, &b), a == b);
        }

        #[test]
        fn email_address_is_trimmed_and_bounded(raw in "\\PC{0,300}") {
            if let Some(email) = EmailAddress::parse(&raw) {
                prop_assert!(email.as_str().len() <= MAX_EMAIL);
                prop_assert!(email.as_str().contains('@'));
                prop_assert!(!email.as_str().chars().any(char::is_whitespace));
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any byte string `is_token_bytes` accepts is 64 lowercase hex digits.
    #[kani::proof]
    #[kani::unwind(66)]
    fn accepted_tokens_are_lower_hex() {
        let bytes: [u8; 64] = kani::any();
        if is_token_bytes(&bytes) {
            for b in bytes {
                assert!(b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            }
        }
    }

    /// Only 64-byte inputs are accepted.
    #[kani::proof]
    #[kani::unwind(66)]
    fn wrong_lengths_are_rejected() {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any_where(|&l| l <= 8);
        assert!(!is_token_bytes(&bytes[..len]));
    }
}
