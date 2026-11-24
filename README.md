# Glossa

**Every word, understood.**

A lightweight PDF reader focused on definitions and translation. Open a local
PDF, select a word, and look it up — files never leave your device. Reading
requires a free account (email sign-up).

Stack: **Rust** (Axum) single ELF + Askama + native ES modules + vendored PDF.js.
No npm app pipeline.

## Prerequisites

- [mise](https://mise.jdx.dev/) (pins Rust)
- OpenSSL (dynlinked at runtime; Arch: `pacman -S --needed openssl`, Debian: `libssl-dev` to build)
- `libsqlite3` and `libargon2` with headers (Arch: `sqlite argon2`; Debian: `libsqlite3-dev libargon2-dev`)
- Optional: Node.js for `mise run check` JS syntax checks

```bash
cd glossa
mise trust
mise install
```

## Commands

| Task | Command |
|------|---------|
| Dev | `mise run dev` → http://127.0.0.1:8082 |
| Test | `mise run test` |
| Check | `mise run check` |
| Build | `mise run build` → `target/release/glossa` |
| Clean | `mise run clean` |
| Deploy | `mise run deploy` (VPS; ask before running) |

## Deploy

Site: **https://glossa.accumu.cc** → Caddy → `127.0.0.1:8082`.

`mise run deploy` installs `/opt/glossa/glossa`, `glossa.service`, and
`/etc/caddy/conf.d/glossa.caddy`, validates the Caddy config, and reloads it.
It does not touch the shared Caddy root (`/etc/caddy/Caddyfile`), which the
accumu.cc repo installs with `mise run deploy-caddy-root`.

Prerequisites: DNS for `glossa.accumu.cc`, OpenSSL, SQLite and libargon2 on
the host, Caddy with the shared root installed, and
`/etc/glossa/resend-api-key`.

## Architecture

- PDF.js renders in the browser; IndexedDB remembers the last file.
- `GET /api/define` and `GET /api/translate` proxy dictionary/MyMemory APIs
  (selected text only; rate-limited; signed-in only, 401 otherwise).
  Successful answers carry `Cache-Control: private, max-age=86400`; errors are
  `no-store`.
- Static assets and CSS are embedded in the binary. TLS uses system OpenSSL
  (`libssl` / `libcrypto`) via reqwest `native-tls`.

## Accounts and email

The reader (`/`) and the lookup API need a session; `/healthz`, `/static/*`,
and the account pages are public. Accounts live in SQLite (`--data-dir`,
`glossa.db`), with Argon2id passwords via system `libargon2`
(`src/sys.rs`) and hashed session tokens in an HTTP-only cookie. Building needs
the `sqlite` and `argon2` headers (Arch: `pacman -S --needed sqlite argon2`;
Debian: `libsqlite3-dev libargon2-dev`).

PDFs and the text of pages still never leave the device. The server stores:

- the account (email, name, password hash) and its sessions;
- reader preferences (target and source language, recent languages, lookup
  mode, and zoom), so they come back whenever the account logs in, on any
  device (`GET`/`PUT /api/prefs`). A newly opened PDF uses the account's zoom;
- one random file key per account (`GET /api/file-key`), used only by the
  browser to encrypt its local copy of the PDF (see below);
- per document, a SHA-256 of the PDF computed in the browser, with the last
  page and zoom (`GET`/`PUT /api/positions/{sha256}`), so reopening the same
  file on another device resumes in place. At most 500 documents are kept per
  account. A hash cannot be turned back into the file, but it can show that
  an account opened a specific, publicly known PDF.

**The local PDF.** The last opened PDF is kept in the browser (IndexedDB) so a
reload reopens it; it is never uploaded. That copy is encrypted with AES-GCM
under the account's file key, which the server only gives to a signed-in
session, and it is filed under a per-account slot. So after logout the bytes
on disk cannot be read, another account on the same browser never sees them,
and logging back in reopens the file (`static/session.js`). The key is
imported as non-extractable. Older, unencrypted copies are deleted. Logging
out also clears this browser's local settings; they come back from the server
on the next login.

Sync lives in `src/sync.rs` and `static/sync.js`. Writes need the session's
CSRF token (`X-CSRF-Token`, from the reader's `csrf-token` meta tag), inputs
are validated (known language codes, page 1–100000, zoom 0.35–2.5), answers are
`no-store`, and requests are limited to 120 per minute per client. On load the
account's saved preferences win over the browser's; later changes are saved
after a short pause. If sync fails, localStorage keeps working as before.

Sign-up is email-verified, and passwords are reset by email:

| Route | What it does |
| --- | --- |
| `/register` | Always answers "Check your inbox"; never reveals whether the address has an account |
| `/verify`, `/verify/resend` | Confirm an address (link valid 24 hours); unconfirmed accounts cannot log in |
| `/forgot`, `/reset` | Reset link valid 30 minutes; using it signs out every other session |
| `/login`, `/logout` | Sessions last 14 days; logout is a CSRF-checked POST |

Links are single use and stored as SHA-256 hashes. Opening one only shows a
form, so mail scanners cannot use it up. Mail is queued in the SQLite
`outbox` table and sent in the background through Resend (`src/mailer.rs`),
from `noreply@accumu.cc` (the domain is set up once in the accumu.cc repo).
Without `--mail-from`, emails are printed to stderr: run `mise run dev`, then
copy the link from the terminal.

`src/auth.rs`, `src/mailer.rs`, `src/sys.rs`, and `templates/auth.html` are
shared with accumu.cc; only the constants at the top of `auth.rs` (and the
template's stylesheet marker and tagline) differ. Change both repos together.

| Flag | Meaning |
| --- | --- |
| `--data-dir DIR` | SQLite directory (default `./data`) |
| `--secure-cookies` | Mark the session cookie Secure (behind HTTPS) |
| `--public-url URL` | Origin used in email links (default `http://localhost:8082`) |
| `--mail-from ADDR` | Sender; enables Resend |
| `--mail-reply-to ADDR` | Optional Reply-To |
| `--mail-key-file PATH` | API key file; defaults to `$CREDENTIALS_DIRECTORY/resend-api-key` |

On the VPS the key is `/etc/glossa/resend-api-key` (mode 400, owner root),
passed in with `LoadCredential=`; `mise run deploy` refuses to run without it.
If mail is broken, confirm an account by hand:

```sh
sqlite3 /var/lib/glossa/glossa.db \
  "UPDATE users SET email_verified_at = strftime('%s','now') WHERE email = 'you@example.com'"
```

## License

Proprietary for now — all rights reserved unless otherwise stated.
PDF.js is Mozilla licensed; see `static/vendor/pdfjs/`.
