# Glossa

**Every word, understood.**

A lightweight PDF reader focused on definitions and translation. Open a local
PDF, select a word, and look it up — files never leave your device.

Stack: **Rust** (Axum) single ELF + Askama + native ES modules + vendored PDF.js.
No npm app pipeline.

## Prerequisites

- [mise](https://mise.jdx.dev/) (pins Rust)
- OpenSSL (dynlinked at runtime; Arch: `pacman -S --needed openssl`, Debian: `libssl-dev` to build)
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
`/etc/caddy/conf.d/glossa.caddy`, then validates and reloads Caddy. It does
not rewrite the shared root Caddyfile.

Prerequisites: DNS for `glossa.accumu.cc`, OpenSSL on the host, and the shared
Caddy root already bootstrapped on the VPS (`mise run deploy-caddy-root` from
the accumu.cc repo once).

## Architecture

- PDF.js renders in the browser; IndexedDB remembers the last file.
- `GET /api/define` and `GET /api/translate` proxy dictionary/MyMemory APIs
  (selected text only; rate-limited). Successful answers carry
  `Cache-Control: public, max-age=86400`; errors are `no-store`.
- Static assets and CSS are embedded in the binary. TLS uses system OpenSSL
  (`libssl` / `libcrypto`) via reqwest `native-tls`.

## License

Proprietary for now — all rights reserved unless otherwise stated.
PDF.js is Mozilla licensed; see `static/vendor/pdfjs/`.
