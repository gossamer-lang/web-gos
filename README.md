# web-gos

[![CI](https://github.com/gossamer-lang/web-gos/actions/workflows/ci.yml/badge.svg)](https://github.com/gossamer-lang/web-gos/actions/workflows/ci.yml)

Documentation: <https://gossamer-lang.org/docs/ecosystem/web/>

Web-application features on top of Gossamer's `std::http`.

`std::http` already has the server, the router, middleware, cookies, forms,
multipart uploads, server-sent events, static files, WebSockets, and health
checks. This library adds the rest:

| Module | What it does |
|---|---|
| `web::session` | Sessions in a cookie, either signed (readable but tamper-proof) or encrypted with AES-256-GCM, or stored on the server with a signed id in the cookie |
| `web::csrf` | Cross-site request forgery protection: a signed double-submit token and an origin check |
| `web::jwt` | JSON Web Tokens: HS256/384/512, ES256, and EdDSA, with expiry, issuer, and audience checks |
| `web::jwks` | JSON Web Key Sets: an identity provider's public keys, fetched and refreshed, and tokens checked against the key their `kid` names |
| `web::oidc` | Signing in with another site: OpenID Connect discovery, the authorization code flow with PKCE, and ID token checks |
| `web::totp` | One-time codes from authenticator apps (RFC 6238), and the `otpauth://` link they scan |
| `web::qr` | QR codes as inline SVG |
| `web::validate` | Field validation that reports every problem at once, including in nested structs, and a password rule |
| `web::form` | HTML forms parsed into a struct, with the submitted values and per-field errors kept so the form can be shown again |
| `web::mail` | Email: an SMTP sender (STARTTLS or implicit TLS, `AUTH` only over TLS, protected against header injection), and console and folder mailers for development |
| `web::throttle` | Counts failures per key over a sliding window, in memory or in any `Store` |
| `web::proxy` | The client's address, scheme, and host behind a reverse proxy, trusting forwarded headers only from known proxies |
| `web::tracing` | Middleware that records one span per request with the `trace` library |
| `web::h3` | HTTP/3 over QUIC: a server that takes the same handlers as `std::http`, and a client (with the `h3` feature) |
| `web::base64url` | Unpadded URL-safe base64, as used in tokens and cookies |
| `web::mcp` | MCP servers for agents: tools and resources over stdio or Streamable HTTP, with JSON Schema generated from a type |
| `web::i18n` | Picks the best language a site offers for a browser, with a typed message catalog per language and date formatting in seven languages |
| `web::media` | Uploads: detects a file's type from its contents, limits size per kind, and serves files with `Range`, `If-Range` and `If-None-Match` support |
| `web::feed` | Atom feeds |
| `web::sitemap` | Sitemaps and sitemap indexes for search engines |
| `web::markdown` | Markdown to HTML (the common CommonMark subset plus GitHub tables, task lists and strikethrough), safe to render from untrusted input |

Application state needs no library: build the router from closures that
capture the pool, the cache, and the configuration.

## Install

```toml
[dependencies]
"github.com/gossamer-lang/web-gos" = { git = "https://github.com/gossamer-lang/web-gos", tag = "v0.2.0" }
```

The package includes a Rust binding for JWT signatures, JSON Web Keys, the
HMAC-SHA-1 authenticator apps use, and QR codes, which `gos` builds with
Cargo the first time a program uses it. `web::h3` needs a QUIC stack, so it is
only built when you enable the `h3` feature:

```toml
"github.com/gossamer-lang/web-gos" = { git = "https://github.com/gossamer-lang/web-gos", tag = "v0.2.0", features = ["h3"] }
```

## Use

```gossamer
use std::errors
use std::http
use web::{jwt, session}

const KEY: [u8; 32] = [7; 32]

fn store() -> session::Store { session::Store { key: KEY.to_vec() } }

fn login(r: http::Request) -> Result<http::Response, errors::Error> {
    let token = jwt::sign_hs("HS256", f"{{\"sub\":\"{r.body}\"}}", KEY.to_vec())?
    session::save(store(), http::Response::text(200, token), r.body)
}

fn me(r: http::Request) -> Result<http::Response, errors::Error> {
    match session::load(store(), r) {
        Ok(user) => Ok(http::Response::text(200, user)),
        Err(_) => Ok(http::Response::text(401, "no session")),
    }
}
```

`examples/auth_api` serves these routes and calls them: a login that returns
a session cookie and a bearer token, a route that reads the session, and a
route protected by the token.

## Develop

- `./quick-check.sh`: formatting and lint.
- `gos test .`: the unit tests.
- `tests/parity/run.sh`: the parity program on the bytecode VM, the JIT, and
  debug and release native builds, compared with `expected.txt`.
- `tools/check-rust.sh`: formatting, Clippy, and tests for the binding crate.
