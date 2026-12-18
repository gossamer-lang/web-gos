# Changelog

## 0.2.0 - Sign-in with other sites, key sets, and authenticator apps

- `web::jwks` checks tokens against an identity provider's published keys, fetching them again when they expire or a token names a new key.
- `web::oidc` signs visitors in with another site: OpenID Connect discovery, the authorization code flow with PKCE, ID token checks, and userinfo for plain OAuth 2.0 providers.
- `web::totp` makes and checks authenticator app codes, and the link the app scans.
- `web::qr` draws QR codes as inline SVG.
- Requires Gossamer 0.93.2.

## 0.1.0 - Initial release

- Sessions in a signed or encrypted cookie, or stored on the server.
- CSRF protection and JSON Web Tokens.
- Field validation with a password rule, and HTML forms parsed into structs.
- Email over SMTP, with console and folder mailers for development.
- Throttling of repeated failures, and client addresses read through trusted proxies.
- An HTTP/3 server and client, with the `h3` feature.
- MCP servers over stdio and Streamable HTTP.
- Tracing middleware.
- Language negotiation with typed message catalogs.
- Upload checks, and file responses that support range requests.
- Atom feeds, sitemaps, and Markdown rendering.
- Requires Gossamer 0.93.0.
