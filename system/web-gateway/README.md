# system/web-gateway (`nl-web`)

The NineLives edge web gateway binary (`nl-web`) and library
([web-gateway.md](../../docs/components/web-gateway.md),
[0030](../../docs/decisions/0030-web-software-in-a-vm.md),
[#548](https://github.com/GetFelix/ninelives/issues/548)).

Builds on [`web/`](../../web/) (`nl-web` files, live views, headers, ACME certs)
and [`system/web/`](../web/) (`nl-web-routes` address specs and `/web/<host>`
state):

- **TLS & ACME HTTP-01 (`tls`)**: rustls SNI certificate store loaded from PEM
  files or local `Kept` directory, port 80 `/.well-known/acme-challenge/<token>`
  responder, and key-local certificate manager state machine (W6).
- **Stateless OIDC sessions (`session`)**: AEAD-sealed `__Host-nl` cookies bound
  to host name (AAD), JWKS Bearer JWT verification (Ed25519 / ES256), global
  `web/sign-out@1` watermarks, and CSRF `Origin` checks (W2, W5, W7).
- **Wasm app calls (`calls`)**: structured call records with SHA-256
  `Idempotency-Key` deduplication across gateway failover and W4 secret/header
  scrubbing (W1, W4, W5).
- **Files & live views (`gateway`)**: zero-log static site serving and live SSE
  streaming via `nl-web`.
- **VM web software pass-through (`proxy`)**: strict HTTP/1.1 request rewriting
  after OIDC sign-in with `__Host-nl*` cookie stripping, gateway-owned
  `x-forwarded-*` headers, and explicit `x-ninelives-recorded: false` disclosure
  (ADR 0030, W8).
