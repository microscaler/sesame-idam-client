# Changelog

All notable changes will be documented here.

## Unreleased

- `may` for this crate's own builds: the fork's 0.3.51 line at `68c73f2` (was `131c693`), which adds the
  64 KB default coroutine stack and the fix for a cancel that a coroutine blocked in `WaitIo::wait_io`
  swallowed. Still 0.3.51, as BRRTRouter v0.2.0 requires (`>=0.3.51, <0.3.52`).
- BRRTRouter v0.2.0 (was v0.1.1). This crate uses only `brrtrouter::http` and needed no code change for
  BRRTRouter's shared-value types; a service must pin the same BRRTRouter release as this crate, or its
  build carries two. `may` for this crate's own builds moves to the fork's 0.3.51 line (`131c693`), which
  BRRTRouter v0.2.0 requires (`>=0.3.51, <0.3.52`).
- `RedisStore`: a command that fails because a reused connection was closed
  while idle ("unexpected end of file") is retried once on a fresh connection
  instead of failing the request (pp: `session_unavailable` 503s on sign-in).
- Add the `bff` module (Sesame ADR-014): relying-party BFFs sign users in
  through the hosted login as confidential OIDC clients (authorization code,
  PKCE S256, `state`, `nonce`, `client_secret_basic`), hold the tokens in a
  server-side store and give the browser an opaque `__Host-` cookie. Covers
  ID-token checks, single-flight refresh, the sliding idle and absolute
  timeouts, CSRF checks for non-safe methods, logout, "sign out everywhere"
  and session-id rotation on privilege change. `MemoryStore` for tests;
  `RedisStore` behind the `redis-store` feature (Redis 6.2 or later).
- Extract the Hauliage Sesame integration into a standalone shared crate.
- Use sibling BRRTRouter and Sesame-IDAM repositories during rapid development.
- Align registration and signup validation types with current provider specs.
- Add reusable parsing for BRRTRouter-validated Sesame claims.
- Add provider contract drift tests and continuous integration.
- **Breaking:** require an explicit base URL per Sesame service
  (`SESAME_LOGIN_BASE_URL`, `SESAME_ORG_MGMT_BASE_URL`,
  `SESAME_SESSION_BASE_URL`, `SESAME_TENANT_ID`). `SesameIdamClientConfig` is
  now built through `new`/`from_env`/`from_lookup`, which return
  `Result<_, ConfigError>`; the struct literal, `Default`, and the
  `login_url`/`org_mgmt_url`/`session_url` fields are gone.
- **Security:** stop deriving the org-mgmt and identity-session hosts by
  string-replacing `identity-login-service` (and `:8101`→`:8104`/`:8102`) in the
  login URL. The replacement was a silent no-op once the login host stopped
  containing the service name, which routed org and session calls to the login
  host. Missing configuration now fails closed at construction.
