# @sokpheak/sp-jwt-auth

## 0.4.0

### Minor Changes

- `sessions(auth, { host: 'sp-jwt-auth' })` and `spJwtAuthSessionEndpoints` work with the session routes `sopheak/sp-jwt-auth` 1.1.0 ships (`session_routes.enabled`): `revokeOthers()` sends `DELETE` with no body, and `list()` adds camelCase names (`deviceId`, `deviceName`, `ip`, `userAgent`, `lastActiveAt`, `createdAt`) next to the package's snake_case fields. Without the option nothing changes.

## 0.3.0

### Minor Changes

- Added `keyValueTokenStore(storage, keys?)`, a `TokenStore` that keeps each field under its own key in any sync or async `KeyValueStorage` (a superset of `localStorage`, so it drops in; also fits a native keychain wrapper). Key names default to `sp_access_token`, `sp_refresh_token`, `sp_access_token_expires_at`, `sp_csrf`, `sp_device_id`, `sp_last_company_id` and can be overridden via `StorageKeys`. The access token is removed first and written last, so an interrupted write reads as logged out. `get()` returns `csrf`, `deviceId` and `lastCompanyId` while logged out (never tokens), so the device id survives a restart.

- `otp(auth, options?)` accepts optional `routes` (full-path overrides), `requestBody`, `verifyBody` and `challengeIdFrom` for an OTP flow wrapped by the host app. The module keeps an internal challenge id (per `otp()` instance): reset by every `request`, kept by `resend` when its response has none, cleared after a successful `verify`, and filled into `verify`'s `otp_id` when absent (`OtpVerifyBody.otp_id` is now optional, a type loosening: omitting it without options is a runtime 422). With `challengeIdFrom`, a send response need not look like `OtpSent` and the returned descriptor is best-effort. Without options nothing changes. The Dart second-factor branch of `verify` is intentionally not added.

- Optional request logging (D2) in the new `@sokpheak/sp-jwt-auth/logging` subpath: `createJwtAuth({ logger: createAuthLogger({ sink }), logRequests: true })`. Off by default; entries are produced only when both `logger` and `logRequests` are set, and the main entry gains only a small hook and the `AuthLogEntry` type. One `AuthLogEntry` (`method`, `path`, `status`, `durationMs`, `requestId`, `attempt`, `code`, `errorCode`) per HTTP call made through the client (login, refresh, revoke, `whoami`, second factor, OTP, MFA, social, `auth.http`). Bodies, headers and query strings are never logged, with no option to enable them; request ids are cleaned and `code` falls back to `'unknown'` when it is not identifier-like. A sink, or a hand-written logger, that throws or rejects never changes a call's result.

- **Behaviour change.** A HTTP 200 whose body is `{ success: false }` now throws `SpAuthError` with `status` 200, `code` `'request_failed'`, the body `message`, a numeric `errorCode` (from `error_code`) and `requestId` (from `meta.request_id`), for `login`, `verifySecondFactor`, the `/otp` methods, `mfa.resend` and refresh. `SpAuthError` gains `errorCode` (also filled from non-2xx envelope bodies). Callers matching `code === 'unknown'` on login, OTP or refresh failures now see `request_failed` instead; `mfa.resend` now rejects instead of resolving. A refresh that fails this way keeps the session, except `errorCode` 10002 or 10010, which end it (`refresh_rejected`) unless a newer session was stored or the user logged out meanwhile.

### Patch Changes

- `dispose()` now also clears the `subscribe` listeners, so a disposed instance no longer notifies them. A token refresh that leaves the state equal (for example an opaque token) does not notify `subscribe`; use `onEvent({ type: 'refresh' })` for that.

- README: current status (0.2.0), a React Native / Capacitor guide for `keyValueTokenStore`, a pairing warning for `@sokpheak/sp-laravel-api` (no second refresh layer) and a Dart equivalents table. Adds `resolveUrl` unit tests and a README link and anchor test.

- A token pair now needs only a non-empty `access_token`: a missing, non-numeric or negative `expires_in` is treated as no expiry (numeric strings are parsed) instead of failing the login or refresh. The JWT `exp` still takes precedence.

## 0.2.0

### Minor Changes

- Enhanced session lifecycle and hydration observability:
  - Added strongly-typed `SessionEndReason` (`'manual_logout' | 'cross_tab_logout' | 'token_expired' | 'refresh_rejected' | 'storage_cleared'`) and typed `SessionEndedEvent` payload emitted on `session_ended` events.
  - Added synchronous `isHydrated(): boolean` check on auth instance to distinguish between active initialization and unauthenticated state.
  - Added explicit `ready(): Promise<UserSession | null>` method for awaiting hydration.

## 0.1.1

### Patch Changes

- 898c0ff: Public-repo hygiene release. The second built-in preset is now `presets.spSaas` (a neutral name for the `{ success, data }` envelope host with second factor, company switch and account routes); if you used the previous second preset, switch to `presets.spSaas`, the routes and behaviour are the same. Adds a CI check against client names in a public repo and a gitleaks secret scan before every release. No runtime change otherwise.

## 0.1.0

### Minor Changes

- 30f3fbc: First release (0.1) of the typed JavaScript client for the `sopheak/sp-jwt-auth` Laravel package (backend `^0.1.25`). ESM and CJS, no runtime dependencies; browsers, edge runtimes, Node 20+, Deno and Bun.
  
  - **Core session**: `createJwtAuth({ baseUrl, endpoints?, mode, unwrap?, ... })` with `login` / `verifySecondFactor` (a `LoginResult` of `authenticated` or `second_factor_required`), `logout` (local first, best-effort revoke), `whoami`, `switchCompany`, `getAccessToken` / `getHeaders` with proactive refresh, single-flight refresh, retry-once `handleUnauthorized` (the `ApiAuth` contract of `@sokpheak/sp-laravel-api`), framework-agnostic `getState` / `subscribe`, claims and scope helpers, and one `SpAuthError` type with documented codes.
  - **`userSession`**: body transport (`memoryStore`, `webStorageStore`; the default store is a fresh `memoryStore()` per client) and the httpOnly-cookie transport (`transport: 'cookie'`: refresh token never visible to JavaScript, access token in memory, CSRF double-submit, `restore()` on page load, `readCookie`).
  - **Cross-tab refresh**: Web Locks with an in-process fallback, `BroadcastChannel` with a `storage`-event fallback, adoption of another tab's rotation, `broadcastGraceMs` for the cookie transport. On by default for a `webStorageStore` and, in a real browser tab, for the cookie transport with any store; servers (including Node-like runtimes with a global `document`, such as jsdom) stay store-scoped (no process-wide lock or channel).
  - **Server modes**: `staticToken`, `clientCredentials` (OAuth client credentials, cached and re-fetched before expiry) and `apiKey`.
  - **Presets**: `presets.spJwtTest` and `presets.spSaas`.
  - **Subpath modules**: `/verify` (`createVerifier`, JWKS verification with the optional peer `jose`), `/otp` (first-factor OTP), `/mfa` (second-factor resend), `/oauth` (`oauthAuthorizationCode` with PKCE S256 and state-keyed pending logins, `oauth(auth, creds)` introspect / revoke for servers, `pkceChallenge`), `/sessions` (list and revoke sessions and devices), `/account` (password reset, e-mail verification) and `/social` (redirect URL and callback completion).
  - **Hardening**: errors, events and causes are sanitised in the package code (no response bodies or token values; the `logout` event's `remoteError` is `{ status, code }` only). Recorded contract fixtures will need the scrub helper: review them before committing fixtures.
  
  Caveats: the contract tests against the real backends (`sp-jwt-test`, SaaS) are written but not yet run or recorded, so they stay skipped; the cookie transport has been verified end to end against the fake backend only.
