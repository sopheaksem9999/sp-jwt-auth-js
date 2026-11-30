# `@sokpheak/sp-jwt-auth/sessions`

Client for session and device revocation. Backend: `JwtTokenService::activeSessionsForUser`, `revokeSession`, `revokeAllForUser`, `revokeDevice` (`src/Services/JwtTokenService.php:252-335`), part of the core token service (no config flag). The routes are **host-owned** and configured through `endpoints`; since `sopheak/sp-jwt-auth` 1.1.0 the package can serve them itself (opt-in, see below). An unset endpoint throws `SpAuthError('not_configured', module 'sessions')` with no request made.

```ts
import { sessions } from '@sokpheak/sp-jwt-auth/sessions';

const s = sessions(auth);
const list = await s.list();
await s.revoke(list.find((x) => !x.current)!.id);
await s.revokeOthers();
await s.revokeDevice('device-id');
```

| Method | Endpoint | Request |
|---|---|---|
| `list()` | `endpoints.sessions` | `GET`, bearer. Body (unwrapped; a bare array, `{ data: [...] }` or `{ sessions: [...] }`) becomes `Session[]`: host fields pass through, `current` is `true` where `String(id) === String(sid claim)` |
| `revoke(sid)` | `endpoints.sessionRevoke` (`:sid`) | `DELETE` (option `method: 'POST'`), bearer. Revoking the current session clears the local session after success |
| `revokeOthers()` | `endpoints.sessionRevokeOthers` | `POST` `{ except_sid: <current sid> }`, bearer |
| `revokeDevice(deviceId)` | `endpoints.deviceRevoke` (`:deviceId`) | same method as `revoke`, bearer |

`:sid` and `:deviceId` are replaced with `encodeURIComponent(value)`; a value that is empty, `.` or `..` is rejected (`invalid_request`, no request) because a dot segment would change the path.

A `sessionRevoke` / `deviceRevoke` endpoint without its `:sid` / `:deviceId` placeholder throws `not_configured` (no request).

`revokeDevice` does **not** clear local state, even if that device holds the current session: use `list()` then `revoke(sid)` for the current one, or call `auth.clearSession()` yourself.

Authenticated calls here rely on proactive refresh (`getAccessToken` refreshes ahead of expiry); unlike `auth.whoami()`, which retries once on a 401 through the refresh engine, a 401 is surfaced as an error.

## With the package's own routes (`sopheak/sp-jwt-auth` 1.1.0)

Turn on `session_routes.enabled` (`SP_JWT_SESSION_ROUTES_ENABLED=true`) on the backend, then:

```ts
// typecheck
import { createJwtAuth, memoryStore, userSession } from '@sokpheak/sp-jwt-auth';
import { sessions, spJwtAuthSessionEndpoints } from '@sokpheak/sp-jwt-auth/sessions';

const auth = createJwtAuth({
  baseUrl: 'https://api.example.com',
  endpoints: { ...spJwtAuthSessionEndpoints },
  mode: userSession({ storage: memoryStore() }),
});
const s = sessions(auth, { host: 'sp-jwt-auth' });

const list = await s.list(); // [{ id, current, deviceId, deviceName, ip, userAgent, lastActiveAt, createdAt, ... }]
await s.revokeOthers(); // DELETE /auth/sessions, the server keeps this session
```

`spJwtAuthSessionEndpoints` is `{ sessions: '/auth/sessions', sessionRevoke: '/auth/sessions/:sid', sessionRevokeOthers: '/auth/sessions', deviceRevoke: '/auth/sessions/devices/:deviceId' }` (build your own if you changed `session_routes.route_prefix`). With `host: 'sp-jwt-auth'`, `revokeOthers()` sends `DELETE` with no body, because the server excludes the session of the bearer token, so it also works when the access token has no `sid` claim. The package answers snake_case (`device_id`, `ip_address`, `user_agent`, `last_used_at`, `created_at`); `list()` adds the camelCase names above next to them. Another user's session or device answers `404`.

## Decision: `except_sid` (host-defined)

The backend's `revokeAllForUser($user, $exceptSid)` takes the session to keep, but the route is yours, so the body is this client's default `{ except_sid }`. Override it with `sessions(auth, { revokeOthersBody: (sid) => ({ ... }) })`. Without a current `sid` (opaque token, anonymous) the default throws `not_configured` ("no current session id") **before** any request: an empty exception would revoke the caller's own session. A custom `revokeOthersBody` receives `null` and decides itself.

Password reset does not revoke sessions on the backend; call `revokeAllForUser` in your reset route or `revokeOthers()` after a password change.

## Errors (`SpAuthError`, `module: 'sessions'`)

HTTP failures use the core mapping (401 `session_ended`/`invalid_token`, 429 `rate_limited`, 5xx, network/timeout). A body that is not a session list, or a throwing `unwrap`, is `unknown` with a fixed message (no body, cause reduced via `sanitizedCause`).
