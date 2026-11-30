import { SpAuthError, sanitizedCause } from '../core/errors';
import type { JwtAuth } from '../core/types';

/** One active session as the host returns it; unknown host fields pass through. */
export interface Session {
  /** Session id (the JWT `sid` claim of that session's tokens). */
  id: string;
  /** `true` when `id` equals the `sid` claim of the current access token (compared as strings). */
  current: boolean;
  deviceId?: string;
  deviceName?: string;
  ip?: string;
  userAgent?: string;
  createdAt?: string;
  lastActiveAt?: string;
  [k: string]: unknown;
}

/**
 * The `endpoints` for the session routes `sopheak/sp-jwt-auth` 1.1.0 ships when
 * `session_routes.enabled` is on (default prefix `auth/sessions`). Spread them next to your own endpoints and
 * pass `host: 'sp-jwt-auth'` to `sessions()`:
 *
 * ```ts
 * createJwtAuth({ baseUrl, endpoints: { ...mine, ...spJwtAuthSessionEndpoints }, mode });
 * sessions(auth, { host: 'sp-jwt-auth' });
 * ```
 *
 * A host that changed `session_routes.route_prefix` builds its own paths instead.
 */
export const spJwtAuthSessionEndpoints = Object.freeze({
  sessions: '/auth/sessions',
  sessionRevoke: '/auth/sessions/:sid',
  sessionRevokeOthers: '/auth/sessions',
  deviceRevoke: '/auth/sessions/devices/:deviceId',
});

/** Options for `sessions(auth, options)`. */
export interface SessionsOptions {
  /**
   * `'sp-jwt-auth'`: the host uses the package's own routes (`spJwtAuthSessionEndpoints`). `revokeOthers()` then sends
   * `DELETE` with no body, because the server keeps the session of the bearer token itself, so it also works
   * for a token without a `sid` claim.
   */
  host?: 'sp-jwt-auth';
  /** HTTP method of `revoke` and `revokeDevice`; default `'DELETE'` (the spec allows POST or DELETE: it is a host route). */
  method?: 'POST' | 'DELETE';
  /**
   * Body of `revokeOthers`. Receives the current `sid` (`null` when the token has none)
   * and replaces the default `{ except_sid: sid }`. With it set, the no-`sid` check is yours.
   */
  revokeOthersBody?: (sid: string | null) => Record<string, unknown>;
}

/** The `sessions(auth)` module surface. */
export interface SessionsModule {
  /** `GET endpoints.sessions`: the user's active sessions, the current one marked `current: true`. */
  list(): Promise<Session[]>;
  /**
   * `DELETE endpoints.sessionRevoke` (`:sid` replaced, URL-encoded). When `sid` is the
   * current session the local session is cleared after success (the token is dead).
   */
  revoke(sid: string): Promise<void>;
  /**
   * `POST endpoints.sessionRevokeOthers` with `{ except_sid: <current sid> }` (host-defined
   * default, see `revokeOthersBody`), or `DELETE` with no body when `host: 'sp-jwt-auth'`. Throws `not_configured` ("no current session id") without a
   * request when the access token has no `sid`: an empty exception would revoke this session too.
   */
  revokeOthers(): Promise<void>;
  /** `DELETE endpoints.deviceRevoke` (`:deviceId` replaced, URL-encoded). */
  revokeDevice(deviceId: string): Promise<void>;
}

const MODULE = 'sessions';

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function unknownError(message: string, cause?: unknown): SpAuthError {
  // No `body`; the cause is reduced to name/status/code (a malformed response may carry secrets).
  return new SpAuthError({ status: 0, code: 'unknown', message, module: MODULE, cause: sanitizedCause(cause) });
}

/** Package routes answer snake_case; add the camelCase names of `Session` next to them (the originals stay). */
const ALIASES: ReadonlyArray<readonly [string, string]> = [
  ['device_id', 'deviceId'],
  ['device_name', 'deviceName'],
  ['ip_address', 'ip'],
  ['user_agent', 'userAgent'],
  ['created_at', 'createdAt'],
  ['last_used_at', 'lastActiveAt'],
];

function withCamelAliases(s: Record<string, unknown>): Record<string, unknown> {
  const out = { ...s };
  for (const [snake, camel] of ALIASES) {
    if (out[camel] === undefined && out[snake] !== undefined && out[snake] !== null) out[camel] = out[snake];
  }
  return out;
}

/** Replaces `:name` in a configured route with the URL-encoded value; dot segments and empty values are refused. */
function fill(endpoint: string, name: string, value: unknown): string {
  if (!endpoint.includes(`:${name}`)) {
    throw new SpAuthError({ status: 0, code: 'not_configured', message: `Endpoint is missing the :${name} placeholder`, module: MODULE });
  }
  if (typeof value !== 'string' || value === '' || value === '.' || value === '..') {
    throw new SpAuthError({ status: 0, code: 'invalid_request', message: `Invalid ${name}`, module: MODULE });
  }
  return endpoint.replace(`:${name}`, () => encodeURIComponent(value));
}

/**
 * Session and device revocation (backend `JwtTokenService::activeSessionsForUser`,
 * `revokeSession`, `revokeAllForUser`, `revokeDevice`; mirrors
 * `src/Services/JwtTokenService.php:252-335`). The package has no routes: they are
 * HOST-owned and configured via `endpoints.sessions`, `sessionRevoke`,
 * `sessionRevokeOthers` and `deviceRevoke`; an unset one throws `not_configured`.
 *
 * @param auth The client from `createJwtAuth`.
 */
export function sessions(auth: JwtAuth, options: SessionsOptions = {}): SessionsModule {
  const method = options.method ?? 'DELETE';
  const currentSid = (): string | null => {
    const sid = auth.decodeClaims()?.sid;
    return sid === undefined || sid === null || sid === '' ? null : String(sid);
  };

  return {
    async list() {
      const endpoint = auth.endpoint('sessions', MODULE);
      await auth.ready();
      const { body: raw } = await auth.http<unknown>({ method: 'GET', endpoint, bearer: true, module: MODULE });
      let value: unknown;
      try {
        value = auth.unwrap(raw);
      } catch (cause) {
        throw unknownError('Response could not be unwrapped', cause);
      }
      if (isRecord(value)) {
        const inner = Array.isArray(value.data) ? value.data : value.sessions;
        if (Array.isArray(inner)) value = inner;
      }
      if (!Array.isArray(value) || !value.every(isRecord)) throw unknownError('Response was not a list of sessions');
      const sid = currentSid();
      return value.map((s) => ({ ...withCamelAliases(s), current: sid !== null && s.id !== undefined && s.id !== null && String(s.id) === sid }) as Session);
    },

    async revoke(sid) {
      const endpoint = fill(auth.endpoint('sessionRevoke', MODULE), 'sid', sid);
      await auth.ready(); // claims are only populated once persisted state has been read
      const wasCurrent = currentSid() === sid;
      await auth.http<unknown>({ method, endpoint, bearer: true, module: MODULE });
      if (wasCurrent) await auth.clearSession();
    },

    async revokeOthers() {
      const endpoint = auth.endpoint('sessionRevokeOthers', MODULE);
      await auth.ready();
      const sid = currentSid();
      if (options.host === 'sp-jwt-auth' && !options.revokeOthersBody) {
        await auth.http<unknown>({ method: 'DELETE', endpoint, bearer: true, module: MODULE });

        return;
      }
      let body: Record<string, unknown>;
      if (options.revokeOthersBody) {
        body = options.revokeOthersBody(sid);
      } else {
        if (sid === null) throw new SpAuthError({ status: 0, code: 'not_configured', message: 'No current session id (the access token has no sid claim)', module: MODULE });
        body = { except_sid: sid };
      }
      await auth.http<unknown>({ method: 'POST', endpoint, body, bearer: true, module: MODULE });
    },

    async revokeDevice(deviceId) {
      const endpoint = fill(auth.endpoint('deviceRevoke', MODULE), 'deviceId', deviceId);
      await auth.http<unknown>({ method, endpoint, bearer: true, module: MODULE });
    },
  };
}
