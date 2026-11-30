import { describe, expect, it } from 'vitest';
import { createJwtAuth, memoryStore, userSession } from '../../src';
import type { JwtAuth } from '../../src';
import { sessions, spJwtAuthSessionEndpoints } from '../../src/sessions';

// The routes `sopheak/sp-jwt-auth` 1.1.0 ships with `session_routes.enabled`.

function b64url(s: string): string {
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const jwt = (payload: Record<string, unknown>): string =>
  `${b64url(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${b64url(JSON.stringify(payload))}.sig`;
const access = (extra: Record<string, unknown>): string => jwt({ sub: '7', exp: Math.floor(Date.now() / 1000) + 900, ...extra });

interface Call {
  method: string;
  path: string;
  body: string | undefined;
}

async function setup(respond: (c: Call) => Response, token = access({ sid: 'sid-current' })): Promise<{ auth: JwtAuth; calls: Call[] }> {
  const calls: Call[] = [];
  const f = (async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const c: Call = {
      method: init?.method ?? 'GET',
      path: new URL(String(input)).pathname,
      body: typeof init?.body === 'string' ? init.body : undefined,
    };
    calls.push(c);
    return respond(c);
  }) as unknown as typeof fetch;
  const store = memoryStore();
  await store.set({ accessToken: token, refreshToken: 'rt' });
  const auth = createJwtAuth({
    baseUrl: 'https://api.example.com',
    endpoints: { ...spJwtAuthSessionEndpoints },
    mode: userSession({ crossTab: false, storage: store }),
    fetch: f,
  });
  await auth.ready();
  return { auth, calls };
}

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('spJwtAuthSessionEndpoints', () => {
  it('are the four package routes and cannot be changed', () => {
    expect(spJwtAuthSessionEndpoints).toEqual({
      sessions: '/auth/sessions',
      sessionRevoke: '/auth/sessions/:sid',
      sessionRevokeOthers: '/auth/sessions',
      deviceRevoke: '/auth/sessions/devices/:deviceId',
    });
    expect(Object.isFrozen(spJwtAuthSessionEndpoints)).toBe(true);
  });
});

describe('sessions with the package routes', () => {
  const PACKAGE_LIST = {
    sessions: [
      {
        id: 'sid-current',
        current: true,
        device_id: 'phone-1',
        device_name: 'Pixel',
        ip_address: '203.0.113.1',
        user_agent: 'UA',
        last_used_at: '2026-11-30T01:00:00+00:00',
        created_at: '2026-11-29T01:00:00+00:00',
      },
      { id: 'sid-other', current: false, device_id: null, device_name: null, ip_address: null, user_agent: null, last_used_at: null, created_at: null },
    ],
  };

  it('list reads the { sessions: [...] } body and adds the camelCase fields next to the snake_case ones', async () => {
    const { auth, calls } = await setup(() => json(PACKAGE_LIST));
    const list = await sessions(auth, { host: 'sp-jwt-auth' }).list();

    expect(calls[0]).toMatchObject({ method: 'GET', path: '/auth/sessions' });
    expect(list[0]).toMatchObject({
      id: 'sid-current',
      current: true,
      deviceId: 'phone-1',
      deviceName: 'Pixel',
      ip: '203.0.113.1',
      userAgent: 'UA',
      lastActiveAt: '2026-11-30T01:00:00+00:00',
      createdAt: '2026-11-29T01:00:00+00:00',
      device_id: 'phone-1',
    });
    expect(list[1]?.deviceId).toBeUndefined();
    expect(list[1]?.current).toBe(false);
  });

  it('camelCase hosts are not touched by the aliasing', async () => {
    const { auth } = await setup(() => json([{ id: 'sid-current', deviceId: 'd', ip: '1.1.1.1' }]));
    const [first] = await sessions(auth).list();

    expect(first).toMatchObject({ deviceId: 'd', ip: '1.1.1.1', current: true });
    expect('device_id' in (first ?? {})).toBe(false);
  });

  it('revoke is DELETE /auth/sessions/{sid}, URL-encoded', async () => {
    const { auth, calls } = await setup(() => json({ revoked: true }));
    await sessions(auth, { host: 'sp-jwt-auth' }).revoke('sid other/1');

    expect(calls[0]).toMatchObject({ method: 'DELETE', path: '/auth/sessions/sid%20other%2F1' });
  });

  it('revoke of the current session clears the local session afterwards', async () => {
    const { auth } = await setup(() => json({ revoked: true }));
    await sessions(auth, { host: 'sp-jwt-auth' }).revoke('sid-current');

    expect(await auth.getAccessToken()).toBeNull();
  });

  it('revokeOthers is DELETE /auth/sessions with no body, even without a sid claim', async () => {
    const { auth, calls } = await setup(() => json({ revoked: true }), access({}));
    await sessions(auth, { host: 'sp-jwt-auth' }).revokeOthers();

    expect(calls[0]).toMatchObject({ method: 'DELETE', path: '/auth/sessions', body: undefined });
  });

  it('without host the default revokeOthers is still a POST with except_sid (unchanged)', async () => {
    const { auth, calls } = await setup(() => json({}));
    await sessions(auth).revokeOthers();

    expect(calls[0]).toMatchObject({ method: 'POST', path: '/auth/sessions', body: JSON.stringify({ except_sid: 'sid-current' }) });
  });

  it('a custom revokeOthersBody still wins over host', async () => {
    const { auth, calls } = await setup(() => json({}));
    await sessions(auth, { host: 'sp-jwt-auth', revokeOthersBody: (sid) => ({ keep: sid }) }).revokeOthers();

    expect(calls[0]).toMatchObject({ method: 'POST', body: JSON.stringify({ keep: 'sid-current' }) });
  });

  it('revokeDevice is DELETE /auth/sessions/devices/{id}', async () => {
    const { auth, calls } = await setup(() => json({ revoked: true }));
    await sessions(auth, { host: 'sp-jwt-auth' }).revokeDevice('phone-1');

    expect(calls[0]).toMatchObject({ method: 'DELETE', path: '/auth/sessions/devices/phone-1' });
  });

  it('a 404 for a session that is not yours is an error and does not clear the local session', async () => {
    const { auth } = await setup(() => json({ message: 'Not found.' }, 404));

    await expect(sessions(auth, { host: 'sp-jwt-auth' }).revoke('someone-elses')).rejects.toMatchObject({ status: 404 });
    expect(await auth.getAccessToken()).not.toBeNull();
  });
});
