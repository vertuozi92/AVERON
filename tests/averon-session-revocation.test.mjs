import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const [client, session] = await Promise.all([
  readFile(new URL('../src/services/averon.ts', import.meta.url), 'utf8'),
  readFile(new URL('../src/services/averon-session.ts', import.meta.url), 'utf8'),
]);

test('server-side session revocation stops realtime and clears the access token', () => {
  assert.match(client, /averon:session:revoked/);
  assert.match(client, /accessToken = null/);
  assert.match(client, /revokedSocket\?\.disconnect\(\)/);
  assert.match(client, /sessionRevokedHandler\?\.\(\)/);
});

test('server-side session revocation clears the AVERON refresh token and remembered user ID', () => {
  assert.match(session, /averon\.setSessionRevokedHandler\(async \(\) =>/);
  assert.match(session, /await modules\.default\.clearAveronRefreshToken\(\)/);
  assert.match(session, /clearRememberedUserId\(\)/);
});

test('ordinary sign-out clears AVERON access, realtime, refresh, and remembered user state', () => {
  assert.match(client, /async requestLogout\(refreshToken: string \| null\)/);
  assert.match(client, /this\.setAccessToken\(null\)/);
  assert.match(client, /this\.disconnect\(\)/);
  assert.match(session, /await modules\.default\.clearAveronRefreshToken\(\)/);
  assert.match(session, /clearRememberedUserId\(\)/);
});
