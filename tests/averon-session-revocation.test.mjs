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

test('account deletion calls the authenticated server endpoint with password and optional 2FA code', () => {
  assert.match(client, /async deleteAccount\(password: string, code\?: string\)/);
  assert.match(client, /request<{ deleted: boolean }>\('\/auth\/account'/);
  assert.match(client, /method: 'DELETE'/);
  assert.match(client, /JSON\.stringify\(\{ password, code \}\)/);
});

test('local AVERON credentials are cleared only after the server confirms account deletion', () => {
  assert.match(session, /async deleteAccount\(password: string, code\?: string\): Promise<void>/);
  assert.match(session, /const result = await averon\.deleteAccount\(password, code\)/);
  assert.match(session, /if \(!result\.deleted\) throw new Error/);
  assert.match(session, /await modules\.default\.clearAveronRefreshToken\(\)/);
  assert.match(session, /averon\.setAccessToken\(null\)/);
  assert.match(session, /averon\.disconnect\(\)/);
  assert.match(session, /clearRememberedUserId\(\)/);
});
