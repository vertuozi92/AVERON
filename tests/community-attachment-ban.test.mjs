import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const [governance, attachments, realtime] = await Promise.all([
  readFile(new URL('../server/src/routes/governance.ts', import.meta.url), 'utf8'),
  readFile(new URL('../server/src/routes/attachments.ts', import.meta.url), 'utf8'),
  readFile(new URL('../server/src/realtime.ts', import.meta.url), 'utf8')
]);

test('community ban and membership removal are committed atomically', () => {
  const banRoute = governance.slice(
    governance.indexOf("app.post('/servers/:serverId/members/:userId/ban'"),
    governance.indexOf("app.delete('/servers/:serverId/bans/:userId'")
  );
  assert.match(banRoute, /BEGIN/);
  assert.match(banRoute, /INSERT INTO community_bans/);
  assert.match(banRoute, /DELETE FROM community_members/);
  assert.match(banRoute, /COMMIT/);
});

test('community attachment upload rejects active bans and locks membership through insert', () => {
  const uploadRoute = attachments.slice(
    attachments.indexOf("app.post('/servers/:serverId/channels/:channelId/attachments'"),
    attachments.indexOf("app.get('/attachments/:attachmentId'")
  );
  assert.match(uploadRoute, /NOT EXISTS \(SELECT 1 FROM community_bans/);
  assert.match(uploadRoute, /FOR SHARE OF m/);
  assert.match(uploadRoute, /INSERT INTO community_message_attachments/);
  assert.match(uploadRoute, /db\.connect\(\)\.catch\(async \(error\)/);
  assert.match(uploadRoute, /if \(!committed\) await unlink/);
});

test('community realtime join and send reject active bans', () => {
  assert.equal((realtime.match(/NOT EXISTS \(SELECT 1 FROM community_bans/g) ?? []).length >= 3, true);
  assert.match(realtime, /FOR SHARE OF m/);
  assert.match(realtime, /community_membership_required/);
});

test('community events are sent only to current non-banned channel members', () => {
  assert.match(realtime, /channel:\$\{parsed\.data\.channelId\}:user:\$\{user\.id\}/);
  assert.match(realtime, /channel:\$\{channelId\}:user:\$\{member\.user_id\}/);
  assert.match(realtime, /emitToCommunityMembers\(parsed\.data\.serverId,parsed\.data\.channelId/);
});

test('community attachment download requires current membership and rejects active bans', () => {
  assert.match(attachments, /JOIN community_members cm ON cm\.server_id=a\.server_id AND cm\.user_id=\$2/);
  assert.match(attachments, /SELECT 1 FROM community_bans b/);
  assert.match(attachments, /b\.expires_at IS NULL OR b\.expires_at>now\(\)/);
});
