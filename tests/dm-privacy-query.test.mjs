import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const [socialRoutes, attachmentRoutes, realtime] = await Promise.all([
  readFile(new URL('../server/src/routes/social.ts', import.meta.url), 'utf8'),
  readFile(new URL('../server/src/routes/attachments.ts', import.meta.url), 'utf8'),
  readFile(new URL('../server/src/realtime.ts', import.meta.url), 'utf8')
]);

test('DM history applies the counterpart privacy mode to friend and public access', () => {
  assert.match(
    socialRoutes,
    /participant\.id=\$2 AND participant\.dm_privacy='everyone'/
  );
  assert.match(socialRoutes, /participant\.dm_privacy='friends'/);
  assert.doesNotMatch(
    socialRoutes,
    /participant\.id IN \(\$1,\$2\) AND participant\.dm_privacy='everyone'/
  );
});

test('DM attachment download applies the counterpart privacy mode before allowing friends', () => {
  assert.match(
    attachmentRoutes,
    /u\.id=CASE WHEN a\.uploader_id=\$2 THEN a\.recipient_id ELSE a\.uploader_id END\s+AND\s+\(\s+u\.dm_privacy='everyone'\s+OR\s+\(\s+u\.dm_privacy='friends'/
  );
  assert.doesNotMatch(
    attachmentRoutes,
    /u\.id IN \(a\.uploader_id, a\.recipient_id\) AND u\.dm_privacy='everyone'/
  );
});

test('DM sending continues to enforce the recipient privacy setting in realtime', () => {
  assert.match(
    realtime,
    /FROM users u WHERE u\.id=\$2/
  );
});
