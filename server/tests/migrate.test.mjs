import assert from 'node:assert/strict';
import test from 'node:test';
import { migrationChecksum, sortMigrationNames } from '../src/scripts/migrate.mjs';

test('migration filenames use deterministic lexical ordering, including duplicate numbers', () => {
  assert.deepEqual(
    sortMigrationNames(['007_dm_attachments.sql', '006_notifications.sql', '006_message_lifecycle.sql']),
    ['006_message_lifecycle.sql', '006_notifications.sql', '007_dm_attachments.sql']
  );
});

test('migration checksums are stable SHA-256 digests', () => {
  const first = migrationChecksum('SELECT 1;');
  assert.equal(first, migrationChecksum('SELECT 1;'));
  assert.notEqual(first, migrationChecksum('SELECT 2;'));
  assert.match(first, /^[a-f0-9]{64}$/);
});
