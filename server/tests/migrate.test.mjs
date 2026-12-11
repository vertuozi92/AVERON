import assert from 'node:assert/strict';
import test from 'node:test';
import { assertFreshMigrationTarget, migrationChecksum, sortMigrationNames } from '../src/scripts/migrate.mjs';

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

test('migration runner refuses an existing schema without migration history', async () => {
  await assert.rejects(
    assertFreshMigrationTarget({
      async query() { return { rows: [{ has_existing_objects: true }] }; }
    }),
    /no AVERON migration history/
  );
});

test('migration runner accepts an empty database before initializing history', async () => {
  await assert.doesNotReject(
    assertFreshMigrationTarget({
      async query() { return { rows: [{ has_existing_objects: false }] }; }
    })
  );
});
