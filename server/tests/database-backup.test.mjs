import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { assertEmptyRestoreTarget, decryptArchive, encryptDump, retentionDays } from '../src/scripts/database-backup.mjs';

async function withTempDir(run) {
  const dir = await mkdtemp(path.join(tmpdir(), 'averon-backup-test-'));
  try {
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('encrypted backup round-trips and preserves the dump bytes', async () => {
  await withTempDir(async dir => {
    const source = path.join(dir, 'source.dump');
    const archive = path.join(dir, 'backup.avbak');
    const restored = path.join(dir, 'restored.dump');
    const payload = randomBytes(4096);
    const key = randomBytes(32);
    await writeFile(source, payload);
    await encryptDump(source, archive, key);
    await decryptArchive(archive, restored, key);
    assert.deepEqual(await readFile(restored), payload);
  });
});

test('tampered encrypted backup fails authentication', async () => {
  await withTempDir(async dir => {
    const source = path.join(dir, 'source.dump');
    const archive = path.join(dir, 'backup.avbak');
    const tampered = path.join(dir, 'tampered.avbak');
    const restored = path.join(dir, 'restored.dump');
    await writeFile(source, randomBytes(256));
    const key = randomBytes(32);
    await encryptDump(source, archive, key);
    const bytes = await readFile(archive);
    bytes[bytes.length - 1] ^= 0xff;
    await writeFile(tampered, bytes);
    await assert.rejects(decryptArchive(tampered, restored, key));
    await assert.rejects(readFile(restored), { code: 'ENOENT' });
  });
});

test('failed decryption does not remove a pre-existing destination file', async () => {
  await withTempDir(async dir => {
    const source = path.join(dir, 'source.dump');
    const archive = path.join(dir, 'backup.avbak');
    const destination = path.join(dir, 'existing.dump');
    const key = randomBytes(32);
    const original = Buffer.from('keep this existing file');
    await writeFile(source, randomBytes(256));
    await encryptDump(source, archive, key);
    await writeFile(destination, original);
    await assert.rejects(decryptArchive(archive, destination, key));
    assert.deepEqual(await readFile(destination), original);
  });
});

test('backup verifier rejects symbolic-link archives', async () => {
  await withTempDir(async dir => {
    const source = path.join(dir, 'source.dump');
    const archive = path.join(dir, 'backup.avbak');
    const link = path.join(dir, 'linked.avbak');
    await writeFile(source, randomBytes(256));
    await encryptDump(source, archive, randomBytes(32));
    await symlink(archive, link);
    await assert.rejects(decryptArchive(link, path.join(dir, 'restored.dump'), randomBytes(32)), /regular, non-symlink/);
  });
});

test('backup verifier rejects unknown and truncated archive formats', async () => {
  await withTempDir(async dir => {
    const unknown = path.join(dir, 'unknown.avbak');
    const truncated = path.join(dir, 'truncated.avbak');
    await writeFile(unknown, Buffer.alloc(64, 0x41));
    await writeFile(truncated, Buffer.from('AVERONBK1'));
    await assert.rejects(decryptArchive(unknown, path.join(dir, 'unknown.dump'), randomBytes(32)), /Unknown backup format/);
    await assert.rejects(decryptArchive(truncated, path.join(dir, 'truncated.dump'), randomBytes(32)), /valid size/);
  });
});

test('backup retention accepts only whole days from 1 through 90', () => {
  assert.equal(retentionDays('1'), 1);
  assert.equal(retentionDays('14'), 14);
  assert.equal(retentionDays('90'), 90);
  for (const value of ['0', '-1', '91', '1.5', 'NaN', '']) {
    assert.throws(() => retentionDays(value), /whole number from 1 to 90/);
  }
});

test('restore target preflight accepts an empty database', async () => {
  await assert.doesNotReject(assertEmptyRestoreTarget({
    async query() { return { rows: [{ has_user_objects: false }] }; }
  }));
});

test('restore target preflight rejects a database containing user objects', async () => {
  await assert.rejects(
    assertEmptyRestoreTarget({
      async query() { return { rows: [{ has_user_objects: true }] }; }
    }),
    /empty recovery database/
  );
});
