import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { persistAttachmentFile } from '../server/src/attachment-storage.ts';

test('a failed partial disk write removes only the newly-created incomplete file', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'averon-attachment-storage-'));
  const storageKey = '550e8400-e29b-41d4-a716-446655440000.txt';
  try {
    await assert.rejects(
      persistAttachmentFile(directory, storageKey, Buffer.from('complete payload'), async (handle) => {
        await handle.writeFile('partial');
        throw new Error('simulated disk write failure');
      }),
      /simulated disk write failure/
    );

    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('exclusive-create collisions never delete a file owned by another upload', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'averon-attachment-storage-'));
  const storageKey = '550e8400-e29b-41d4-a716-446655440001.txt';
  const filePath = join(directory, storageKey);
  try {
    await writeFile(filePath, 'existing owner data', { flag: 'wx' });
    await assert.rejects(
      persistAttachmentFile(directory, storageKey, Buffer.from('new upload')),
      { code: 'EEXIST' }
    );
    assert.equal(await readFile(filePath, 'utf8'), 'existing owner data');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
