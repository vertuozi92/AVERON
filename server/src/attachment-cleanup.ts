import { readdir, stat, unlink } from 'node:fs/promises';
import { resolve } from 'node:path';
import type { PoolClient } from 'pg';
import { isSafeAttachmentStorageKey } from './attachment-policy.js';

export const ATTACHMENT_CLEANUP_BATCH_SIZE = 100;
const batchSize = ATTACHMENT_CLEANUP_BATCH_SIZE;
const retention = '24 hours';

type AttachmentRow = { id: string; storage_key: string };

export async function removeAttachmentBatch(
  client: PoolClient,
  table: 'direct_message_attachments' | 'community_message_attachments',
  attachmentDirectory: string,
  unlinkFile: (path: string) => Promise<void> = unlink
): Promise<number> {
  const selection = table === 'direct_message_attachments'
    ? `SELECT a.id, a.storage_key
       FROM direct_message_attachments a
       LEFT JOIN direct_messages m ON m.id = a.message_id
       WHERE (a.message_id IS NULL AND a.created_at < now() - interval '${retention}')
          OR (m.deleted_at IS NOT NULL AND m.deleted_at < now() - interval '${retention}')
       ORDER BY a.created_at
       FOR UPDATE OF a SKIP LOCKED
       LIMIT $1`
    : `SELECT a.id, a.storage_key
       FROM community_message_attachments a
       LEFT JOIN community_messages m ON m.id = a.message_id
       WHERE (a.message_id IS NULL AND a.created_at < now() - interval '${retention}')
          OR (m.deleted_at IS NOT NULL AND m.deleted_at < now() - interval '${retention}')
       ORDER BY a.created_at
       FOR UPDATE OF a SKIP LOCKED
       LIMIT $1`;

  await client.query('BEGIN');
  try {
    const selected = await client.query<AttachmentRow>(selection, [batchSize]);
    if (selected.rows.length === 0) {
      await client.query('COMMIT');
      return 0;
    }

    // Keep metadata rows locked while deleting files. If a process stops after
    // unlink but before commit, a retry treats ENOENT as already-cleaned storage.
    for (const row of selected.rows) {
      if (!isSafeAttachmentStorageKey(row.storage_key, attachmentDirectory)) {
        throw new Error(`Refusing unsafe attachment storage key for row ${row.id}`);
      }
      try {
        await unlinkFile(resolve(attachmentDirectory, row.storage_key));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
    }

    const ids = selected.rows.map((row) => row.id);
    await client.query(`DELETE FROM ${table} WHERE id = ANY($1::uuid[])`, [ids]);
    await client.query('COMMIT');
    return ids.length;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  }
}

const orphanRetentionMs = 24 * 60 * 60 * 1000;

/**
 * Remove old files that no longer have metadata in either attachment table.
 * The age guard avoids racing uploads between exclusive file creation and DB insert.
 * Storage keys are random and never reused, so a missing reference cannot become
 * a valid reference to this existing file later.
 */
export async function removeOrphanedAttachmentFiles(
  client: PoolClient,
  attachmentDirectory: string,
  now = Date.now(),
  unlinkFile: (path: string) => Promise<void> = unlink
): Promise<number> {
  const entries = await readdir(attachmentDirectory, { withFileTypes: true }).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  let removed = 0;

  for (const entry of entries) {
    if (!entry.isFile() || !isSafeAttachmentStorageKey(entry.name, attachmentDirectory)) continue;
    const filePath = resolve(attachmentDirectory, entry.name);
    let info;
    try {
      info = await stat(filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
      throw error;
    }
    if (!info.isFile() || now - info.mtimeMs < orphanRetentionMs) continue;

    const referenced = await client.query<{ present: boolean }>(
      `SELECT EXISTS (
         SELECT 1 FROM direct_message_attachments WHERE storage_key=$1
         UNION ALL
         SELECT 1 FROM community_message_attachments WHERE storage_key=$1
       ) AS present`,
      [entry.name]
    );
    if (referenced.rows[0]?.present) continue;

    try {
      await unlinkFile(filePath);
      removed += 1;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
  }

  return removed;
}
