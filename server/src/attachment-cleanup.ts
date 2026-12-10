import { unlink } from 'node:fs/promises';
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
