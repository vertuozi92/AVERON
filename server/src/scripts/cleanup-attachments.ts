import { unlink } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { PoolClient } from 'pg';
import { db } from '../db.js';
import { isSafeAttachmentStorageKey } from '../attachment-policy.js';

const attachmentDirectory = resolve(fileURLToPath(new URL('../../uploads/attachments/', import.meta.url)));
const batchSize = 100;
const retention = '24 hours';
const lockKey = '4708026680282595668';

type AttachmentRow = { id: string; storage_key: string };

async function removeBatch(
  client: PoolClient,
  table: 'direct_message_attachments' | 'community_message_attachments'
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

    // Rows stay locked until commit. If the process crashes after unlinking,
    // the next run tolerates ENOENT and finishes deleting the metadata row.
    for (const row of selected.rows) {
      const key = row.storage_key;
      if (!isSafeAttachmentStorageKey(key, attachmentDirectory)) {
        throw new Error(`Refusing unsafe attachment storage key for row ${row.id}`);
      }
      try {
        await unlink(resolve(attachmentDirectory, key));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
    }

    const ids = selected.rows.map((row) => row.id);
    await client.query(`DELETE FROM ${table} WHERE id = ANY($1::uuid[])`, [ids]);
    await client.query('COMMIT');
    return ids.length;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  }
}

async function main(): Promise<void> {
  const client = await db.connect();
  let locked = false;
  try {
    const lock = await client.query<{ locked: boolean }>(
      'SELECT pg_try_advisory_lock($1::bigint) AS locked',
      [lockKey]
    );
    locked = lock.rows[0]?.locked === true;
    if (!locked) {
      console.info('Attachment cleanup skipped: another worker holds the cleanup lock.');
      return;
    }

    let total = 0;
    for (const table of ['direct_message_attachments', 'community_message_attachments'] as const) {
      let removed: number;
      do {
        removed = await removeBatch(client, table);
        total += removed;
      } while (removed === batchSize);
    }
    console.info(`Attachment cleanup completed. Removed ${total} expired attachment(s).`);
  } finally {
    if (locked) {
      await client.query('SELECT pg_advisory_unlock($1::bigint)', [lockKey]).catch(() => undefined);
    }
    client.release();
    await db.end();
  }
}

main().catch((error: unknown) => {
  console.error('Attachment cleanup failed:', error instanceof Error ? error.message : 'Unknown error');
  process.exitCode = 1;
});
