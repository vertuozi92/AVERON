import { fileURLToPath } from 'node:url';
import { db } from '../db.js';
import { config } from '../config.js';
import { removeOrphanedAvatarFiles } from '../avatar-cleanup.js';
import { ATTACHMENT_CLEANUP_BATCH_SIZE, removeAttachmentBatch, removeOrphanedAttachmentFiles } from '../attachment-cleanup.js';

const lockKey = '4708026680282595668';

const attachmentDirectory = fileURLToPath(new URL('../../uploads/attachments/', import.meta.url));
const avatarDirectory = fileURLToPath(new URL('../../uploads/avatars/', import.meta.url));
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
        removed = await removeAttachmentBatch(client, table, attachmentDirectory);
        total += removed;
      } while (removed === ATTACHMENT_CLEANUP_BATCH_SIZE);
    }
    const orphaned = await removeOrphanedAttachmentFiles(client, attachmentDirectory);
    const orphanedAvatars = await removeOrphanedAvatarFiles(client, avatarDirectory, config.PUBLIC_API_URL);
    console.info(`File cleanup completed. Removed ${total} expired attachment(s), ${orphaned} orphaned attachment file(s), and ${orphanedAvatars} orphaned avatar(s).`);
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
