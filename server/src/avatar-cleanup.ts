import { lstat, readdir, unlink } from 'node:fs/promises';
import { resolve } from 'node:path';
import type { PoolClient } from 'pg';

const orphanRetentionMs = 24 * 60 * 60 * 1000;
const avatarFilenamePattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.(jpg|png|webp)$/i;

/**
 * Remove old avatar files that are no longer referenced by a user profile.
 * The age guard avoids racing the upload flow between file creation and DB update.
 */
export async function removeOrphanedAvatarFiles(
  client: PoolClient,
  avatarDirectory: string,
  publicApiUrl: string,
  now = Date.now(),
  unlinkFile: (path: string) => Promise<void> = unlink
): Promise<number> {
  const entries = await readdir(avatarDirectory, { withFileTypes: true }).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  const avatarBaseUrl = `${publicApiUrl.replace(/\/+$/, '')}/api/avatars`;
  let removed = 0;

  for (const entry of entries) {
    if (!entry.isFile() || !avatarFilenamePattern.test(entry.name)) continue;
    const filePath = resolve(avatarDirectory, entry.name);
    let info;
    try {
      info = await lstat(filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
      throw error;
    }
    if (!info.isFile() || info.isSymbolicLink() || now - info.mtimeMs < orphanRetentionMs) continue;

    const referenced = await client.query<{ present: boolean }>(
      'SELECT EXISTS (SELECT 1 FROM users WHERE avatar_url=$1) AS present',
      [`${avatarBaseUrl}/${entry.name}`]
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
