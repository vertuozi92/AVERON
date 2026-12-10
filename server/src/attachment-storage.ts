import { mkdir, open, unlink } from 'node:fs/promises';
import { join } from 'node:path';

type WriteContents = (handle: Awaited<ReturnType<typeof open>>, bytes: Buffer) => Promise<void>;

/**
 * Persist one attachment without risking an existing file when exclusive
 * creation fails. If writing or syncing fails after creation, remove the
 * incomplete file before propagating the original error.
 */
export async function persistAttachmentFile(
  directory: string,
  storageKey: string,
  bytes: Buffer,
  writeContents: WriteContents = (handle, value) => handle.writeFile(value)
): Promise<string> {
  const filePath = join(directory, storageKey);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const handle = await open(filePath, 'wx', 0o600);
  try {
    await writeContents(handle, bytes);
    await handle.sync();
    await handle.close();
    return filePath;
  } catch (error) {
    await handle.close().catch(() => undefined);
    await unlink(filePath).catch(() => undefined);
    throw error;
  }
}
