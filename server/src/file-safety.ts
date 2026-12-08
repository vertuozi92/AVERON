import { spawn } from 'node:child_process';
import { config } from './config.js';

export type FileScanResult =
  | { clean: true; scanned: boolean }
  | { clean: false; reason: 'infected' | 'unavailable' | 'timeout' };

/**
 * Optional ClamAV scan through clamscan stdin. When enabled, failures are
 * fail-closed: files are not accepted if the scanner is missing or times out.
 * The file bytes are never written to a temporary path by this helper.
 */
export function scanUploadedFile(bytes: Buffer): Promise<FileScanResult> {
  if (!config.AV_SCAN_ENABLED) return Promise.resolve({ clean: true, scanned: false });

  return new Promise((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout>;
    const finish = (result: FileScanResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const child = spawn(config.CLAMSCAN_PATH, ['--no-summary', '--stdin'], {
      stdio: ['pipe', 'ignore', 'pipe'],
      windowsHide: true
    });
    timer = setTimeout(() => {
      child.kill('SIGKILL');
      finish({ clean: false, reason: 'timeout' });
    }, config.AV_SCAN_TIMEOUT_MS);


    child.once('error', () => finish({ clean: false, reason: 'unavailable' }));
    child.once('close', (code) => {
      if (code === 0) finish({ clean: true, scanned: true });
      else if (code === 1) finish({ clean: false, reason: 'infected' });
      else finish({ clean: false, reason: 'unavailable' });
    });
    child.stdin.once('error', () => {
      child.kill('SIGKILL');
      finish({ clean: false, reason: 'unavailable' });
    });
    child.stdin.end(bytes);
  });
}

/** Reject binary/control bytes masquerading as a UTF-8 text document. */
export function isSafePlainText(bytes: Buffer): boolean {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return !/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/u.test(text);
  } catch {
    return false;
  }
}