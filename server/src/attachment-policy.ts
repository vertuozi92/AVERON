import { basename, dirname, extname, join } from 'node:path';

const allowedExtensions = new Map<string, string>([
  ['image/jpeg', '.jpg'],
  ['image/png', '.png'],
  ['image/webp', '.webp'],
  ['image/gif', '.gif'],
  ['application/pdf', '.pdf'],
  ['text/plain', '.txt'],
  ['audio/webm', '.webm'],
  ['audio/ogg', '.ogg'],
  ['audio/mp4', '.m4a']
]);

const extensionAliases = new Map<string, Set<string>>([
  ['image/jpeg', new Set(['.jpg', '.jpeg'])],
  ['image/png', new Set(['.png'])],
  ['image/webp', new Set(['.webp'])],
  ['image/gif', new Set(['.gif'])],
  ['application/pdf', new Set(['.pdf'])],
  ['text/plain', new Set(['.txt'])],
  ['audio/webm', new Set(['.webm'])],
  ['audio/ogg', new Set(['.ogg'])],
  ['audio/mp4', new Set(['.m4a', '.mp4'])]
]);

export function getAllowedExtension(type: string): string | undefined {
  return allowedExtensions.get(type);
}

export function hasMatchingExtension(type: string, filename: string): boolean {
  const suppliedExtension = extname(basename(filename)).toLowerCase();
  // Extensionless files are allowed; storage uses the verified content type.
  return suppliedExtension.length === 0 || extensionAliases.get(type)?.has(suppliedExtension) === true;
}

export function isSafePlainText(bytes: Buffer): boolean {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return !/[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F]/u.test(text);
  } catch {
    return false;
  }
}

export function validSignature(type: string, bytes: Buffer): boolean {
  if (type === 'image/jpeg') return bytes.length >= 3 && bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255;
  if (type === 'image/png') return bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  if (type === 'image/webp') return bytes.length >= 12 && bytes.toString('ascii', 0, 4) === 'RIFF' && bytes.toString('ascii', 8, 12) === 'WEBP';
  if (type === 'image/gif') return bytes.length >= 6 && ['GIF87a', 'GIF89a'].includes(bytes.toString('ascii', 0, 6));
  if (type === 'application/pdf') return bytes.length >= 5 && bytes.toString('ascii', 0, 5) === '%PDF-';
  if (type === 'audio/webm') return bytes.length >= 4 && bytes.subarray(0, 4).equals(Buffer.from([0x1a, 0x45, 0xdf, 0xa3]));
  if (type === 'audio/ogg') return bytes.length >= 4 && bytes.toString('ascii', 0, 4) === 'OggS';
  if (type === 'audio/mp4') return bytes.length >= 12 && bytes.toString('ascii', 4, 8) === 'ftyp';
  return type === 'text/plain' && isSafePlainText(bytes);
}

export function isSafeAttachmentStorageKey(key: string, directory: string): boolean {
  const filePath = join(directory, key);
  return basename(key) === key && dirname(filePath) === directory;
}
