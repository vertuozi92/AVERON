import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { config } from './config.js';

function decodeKey(value: string, label: string): Buffer {
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32 || key.toString('base64').replace(/=+$/, '') !== value.replace(/=+$/, '')) {
    throw new Error(label + ' must be a base64-encoded 32-byte key');
  }
  return key;
}

const legacyKey = createHash('sha256').update(config.jwtSecret).digest();
const currentKey = config.ENCRYPTION_KEY ? decodeKey(config.ENCRYPTION_KEY, 'ENCRYPTION_KEY') : legacyKey;
const previousKey = config.ENCRYPTION_KEY_PREVIOUS
  ? decodeKey(config.ENCRYPTION_KEY_PREVIOUS, 'ENCRYPTION_KEY_PREVIOUS')
  : null;

export function encryptSecret(plaintext: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', currentKey, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return ['v2', config.ENCRYPTION_KEY_ID, iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), encrypted.toString('base64url')].join('.');
}

export function decryptSecret(value: string): string {
  const parts = value.split('.');
  let key: Buffer;
  let iv: string;
  let tag: string;
  let data: string;

  if (parts[0] === 'v2' && parts.length === 5) {
    const [, keyId, encodedIv, encodedTag, encodedData] = parts;
    if (keyId === config.ENCRYPTION_KEY_ID) key = currentKey;
    else if (keyId === config.ENCRYPTION_KEY_PREVIOUS_ID && previousKey) key = previousKey;
    else throw new Error('Unknown or unavailable encryption key id');
    iv = encodedIv!;
    tag = encodedTag!;
    data = encodedData!;
  } else if (parts.length === 3) {
    // Legacy format: AES-256-GCM key was derived from JWT_SECRET.
    key = legacyKey;
    [iv, tag, data] = parts as [string, string, string];
  } else {
    throw new Error('Unsupported encrypted secret format');
  }

  const ivBytes = Buffer.from(iv, 'base64url');
  const tagBytes = Buffer.from(tag, 'base64url');
  if (ivBytes.length !== 12 || tagBytes.length !== 16 || !data) throw new Error('Invalid encrypted secret');
  const decipher = createDecipheriv('aes-256-gcm', key, ivBytes);
  decipher.setAuthTag(tagBytes);
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64url')), decipher.final()]).toString('utf8');
}

export function isLegacyEncryptedSecret(value: string): boolean {
  return value.split('.').length === 3;
}
