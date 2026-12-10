import assert from 'node:assert/strict';
import { test } from 'node:test';
import { join } from 'node:path';

import {
  getAllowedExtension,
  hasMatchingExtension,
  isSafeAttachmentStorageKey,
  isSafePlainText,
  validSignature
} from '../server/src/attachment-policy.ts';

test('only explicitly supported MIME types receive storage extensions', () => {
  assert.equal(getAllowedExtension('image/jpeg'), '.jpg');
  assert.equal(getAllowedExtension('audio/mp4'), '.m4a');
  assert.equal(getAllowedExtension('application/x-msdownload'), undefined);
});

test('JPEG and MP4 extension aliases are accepted', () => {
  assert.equal(hasMatchingExtension('image/jpeg', 'photo.jpg'), true);
  assert.equal(hasMatchingExtension('image/jpeg', 'photo.jpeg'), true);
  assert.equal(hasMatchingExtension('audio/mp4', 'voice.mp4'), true);
  assert.equal(hasMatchingExtension('audio/mp4', 'voice.m4a'), true);
});

test('mismatched extensions are rejected and extensionless names remain supported', () => {
  assert.equal(hasMatchingExtension('image/png', 'photo.exe'), false);
  assert.equal(hasMatchingExtension('application/pdf', 'document.txt'), false);
  assert.equal(hasMatchingExtension('image/png', 'upload'), true);
  assert.equal(hasMatchingExtension('unknown/type', 'upload.bin'), false);
});

test('filename path components do not affect extension validation', () => {
  assert.equal(hasMatchingExtension('image/jpeg', '../../photo.jpeg'), true);
  assert.equal(hasMatchingExtension('image/jpeg', '../../photo.exe'), false);
});

test('valid file signatures are accepted for supported binary formats', () => {
  assert.equal(validSignature('image/jpeg', Buffer.from([0xff, 0xd8, 0xff, 0x00])), true);
  assert.equal(validSignature('image/png', Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])), true);
  assert.equal(validSignature('image/webp', Buffer.from('RIFF0000WEBP')), true);
  assert.equal(validSignature('image/gif', Buffer.from('GIF89a')), true);
  assert.equal(validSignature('application/pdf', Buffer.from('%PDF-1.7')), true);
  assert.equal(validSignature('audio/webm', Buffer.from([0x1a, 0x45, 0xdf, 0xa3])), true);
  assert.equal(validSignature('audio/ogg', Buffer.from('OggS')), true);
  assert.equal(validSignature('audio/mp4', Buffer.from('0000ftypisom')), true);
});

test('truncated and mismatched signatures are rejected', () => {
  assert.equal(validSignature('image/jpeg', Buffer.from([0xff, 0xd8])), false);
  assert.equal(validSignature('image/png', Buffer.from('not a png')), false);
  assert.equal(validSignature('application/pdf', Buffer.from('MZ executable')), false);
  assert.equal(validSignature('application/x-msdownload', Buffer.from('MZ')), false);
});

test('plain text must be valid UTF-8 and contain no forbidden control bytes', () => {
  assert.equal(isSafePlainText(Buffer.from('Hello, AVERON!')), true);
  assert.equal(isSafePlainText(Buffer.from([0x48, 0x69, 0x00, 0x21])), false);
  assert.equal(isSafePlainText(Buffer.from([0xc3, 0x28])), false);
  assert.equal(validSignature('text/plain', Buffer.from('ordinary text')), true);
  assert.equal(validSignature('text/plain', Buffer.from([0x00])), false);
});

test('storage keys must be a single safe filename inside the attachment directory', () => {
  const directory = join('/var', 'lib', 'averon', 'attachments');
  assert.equal(isSafeAttachmentStorageKey('550e8400-e29b-41d4-a716-446655440000.jpg', directory), true);
  assert.equal(isSafeAttachmentStorageKey('550e8400-e29b-41d4-a716-446655440000.jpg', directory + '/'), true);
  assert.equal(isSafeAttachmentStorageKey('../secret.txt', directory), false);
  assert.equal(isSafeAttachmentStorageKey('nested/file.jpg', directory), false);
  assert.equal(isSafeAttachmentStorageKey('/etc/passwd', directory), false);
  assert.equal(isSafeAttachmentStorageKey('.', directory), false);
  assert.equal(isSafeAttachmentStorageKey('..', directory), false);
  assert.equal(isSafeAttachmentStorageKey('550e8400-e29b-41d4-a716-446655440000\\\\secret.jpg', directory), false);
  assert.equal(isSafeAttachmentStorageKey('550e8400-e29b-41d4-a716-446655440000/secret.jpg', directory), false);
  assert.equal(isSafeAttachmentStorageKey('550e8400-e29b-41d4-a716-446655440000.exe', directory), false);
  assert.equal(isSafeAttachmentStorageKey('not-a-uuid.jpg', directory), false);
});
