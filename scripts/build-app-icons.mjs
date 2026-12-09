import fs from 'node:fs/promises';
import path from 'node:path';
import sharp from 'sharp';

const root = process.cwd();
const source = path.join(root, 'public', 'averon-icon.svg');
const resources = path.join(root, 'resources');
const svg = await fs.readFile(source);

async function png(size, grayscale = false) {
  let pipeline = sharp(svg, { density: 192 }).resize(size, size, { fit: 'contain' });
  if (grayscale) pipeline = pipeline.grayscale();
  return await pipeline.png().toBuffer();
}

function toIco(pngBuffer, size) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(1, 4);

  const entry = Buffer.alloc(16);
  entry.writeUInt8(size === 256 ? 0 : size, 0);
  entry.writeUInt8(size === 256 ? 0 : size, 1);
  entry.writeUInt8(0, 2);
  entry.writeUInt8(0, 3);
  entry.writeUInt16LE(1, 4);
  entry.writeUInt16LE(32, 6);
  entry.writeUInt32LE(pngBuffer.length, 8);
  entry.writeUInt32LE(22, 12);
  return Buffer.concat([header, entry, pngBuffer]);
}

await fs.mkdir(resources, { recursive: true });
const appPng = await png(256);
const trayPng = await png(32);
const trayGrayPng = await png(32, true);

await Promise.all([
  fs.writeFile(path.join(resources, 'icon.png'), appPng),
  fs.writeFile(path.join(resources, 'icon.ico'), toIco(appPng, 256)),
  fs.writeFile(path.join(resources, 'tray.png'), trayPng),
  fs.writeFile(path.join(resources, 'tray.ico'), toIco(trayPng, 32)),
  fs.writeFile(path.join(resources, 'tray_gray.png'), trayGrayPng),
  fs.writeFile(path.join(resources, 'tray_gray.ico'), toIco(trayGrayPng, 32)),
  fs.writeFile(path.join(root, 'src', 'app', 'favicon.ico'), toIco(appPng, 256)),
]);

console.log('AVERON application, installer, favicon and tray icons generated from public/averon-icon.svg');
