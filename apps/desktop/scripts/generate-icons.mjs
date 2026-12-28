// Generates the synthetic DiagHarbor application icons (PNG + ICO) without any
// external image dependency. Run with: npm run icons
import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "..", "src-tauri", "icons");
mkdirSync(outDir, { recursive: true });

function crc32(buf) {
  let crc = 0xffffffff;
  for (const byte of buf) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crc]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const stride = width * 4 + 1;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    raw[y * stride] = 0;
    rgba.copy(raw, y * stride + 1, y * width * 4, (y + 1) * width * 4);
  }
  const idat = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    chunk("IHDR", ihdr),
    chunk("IDAT", idat),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

function inRoundRect(x, y, x0, y0, x1, y1, r) {
  const cx = Math.min(Math.max(x, x0 + r), x1 - r);
  const cy = Math.min(Math.max(y, y0 + r), y1 - r);
  const dx = x - cx;
  const dy = y - cy;
  return dx * dx + dy * dy <= r * r && x >= x0 && x <= x1 && y >= y0 && y <= y1;
}

// Design: dark rounded square, a stylized "harbor beacon" (mast + light beam)
// and a waveform line representing diagnostic logs.
function drawIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const s = size / 64;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const px = (x + 0.5) / s;
      const py = (y + 0.5) / s;
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;

      // Rounded background with vertical gradient.
      if (inRoundRect(px, py, 2, 2, 62, 62, 13)) {
        const t = py / 64;
        r = Math.round(10 + 8 * t);
        g = Math.round(17 + 14 * t);
        b = Math.round(30 + 22 * t);
        a = 255;
      }
      // Subtle border.
      if (a > 0 && !inRoundRect(px, py, 4, 4, 60, 60, 11.5)) {
        r = 36;
        g = 62;
        b = 92;
      }

      // Beacon tower (cyan gradient trapezoid).
      if (py >= 22 && py <= 52) {
        const half = 4 + ((py - 22) / 30) * 4.5;
        if (Math.abs(px - 32) <= half) {
          const t = (py - 22) / 30;
          r = Math.round(56 - 20 * t);
          g = Math.round(189 - 40 * t);
          b = Math.round(248 - 30 * t);
          a = 255;
        }
      }
      // Beacon light.
      const light = Math.hypot(px - 32, py - 17);
      if (light <= 5.2) {
        r = 240;
        g = 249;
        b = 255;
        a = 255;
      } else if (light <= 8.5) {
        r = 125;
        g = 211;
        b = 252;
        a = 200;
      }
      // Light beams (left / right wedges).
      if (py >= 13 && py <= 21) {
        const spread = (py - 13) * 2.6;
        const left = px >= 32 - 7 - spread && px <= 27 && Math.abs(py - 17) <= 4;
        const right = px <= 32 + 7 + spread && px >= 37 && Math.abs(py - 17) <= 4;
        if (left || right) {
          r = 56;
          g = 189;
          b = 248;
          a = 170;
        }
      }
      // Waveform line (diagnostic signal) near the base.
      const waveY = 55.5 + Math.sin(px * 0.55) * 2.2;
      if (px >= 12 && px <= 52 && Math.abs(py - waveY) <= 1.25) {
        r = 52;
        g = 211;
        b = 153;
        a = 255;
      }
      // Harbor water line.
      if (px >= 10 && px <= 54 && Math.abs(py - 60.2) <= 0.8) {
        r = 51;
        g = 65;
        b = 85;
        a = 255;
      }

      const i = (y * size + x) * 4;
      rgba[i] = r;
      rgba[i + 1] = g;
      rgba[i + 2] = b;
      rgba[i + 3] = a;
    }
  }
  return rgba;
}

function png(size) {
  return encodePng(size, size, drawIcon(size));
}

const p32 = png(32);
const p128 = png(128);
const p256 = png(256);
const p512 = png(512);
writeFileSync(join(outDir, "32x32.png"), p32);
writeFileSync(join(outDir, "128x128.png"), p128);
writeFileSync(join(outDir, "128x128@2x.png"), p256);
writeFileSync(join(outDir, "icon.png"), p512);

// Windows ICO containing 32x32 and 256x256 PNG-compressed images.
const images = [
  { size: 32, data: p32 },
  { size: 256, data: p256 },
];
const header = Buffer.alloc(6);
header.writeUInt16LE(0, 0);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(images.length, 4);
const entries = [];
let offset = 6 + 16 * images.length;
for (const img of images) {
  const e = Buffer.alloc(16);
  e[0] = img.size === 256 ? 0 : img.size;
  e[1] = img.size === 256 ? 0 : img.size;
  e[2] = 0;
  e[3] = 0;
  e.writeUInt16LE(1, 4);
  e.writeUInt16LE(32, 6);
  e.writeUInt32LE(img.data.length, 8);
  e.writeUInt32LE(offset, 12);
  offset += img.data.length;
  entries.push(e);
}
writeFileSync(
  join(outDir, "icon.ico"),
  Buffer.concat([header, ...entries, ...images.map((i) => i.data)]),
);
console.log(`Generated icons in ${outDir}`);
