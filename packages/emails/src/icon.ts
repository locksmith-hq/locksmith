// The small shield beside "Security" above an email's title. Drawn here as a PNG with no dependencies, because mail
// clients do not show SVG: a filled shield at 3x (36 pixels square, shown at 12), in the tone's solid colour, with
// smooth edges from 4x4 supersampling. The same input always gives the same bytes.
import { deflateSync } from "node:zlib";

/** CSS pixels the email shows; the PNG is 3x. */
export const ICON_SIZE = 12;
const SCALE = 3;
const SUB = 4;

/** Whether a point of the 24-unit icon box is inside the shield. */
function inside(x: number, y: number): boolean {
  if (x < 4 || x > 20) return false;
  // The top dips to a point at the middle, like a crest.
  const fromMiddle = Math.abs(x - 12) / 8;
  const top = 5 - 2.6 * (1 - fromMiddle) ** 1.6;
  if (y < top) return false;
  if (y <= 13) return true;
  // Below the waist the sides curve in to a point at the bottom.
  const t = (y - 13) / 9;
  if (t > 1) return false;
  return Math.abs(x - 12) <= 8 * (1 - t * t);
}

const CRC = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (const x of b) c = CRC[(c ^ x) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type: string, data: Uint8Array): Buffer {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(type, 4, "ascii");
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
  return Buffer.concat([head, data, crc]);
}

/** The shield in `hex` (`#rrggbb`) on a transparent background, as base64 PNG. */
export function shieldPng(hex: string): string {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
  const px = ICON_SIZE * SCALE;
  const raw = Buffer.alloc(px * (px * 4 + 1));
  for (let y = 0; y < px; y += 1) {
    const line = y * (px * 4 + 1);
    raw[line] = 0; // no filter
    for (let x = 0; x < px; x += 1) {
      let hits = 0;
      for (let sy = 0; sy < SUB; sy += 1)
        for (let sx = 0; sx < SUB; sx += 1)
          if (inside(((x + (sx + 0.5) / SUB) * 24) / px, ((y + (sy + 0.5) / SUB) * 24) / px)) hits += 1;
      const at = line + 1 + x * 4;
      raw[at] = r!;
      raw[at + 1] = g!;
      raw[at + 2] = b!;
      raw[at + 3] = Math.round((255 * hits) / (SUB * SUB));
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(px, 0);
  ihdr.writeUInt32BE(px, 4);
  ihdr.set([8, 6, 0, 0, 0], 8); // 8-bit RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", new Uint8Array()),
  ]).toString("base64");
}
