// The small icon beside a section's name above an email's title ("Billing", "Security"). A PNG, because mail clients do
// not show SVG: the shapes are the console's own icons (scripts/icons.tsx draws them), painted here in a tone's
// colour with no dependencies. The same input always gives the same bytes.
import { deflateSync, inflateSync } from "node:zlib";
import { ICON_SHAPES } from "./icons.generated.js";

/** CSS pixels the email shows; the PNG is 3x. */
export const ICON_SIZE = 14;
export const ICON_PX = ICON_SIZE * 3;

export type IconName =
  | "shield"
  | "relay"
  | "key"
  | "building"
  | "certificate"
  | "card"
  | "invite"
  | "lock"
  | "phone"
  | "monitor"
  | "sign-in"
  | "cloud"
  | "hub"
  | "alert"
  | "document"
  | "clock";

/** The icon of each section an email names above its title. The API reads this list from the template it is given. */
export const SECTION_ICONS = {
  "Agent Gateway": "relay",
  "Secret Management": "key",
  Security: "shield",
  Organization: "building",
  Certificates: "certificate",
  Billing: "card",
  Licence: "certificate",
  Legal: "document",
  "Service status": "alert",
  Invite: "invite",
  "Password reset": "lock",
  "Password changed": "lock",
  "Security code": "shield",
  "Wrong codes entered": "shield",
  "Recovery code used": "shield",
  "Sign-in pass": "sign-in",
  "API keys": "key",
  "Sign-in method added": "sign-in",
  "Authenticator app added": "phone",
  "Authenticator app removed": "phone",
  "New device": "monitor",
  Welcome: "invite",
  "Your account": "invite",
  Workspace: "building",
} as const satisfies Record<string, IconName>;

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

/** An icon in `hex` (`#rrggbb`) on a transparent background, as base64 PNG. */
export function iconPng(name: IconName, hex: string): string {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
  const alpha = inflateSync(Buffer.from(ICON_SHAPES[name], "base64"));
  const raw = Buffer.alloc(ICON_PX * (ICON_PX * 4 + 1)); // each line starts with a 0: no filter
  for (let y = 0; y < ICON_PX; y += 1)
    for (let x = 0; x < ICON_PX; x += 1)
      raw.set([r!, g!, b!, alpha[y * ICON_PX + x]!], y * (ICON_PX * 4 + 1) + 1 + x * 4);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(ICON_PX, 0);
  ihdr.writeUInt32BE(ICON_PX, 4);
  ihdr.set([8, 6, 0, 0, 0], 8); // 8-bit RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", new Uint8Array()),
  ]).toString("base64");
}
