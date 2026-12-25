// Writes the notification email template the Rust API fills in, and the real react-email renders its tests
// compare against, and the pictures the website serves. Run after src/notification.ts, src/brand.ts or the logo changes:
//   npm run templates -w @locksmith/emails
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { hostedPictures } from "../src/hosted.js";
import { buildSamples, buildTemplate, fileText, SAMPLES_FILE, TEMPLATE_FILE } from "../src/template.js";

const root = fileURLToPath(new URL("../../../", import.meta.url));
for (const [file, value] of [
  [TEMPLATE_FILE, await buildTemplate()],
  [SAMPLES_FILE, await buildSamples()],
] as const) {
  mkdirSync(dirname(root + file), { recursive: true });
  writeFileSync(root + file, fileText(value));
  console.log(`wrote ${file}`);
}
for (const { file, content } of hostedPictures()) {
  mkdirSync(dirname(root + file), { recursive: true });
  writeFileSync(root + file, content);
  console.log(`wrote ${file}`);
}
