import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { hostedPictures } from "./hosted.js";

describe("the pictures the website serves", () => {
  it.each(hostedPictures())("$file is the emails' own picture (npm run templates writes it)", ({ file, content }) => {
    expect(readFileSync(new URL(`../../../${file}`, import.meta.url)).equals(content)).toBe(true);
  });
});
