import { deflateRawSync } from "node:zlib";
import { expect, test } from "vitest";
import { namesOf } from "./listed";

const pack = (...lines: string[]) => deflateRawSync(lines.join("\n")).toString("base64");

test("an action has the names of what it did, from every part of its list", async () => {
  const listed = [pack("d/p/é", "f/p/x.tmp", "r/p/read"), pack("c/p/x", "w/p/new")];
  expect(await namesOf({ kind: "file", listed })).toEqual([
    { verb: "Deleted", path: "/p/é" },
    { verb: "Renamed from", path: "/p/x.tmp" },
    { verb: "Changed", path: "/p/x" },
    { verb: "Wrote", path: "/p/new" },
  ]);
  expect(await namesOf({ kind: "read", listed })).toEqual([{ verb: "Read", path: "/p/read" }]);
  await expect(namesOf({ kind: "file", listed: ["AAAA"] })).rejects.toBeDefined();
});
