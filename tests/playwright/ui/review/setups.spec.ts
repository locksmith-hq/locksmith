// Every saved setup still builds, and no two are described the same.
import { expect, test } from "./explore";
import { setups } from "./setups";

for (const [name, build] of Object.entries(setups))
  test(`the saved setup ${name} still builds`, async ({ kit }) => {
    expect(await build(kit)).toBeTruthy();
  });

test("each saved setup says what it is for", () => {
  const about = Object.values(setups).map((s) => s.about);
  expect(about.filter((a) => a.length < 20)).toEqual([]);
  expect(new Set(about).size).toBe(about.length);
});
