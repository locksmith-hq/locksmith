import { describe, expect, it } from "vitest";
import { newSince } from "./Announcements";

const a = (id: string, at: number) => ({ id, at, title: id, body: "" });

describe("announcements", () => {
  it("are new when published after the user last opened the list", () => {
    const items = [a("x", 300), a("y", 200), a("z", 100)];
    expect([...newSince(items, 200)]).toEqual(["x"]);
    expect([...newSince(items, 300)]).toEqual([]);
  });

  it("are all new to a user who never opened it", () => {
    expect(newSince([a("x", 1), a("y", 2)], null).size).toBe(2);
  });
});
