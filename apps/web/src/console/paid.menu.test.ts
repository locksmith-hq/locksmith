import { expect, test } from "vitest";
import { paid, registerPaid } from "./paid";

test("the pages several paid modules add to a menu are all kept", () => {
  const page = (id: string) => ({ product: "access", id, label: id, icon: "doc" as const, tabs: [] });
  registerPaid({ menu: [page("a")] });
  registerPaid({ menu: [page("b")] });
  registerPaid({});
  expect(paid.menu?.map((m) => m.id)).toEqual(["a", "b"]);
});
