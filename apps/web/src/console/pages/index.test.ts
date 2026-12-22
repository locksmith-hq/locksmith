import { expect, test, vi } from "vitest";
import { LAZY_PAGES, pageFor } from "./index";

test("the pages loaded when opened list exactly the keys their modules export", async () => {
  const modules = {
    lobby: await import("./lobby"),
    bindings: await import("./bindings"),
    mcpServers: await import("./mcp-servers"),
    mcpAccess: await import("./mcp-access"),
    certs: await import("./certs"),
    kms: await import("./kms"),
    platform: await import("./platform"),
    broker: await import("./broker"),
    security: await import("./security"),
  };
  for (const [name, keys] of Object.entries(LAZY_PAGES)) {
    expect([...keys].sort()).toEqual(Object.keys(modules[name as keyof typeof modules].pages).sort());
    for (const k of keys) expect(pageFor(k)).toBeTruthy();
  }
});

test("on a live workspace a paid page takes the place of an open sample-only page with its key", async () => {
  const { paid } = await import("../paid");
  const live = await import("../live");
  const own = () => null;
  paid.pages["secrets/history"] = own;
  try {
    expect(pageFor("secrets/history")).not.toBe(own);
    vi.spyOn(live, "isLive").mockReturnValue(true);
    expect(pageFor("secrets/history")).toBe(own);
    // A page that reads the API itself stays the open one.
    paid.pages["secrets/syncs"] = own;
    expect(pageFor("secrets/syncs")).not.toBe(own);
  } finally {
    delete paid.pages["secrets/history"];
    delete paid.pages["secrets/syncs"];
    vi.restoreAllMocks();
  }
});
