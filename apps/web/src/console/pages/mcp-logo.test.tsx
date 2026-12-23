import { render } from "@testing-library/react";
import { expect, test } from "vitest";
import { CATALOG_LOGOS, ServerLogo } from "./mcp-logo";
import { SAMPLE_CATALOG } from "./mcp-servers-data";

const PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE=";

test("every directory entry has a mark here, except the brands Simple Icons does not carry", () => {
  // SAMPLE_CATALOG mirrors the control plane's directory (mcp_catalog.rs); a new entry needs its mark too, or a
  // place on this list of brands with no Simple Icons mark, which show initials.
  const noMark = ["apify", "canva", "context7", "microsoft-learn"];
  const keys = SAMPLE_CATALOG.map((e) => e.catalog_key).filter((k) => !noMark.includes(k));
  expect(Object.keys(CATALOG_LOGOS).sort()).toEqual(keys.sort());
  for (const { svg } of Object.values(CATALOG_LOGOS)) expect(svg.startsWith("<svg")).toBe(true);
});

test("a catalog server shows its company's mark", () => {
  const { container } = render(<ServerLogo catalogKey="github" name="GitHub" />);
  const mark = container.querySelector('[data-slot="brand-icon"]');
  expect(mark).not.toBeNull();
  expect(mark?.getAttribute("data-mono")).toBe("true");
});

test("a custom server shows its uploaded logo, or its initials without one", () => {
  const withLogo = render(<ServerLogo catalogKey={null} icon={PNG} name="Billing tools" />);
  expect(withLogo.container.querySelector('[data-slot="brand-icon"]')).toBeNull();
  expect(withLogo.container.querySelector('[data-shape="square"]')).not.toBeNull();
  withLogo.unmount();
  const bare = render(<ServerLogo catalogKey={null} name="Billing tools" />);
  expect(bare.container.textContent).toBe("BT");
});

test("an unknown catalog key falls back to the initials", () => {
  const { container } = render(<ServerLogo catalogKey="someday" name="Someday" />);
  expect(container.querySelector('[data-slot="brand-icon"]')).toBeNull();
  expect(container.textContent).toBe("S");
});
