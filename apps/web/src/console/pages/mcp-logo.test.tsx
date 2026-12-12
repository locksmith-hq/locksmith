import { render } from "@testing-library/react";
import { expect, test } from "vitest";
import { CATALOG_LOGOS, ServerLogo } from "./mcp-logo";

const PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE=";

test("every catalog entry in the control plane has a mark here", () => {
  // The control plane's catalog (mcp_catalog.rs) holds these keys; a new entry needs its mark too.
  expect(Object.keys(CATALOG_LOGOS).sort()).toEqual(["github", "stripe"]);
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
