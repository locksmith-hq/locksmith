// @vitest-environment node
import config from "../vite.config";
import { PRODUCTS } from "./content";
import { render } from "./entry-server";

// Crawlers that run no JavaScript read only the prerendered HTML: every page must hold its own heading and all its parts.
const routes = (config.build!.rollupOptions!.input as string[]).map((f) => `/${f.replace(/index\.html$/, "")}`);

test.each(routes)("%s is prerendered whole", async (route) => {
  const html = await render(route);
  expect(html).toMatch(/<h1[\s>]/);
  // A part left for an inline script to move in later is invisible without JavaScript.
  expect(html).not.toMatch(/<template id="B:|\$RC\(/);
  const id = route.split("/")[2];
  if (id) expect(html).toContain(PRODUCTS.items.find((p) => p.id === id)!.name);
});
