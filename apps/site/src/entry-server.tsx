import type { ReactNode } from "react";
import { prerenderToNodeStream } from "react-dom/static";
import { App } from "./App";
import { Root, Subpage } from "./pages";
import { setPath } from "./path";
import { LEGAL_DOCS } from "./legal/docs";
import { Legal } from "./sections/Legal";
import { Pricing } from "./sections/Pricing";
import { ProductPage } from "./sections/ProductPage";
import { Products } from "./sections/Products";

// The prerender bundle (prerender.mjs): each page as the HTML its entry (main, products, product, pricing, legal-page) draws.

function page(route: string): ReactNode {
  const [first, id] = route.split("/").filter(Boolean);
  if (first === "pricing")
    return (
      <Subpage>
        <Pricing />
      </Subpage>
    );
  if (LEGAL_DOCS.some((d) => d.id === first))
    return (
      <Subpage>
        <Legal />
      </Subpage>
    );
  if (first === "products") return <Subpage>{id ? <ProductPage id={id} /> : <Products />}</Subpage>;
  return <App />;
}

/** The HTML inside #root of the page at `route` (/, /pricing/, /privacy/ and the other legal pages, /products/<id>/), once every lazy part has loaded. */
export async function render(route: string): Promise<string> {
  setPath(route);
  const { prelude } = await prerenderToNodeStream(<Root>{page(route)}</Root>, {
    // Every part in place in the HTML, none moved in later by an inline script.
    progressiveChunkSize: Number.POSITIVE_INFINITY,
  });
  let html = "";
  for await (const chunk of prelude) html += chunk;
  return html;
}
