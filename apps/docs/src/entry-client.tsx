import "./docs.css";

import { StrictMode } from "react";
import { createRoot, hydrateRoot } from "react-dom/client";

import { App, NOT_FOUND } from "./App";
import { loadSource } from "./content";
import { pageAt } from "./pages";
import { BASE } from "./site";

const root = document.getElementById("root")!;
// A prerendered page names its address; the dev server serves one page for every address, so read it from the URL.
const fromUrl = () => {
  const path = location.pathname.slice(BASE.length - 1) || "/";
  return path.endsWith("/") ? path : `${path}/`;
};
const named = root.dataset["route"];
const route = named && named.startsWith("/") ? named : fromUrl();
const page = pageAt(route);
const source = page ? await loadSource(page.file) : null;
const app = (
  <StrictMode>
    <App route={page ? route : NOT_FOUND} source={source} />
  </StrictMode>
);
if (root.firstElementChild) hydrateRoot(root, app);
else createRoot(root).render(app);
