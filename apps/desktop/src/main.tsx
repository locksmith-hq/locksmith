import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { Panel } from "./panel/Panel";
import "./index.css";

const root = createRoot(document.getElementById("root")!);
// Rust opens the menu bar panel at `?panel`.
const panel = new URLSearchParams(location.search).has("panel");

async function start() {
  // Paid pages register themselves when a build has them, before the first render. This folder is git-ignored and empty
  // in the open build, so the glob is empty and nothing is added (the panel has no paid pages).
  if (!panel) await Promise.all(Object.values(import.meta.glob("./paid/*.tsx")).map((load) => load()));
  root.render(<StrictMode>{panel ? <Panel /> : <App />}</StrictMode>);
}

void start();
