import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { Panel } from "./panel/Panel";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {/* Rust opens the menu bar panel at `?panel`. */}
    {new URLSearchParams(location.search).has("panel") ? <Panel /> : <App />}
  </StrictMode>,
);
