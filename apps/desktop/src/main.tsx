import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { Panel } from "./panel/Panel";
import "./index.css";

const root = createRoot(document.getElementById("root")!);
// Rust opens the menu bar panel at `?panel`.
const panel = new URLSearchParams(location.search).has("panel");

root.render(<StrictMode>{panel ? <Panel /> : <App />}</StrictMode>);
