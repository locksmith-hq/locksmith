import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { Panel } from "./panel/Panel";
import { Quit } from "./quit/Quit";
import "./index.css";

const root = createRoot(document.getElementById("root")!);
// Rust opens the menu bar panel at `?panel`, and the message at the first Quit at `?quit`.
const asked = new URLSearchParams(location.search);

root.render(<StrictMode>{asked.has("panel") ? <Panel /> : asked.has("quit") ? <Quit /> : <App />}</StrictMode>);
