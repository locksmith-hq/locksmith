// Sample data for the console. Nothing here is read from a control plane.
import type { WorkspaceHold } from "@locksmith/control-plane-client";

export * from "./data/types";
export * from "./data/agents";
export * from "./data/projects";
export * from "./data/rename";
export * from "./data/units";
export * from "./data/events";
export * from "./data/products";
export * from "./data/workspace";

/** Set by live.ts when the console shows a real organization: per-project sample rows are then not made up. */
export const live = { on: false };
/** Whether every agent of the workspace is paused (T8): read from the API when connected; sample data starts unpaused. */
export const agentPause = { on: false };
/** The holds on the workspace (billing, an admin, a security quarantine, a quota): read from the API; none on sample data. */
export const holds: { items: WorkspaceHold[] } = { items: [] };
