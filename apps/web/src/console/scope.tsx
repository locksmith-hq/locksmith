// The project scope: the one place that says which project the console shows ("all" for every project). The shell
// (Console) owns it and provides it; the header switcher sets it, and pages read it instead of working the project
// out from their own address. Picking a scope keeps the open page (see scopeHref in ./nav).
import { createContext, useContext } from "react";

export type Scope = {
  /** The project in scope, or "all". */
  scope: string;
  /** The project the pages show, or undefined for all projects. */
  project: string | undefined;
  /** Picks another scope: remembered per workspace, and the open page reloads for it. */
  pick: (scope: string) => void;
};

export const ScopeContext = createContext<Scope>({ scope: "all", project: undefined, pick: () => {} });

/** The project scope the console shows. */
export const useScope = () => useContext(ScopeContext);
