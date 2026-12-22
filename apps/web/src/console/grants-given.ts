// Apart from ./Grants.tsx, so the shell keeps the list without loading the page.
import { agentScopeGrants, personGrants, type AgentScopeGrant, type PersonGrant } from "./data";

/** Adds what Give access gave to the console's copy of the grants, which the Grants page opens with. */
export function keepGiven(given: { people: PersonGrant[]; scopes: AgentScopeGrant[] }) {
  const keep = <T extends { id: string }>(rows: T[], more: T[]) => {
    const ids = new Set(more.map((g) => g.id));
    rows.splice(0, rows.length, ...rows.filter((r) => !ids.has(r.id)), ...more);
  };
  keep(personGrants, given.people);
  keep(agentScopeGrants, given.scopes);
}
