// The org a signed-in person works in, remembered per browser (localStorage). The control plane checks the
// membership on every request, so a stale or forged value only ever gets a 404, never another org's data.
// Storage can be blocked or empty (a private window): then the personal org is used.
const KEY = "locksmith.org";

export function chosenOrg(): string | undefined {
  try {
    return localStorage.getItem(KEY) || undefined;
  } catch {
    return undefined;
  }
}

/** Remember `id`; with nothing, forget the choice (back to the personal org). */
export function chooseOrg(id?: string): void {
  try {
    if (id) localStorage.setItem(KEY, id);
    else localStorage.removeItem(KEY);
  } catch {
    // The choice then lasts only for this page load.
  }
}
