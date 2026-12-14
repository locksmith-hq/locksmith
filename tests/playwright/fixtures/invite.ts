// The Invite users dialog: its Users field is a search that takes a typed address once a separator ends it.
import type { Locator } from "@playwright/test";

/** Adds `email` to the open Invite users dialog as a chip, and closes the search list. */
export async function addAddress(dialog: Locator, email: string) {
  const field = dialog.getByRole("combobox", { name: "Users" });
  await field.fill(email);
  await field.press(",");
  // Tab closes the list without closing the dialog, so the dialog's buttons are reachable again.
  await field.press("Tab");
}
