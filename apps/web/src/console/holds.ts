/** A hold's key names its owner before the dot: "billing.suspension" is billing's. */
const holdOwner = (key: string) => key.split(".")[0] ?? key;

/**
 * The holds on the workspace that nothing else on screen explains. The admin's agent pause has its Resume button in
 * the header, and a paid build's Banner explains the holds of the owners it names.
 */
export function shownHolds<H extends { key: string }>(items: H[], explained: string[] = []): H[] {
  return items.filter((h) => h.key !== "admin.agents" && !explained.includes(holdOwner(h.key)));
}
