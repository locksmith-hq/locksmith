/** The console pages the home page shows, in order: one file each in public/console (console-pages/build.mjs draws them). */
export const SCREENS = ["sessions", "secrets", "grants", "approvals", "activity"] as const;
export type Screen = (typeof SCREENS)[number];
