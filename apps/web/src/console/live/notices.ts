// Announcements and notices, read again while the console is open.
import { api, secs } from "./ids";
import { toAnnouncements, toNotice } from "./views";
import { inUse, liveOffered, onLive } from "../live-updates";

/** Reads the announcements again, as the megaphone opens. A failed read keeps what is shown. */
export async function refreshAnnouncements(): Promise<void> {
  if (!api) return;
  try {
    const list = await api.listAnnouncements();
    const { useAnnouncements, useAnnouncementsSeen } = await import("../pages/platform-store");
    useAnnouncements.set(toAnnouncements(list));
    useAnnouncementsSeen.set(list.seen_at ? secs(list.seen_at) : null);
  } catch {
    // The megaphone keeps its rows.
  }
}

/** Reads the inbox again and replaces the bell's and the inbox's rows. A failed read keeps what is shown. */
export async function refreshNotices(): Promise<void> {
  if (!api) return;
  try {
    const page = await api.listNotifications();
    const { useNotices } = await import("../pages/platform-store");
    useNotices.set(page.items.map(toNotice));
  } catch {
    // The next read tries again; the bell keeps its rows meanwhile.
  }
}

/** How often an open console reads the inbox where the server has no live updates. Each read also sends due email. */
const NOTICE_POLL_MS = 30_000;

/**
 * True when a timer may read from the API: only where the server has no live updates (`live-updates.ts`), and then
 * only while someone uses the page ({@link inUse}).
 */
export function pollingAllowed(now = Date.now()): boolean {
  return !liveOffered() && inUse(now);
}

let polling: ReturnType<typeof setInterval> | undefined;
/**
 * Reads the inbox when the server says it changed. Without live updates: every 30 seconds while {@link pollingAllowed},
 * and at once when the page comes back into view.
 */
export function followNotices(): void {
  if (polling || typeof document === "undefined") return;
  onLive("inbox", () => void refreshNotices());
  polling = setInterval(() => {
    if (pollingAllowed()) void refreshNotices();
  }, NOTICE_POLL_MS);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && !liveOffered()) void refreshNotices();
  });
}
