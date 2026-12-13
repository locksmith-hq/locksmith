import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ArrowUpRight, CircleArrowUp } from "lucide-react";
import { useEffect, useState } from "react";
import { write } from "./live";
import { selfHosted } from "./runtimeSettings";

/**
 * What the server answers: the version it runs, the newest release after it (if any), and when the server last read the
 * release list or last failed to.
 */
export type InstallUpdate = {
  current: string;
  checking: boolean;
  latest: string | null;
  url: string | null;
  checked_at?: string | null;
  failed_at?: string | null;
};

const DISMISSED = "locksmith.update-dismissed";

/** The release to tell the viewer about: none when there is no newer one, or they dismissed this one already. */
export function shownUpdate(update: InstallUpdate | null, dismissed: string | null) {
  if (!update?.checking || !update.latest || update.latest === dismissed) return null;
  return { latest: update.latest, current: update.current, url: update.url };
}

/**
 * True when the server could not read the release list last time and knows of no newer release, so the console says
 * it could not check instead of staying silent as if the install were up to date.
 */
export function couldNotCheck(update: InstallUpdate | null) {
  return Boolean(update?.checking && update.failed_at && !update.latest);
}

function readDismissed(): string | null {
  try {
    return localStorage.getItem(DISMISSED);
  } catch {
    return null;
  }
}

/**
 * Tells the owners and admins of a self-hosted install that a newer release is out. The server reads the public list of
 * releases once a day (it can be turned off with LOCKSMITH_UPDATE_CHECK=0); the console only asks the server. Dismissed,
 * it stays hidden until the next release.
 */
export function UpdateNotice({ isAdmin }: { isAdmin: boolean }) {
  const [update, setUpdate] = useState<InstallUpdate | null>(null);
  const [dismissed, setDismissed] = useState(readDismissed);
  const asks = isAdmin && selfHosted();

  useEffect(() => {
    if (!asks) return;
    // On sample data there is nothing to ask; a failed read shows nothing.
    write(
      (r) => r.installUpdate(),
      (u) => setUpdate(u ?? null),
      () => setUpdate(null),
    );
  }, [asks]);

  const shown = asks ? shownUpdate(update, dismissed) : null;
  if (!shown) {
    // Quiet: one muted line, no alert. An install with no way out to the internet is normal.
    return asks && couldNotCheck(update) ? (
      <p className="mb-6 text-sm text-muted-foreground" role="status" data-slot="update-notice">
        Couldn't check for updates: this server could not reach the list of Locksmith releases. It tries again daily;
        LOCKSMITH_UPDATE_CHECK=0 turns the check off.
      </p>
    ) : null;
  }
  const dismiss = () => {
    try {
      localStorage.setItem(DISMISSED, shown.latest);
    } catch {
      // Private mode: hidden until the page reloads.
    }
    setDismissed(shown.latest);
  };
  return (
    <Alert className="mb-6" role="status" data-slot="update-notice">
      <CircleArrowUp />
      <AlertDescription className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <span className="min-w-0 flex-1">
          Locksmith {shown.latest} is available. This install runs {shown.current}.
        </span>
        <span className="flex flex-none items-center gap-2">
          {shown.url && (
            <Button variant="outline" size="sm" asChild>
              <a href={shown.url} target="_blank" rel="noreferrer">
                Release notes
                <ArrowUpRight />
              </a>
            </Button>
          )}
          <Button variant="ghost" size="sm" type="button" onClick={dismiss}>
            Dismiss
          </Button>
        </span>
      </AlertDescription>
    </Alert>
  );
}
