// A connection's health, shown on the Integrations page and a project's Integrations tab: whether its sign-in last worked,
// from Check now and from each sync run, with what to fix when it did not.
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import type { Connection } from "@locksmith/control-plane-client";
import { useState } from "react";
import { send } from "./live";
import { shortWhen } from "./time";

type Health = Pick<Connection, "status" | "status_message" | "status_at">;

const LABEL: Record<string, { text: string; tone: "default" | "destructive" | "outline" }> = {
  ok: { text: "Connected", tone: "default" },
  failing: { text: "Sign-in failing", tone: "destructive" },
  unchecked: { text: "Not checked", tone: "outline" },
};

/** The status badge, when it was last seen, and for a failing sign-in what the provider said. */
export function HealthBadge({ c }: { c: Health }) {
  const l = LABEL[c.status] ?? LABEL.unchecked!;
  return (
    <div className="grid gap-0.5">
      <span className="inline-flex items-center gap-2">
        <Badge variant={l.tone}>{l.text}</Badge>
        {c.status_at && <span className="text-xs text-muted-foreground">{shortWhen(c.status_at)}</span>}
      </span>
      {c.status === "failing" && c.status_message && (
        <span className="text-xs text-muted-foreground">{c.status_message}</span>
      )}
    </div>
  );
}

/**
 * Check now: the gateway signs in with the saved connection. A refused sign-in is an answer (the row turns failing),
 * so only a gateway that did not answer reaches `onError`.
 */
export function CheckNow<C extends Connection>({
  c,
  onChecked,
  onError,
}: {
  c: C;
  onChecked: (c: C) => void;
  onError: (message: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <Button
      variant="outline"
      size="sm"
      type="button"
      disabled={busy}
      aria-label={`Check ${c.name} now`}
      onClick={() => {
        setBusy(true);
        send((r) => r.checkConnection(c.id))
          .then(
            (got) => got && onChecked({ ...c, ...got }),
            (e: Error) => onError(e.message),
          )
          .finally(() => setBusy(false));
      }}
    >
      {busy ? "Checking…" : "Check now"}
    </Button>
  );
}
