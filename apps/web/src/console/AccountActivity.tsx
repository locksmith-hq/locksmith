/**
 * Sign-in activity on User settings: the signed-in user's own account log (`GET /v1/me/activity`, decision WA-2).
 * It lives outside every workspace, so no workspace admin reads it; the user reads it from any workspace.
 */
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Pill } from "@locksmith-hq/ui/pill";
import { useEffect, useState } from "react";
import { Dropdown, Option } from "../Dropdown";
import { warn } from "./kit";
import { type AccountEventView, accountEvents, isLive } from "./live";
import { isoUtc, localDateTime } from "./time";

/** What each account event is called on the page. */
const LABEL: Record<string, string> = {
  "auth.sign_in": "Signed in",
  "auth.sign_out": "Signed out",
  "auth.verify_failed": "Sign-in refused",
  "auth.identity_linked": "Sign-in method added",
  "auth.email_code.sent": "2FA code sent",
  "auth.email_code.passed": "2FA code entered",
  "auth.email_code.failed": "2FA code used up by wrong tries",
  "auth.email_code.switched": "2FA turned on or off",
  "auth.authenticator.added": "Authenticator app added",
  "auth.authenticator.removed": "Authenticator app removed",
  "auth.authenticator.passed": "Authenticator app code entered",
  "auth.authenticator.failed": "Authenticator app locked after wrong codes",
  "auth.device.added": "New device signed in",
  "auth.device.signed_out": "Other devices signed out",
  "auth.recovery_code.used": "Recovery code used",
  "account.deletion_requested": "Account deleted",
  "account.deletion_cancelled": "Account deletion undone",
  "account.suspended": "Account suspended",
  "account.reinstated": "Account suspension lifted",
  // Written by the paid build's security watch when codes are guessed again and again; the user is emailed.
  "security.alert": "Repeated wrong codes",
};
/** An event that is a warning, whatever its outcome: shown as a refusal is. */
const warns = (e: AccountEventView) => e.outcome !== "ok" || e.kind === "security.alert";
/** The filter's choices: which kinds each one keeps. */
const FILTERS: Record<string, { label: string; keep: (kind: string, outcome: string) => boolean }> = {
  all: { label: "All events", keep: () => true },
  sessions: { label: "Sign-ins and sign-outs", keep: (k) => /^auth\.(sign_in|sign_out|device\..*)$/.test(k) },
  twofa: {
    label: "Two-factor authentication",
    keep: (k) => /^auth\.(email_code|authenticator|recovery_code)\./.test(k),
  },
  refused: { label: "Refused and alerts", keep: (k, o) => o !== "ok" || k === "security.alert" },
};

/** Sample data, for the console without a control plane. */
const SAMPLE: AccountEventView[] = [
  ["auth.sign_in", "ok", 0.1],
  ["auth.email_code.passed", "ok", 0.12],
  ["auth.email_code.sent", "ok", 0.13],
  ["auth.sign_out", "ok", 26],
  ["security.alert", "ok", 47],
  ["auth.verify_failed", "denied", 49],
  ["auth.sign_in", "ok", 73],
  ["auth.identity_linked", "ok", 74],
].map(([kind, outcome, hours], i) => ({
  seq: 8 - i,
  at: new Date(Date.now() - (hours as number) * 3600_000).toISOString(),
  kind: kind as string,
  outcome: outcome as string,
  actor: kind === "security.alert" ? "service:security" : "user:usr_sample",
  attrs: kind === "security.alert" ? { count: { int: 2 } } : { issuer: { host: "accounts.google.com" } },
  digest: "",
}));

/** The issuer's host or the sign-in method an event names, from its identifier attributes. */
function detail(e: AccountEventView): string {
  const host = (e.attrs.issuer as { host?: string } | undefined)?.host;
  const method = (e.attrs.method as { code?: string } | undefined)?.code;
  if (e.actor === "service:security") return "Security watch";
  if (e.actor.startsWith("service:")) return "By whoever runs this Locksmith";
  if (method) return method === "github" ? "GitHub" : method[0]!.toUpperCase() + method.slice(1);
  return host ?? "";
}

export function AccountActivity() {
  const live = isLive();
  const [items, setItems] = useState<AccountEventView[]>(live ? [] : SAMPLE);
  const [next, setNext] = useState<string | null>(null);
  const [loading, setLoading] = useState(live);
  const [filter, setFilter] = useState("all");
  const more = (cursor: string | null) => {
    setLoading(true);
    accountEvents(cursor).then(
      (page) => {
        setItems((had) => (cursor ? [...had, ...page.items] : page.items));
        setNext(page.next);
        setLoading(false);
      },
      (e: unknown) => {
        setLoading(false);
        warn(e instanceof Error ? e.message : String(e));
      },
    );
  };
  useEffect(() => {
    if (live) more(null);
    // Read once when the page opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const keep = FILTERS[filter]!.keep;
  const rows: DataTableRow[] = items
    .filter((e) => keep(e.kind, e.outcome))
    .map((e) => ({
      id: String(e.seq),
      bad: warns(e),
      when: (
        <time dateTime={e.at} title={isoUtc(new Date(e.at))}>
          {localDateTime(new Date(e.at))}
        </time>
      ),
      event: LABEL[e.kind] ?? e.kind,
      via: detail(e),
      result:
        e.kind === "security.alert" ? (
          <Pill tone="danger">Alert</Pill>
        ) : e.outcome === "ok" ? (
          <Pill>OK</Pill>
        ) : (
          <Pill tone="danger">Refused</Pill>
        ),
    }));
  return (
    <Card variant="panel" className="panel block mb-4" role="region" aria-labelledby="account-activity">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="account-activity">Sign-in activity</h2>
          <p className="text-muted-foreground">
            Your own sign-ins, 2FA codes and sign-in methods, in every workspace. Only you can see them.
          </p>
        </div>
        <Dropdown aria-label="Show" value={filter} onChange={setFilter} className="w-[240px]">
          {Object.entries(FILTERS).map(([key, f]) => (
            <Option key={key} value={key}>
              {f.label}
            </Option>
          ))}
        </Dropdown>
      </div>
      <div className="mt-3">
        <DataTable
          columns={[
            { key: "when", label: "When" },
            { key: "event", label: "Event" },
            { key: "via", label: "Through", muted: true },
            { key: "result", label: "Result" },
          ]}
          rows={rows}
          loading={loading && items.length === 0}
          empty={<EmptyState kind="no-results" title="No events here yet" />}
        />
      </div>
      {next && (
        <div className="mt-3 flex justify-center">
          <Button variant="outline" type="button" disabled={loading} onClick={() => more(next)}>
            Show older
          </Button>
        </div>
      )}
    </Card>
  );
}
