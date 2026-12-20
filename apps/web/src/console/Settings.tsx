// Workspace settings. Kept to what an owner actually changes: the name and icon, how people sign in, getting data
// out, and deleting the workspace. On a control plane the name, the icon, the sign-in rules (methods and a code by
// email, locksmith-roadmap docs/design/email-codes-and-sign-in-rules.md) and the audit export are real.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Card } from "@locksmith-hq/ui/card";
import { Head, Switch, warn } from "./kit";
import { Button } from "@locksmith-hq/ui/button";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Input } from "@locksmith-hq/ui/input";
import { useState } from "react";
import * as seed from "./data";
import { saveFile } from "./audit-export";
import { send, signInCodes, write } from "./live";
import { EmailCodeDialog, problemType, SECOND_STEP } from "./EmailCode";
import { WorkspaceIcon } from "./WorkspaceIcon";
import { parseProviders } from "./auth";
import { selfHosted, setting } from "./runtimeSettings";
import { FEATURES, GateBadge, LicenceLink, offersUpgrade, salesLink, useLocked, type Feature } from "./plans";
import { paid } from "./paid";
import { HoldsCard } from "./HoldsCard";
import { GithubAppCard } from "./GithubAppCard";
import { AgentSignInCard } from "./AgentSignInCard";
import { DocsLink } from "./docs";
import type { WorkspaceHold } from "@locksmith/control-plane-client";
import "./settings.css";

const START = {
  name: "",
  password: true,
  google: true,
  github: true,
  emailCode: false,
};
type S = typeof START;
type Flag = { [K in keyof S]: S[K] extends boolean ? K : never }[keyof S];

// A setting that not every plan has: its setup when the plan includes it, and the way to get it when it does not.
// The row is always shown, so people can see the feature exists. A paid build brings the setup as the page
// "settings/<feature>"; until one does, the row says this version does not have it instead of offering a
// button that does nothing.
export function Paid({ feature, action }: { feature: Feature; action: string }) {
  const f = FEATURES[feature];
  const sales = salesLink();
  if (!useLocked(feature)) {
    const Setup = paid.pages[`settings/${feature}`];
    return Setup ? (
      <Setup action={action} />
    ) : (
      <span className="text-muted-foreground text-sm">Not available in this version</span>
    );
  }
  // A self-hosted install has no plans to buy: the title's badge says Enterprise, and the control is the licence page.
  if (selfHosted()) return <LicenceLink />;
  return f.plan !== "Enterprise" && offersUpgrade() ? (
    <Button asChild variant="outline" size="sm">
      <a href="#/upgrade">Upgrade</a>
    </Button>
  ) : sales ? (
    <Button asChild variant="outline" size="sm">
      <a href={sales}>Talk to us</a>
    </Button>
  ) : (
    // The title's badge already names the plan; repeating it here would say it twice.
    <span className="text-muted-foreground text-sm">Not in your plan</span>
  );
}

const ICON_TYPES = ["image/png", "image/jpeg", "image/svg+xml", "image/webp"];
// The control plane keeps the icon as a data URL on the workspace (migration 0033), so it stays small.
const ICON_MAX = 64 * 1024;
/** A region code as people read it. */
const REGIONS: Record<string, string> = {
  "us-east-1": "United States",
  "us-west-2": "United States (West)",
  "eu-west-1": "Ireland",
  "eu-central-1": "Germany",
  "il-central-1": "Israel",
};
const regionLabel = (code: string) => (REGIONS[code] ? `${REGIONS[code]} (${code})` : code);

export function Settings({
  tab = "general",
  ws,
  say,
  canManage = true,
  canLoosen = true,
  holds = [],
  setHolds = () => {},
}: {
  /** The open tab (SETTINGS_TABS in nav.ts): each shows only its own settings. */
  tab?: string;
  ws: seed.Workspace;
  say: (note: string) => void;
  canManage?: boolean;
  /** Owners only: turning the code off or letting a sign-in method back in (admins only tighten the rules). */
  canLoosen?: boolean;
  /** The workspace's live holds, and how the console learns a change to them (the agents pill reads them too). */
  holds?: WorkspaceHold[];
  setHolds?: (items: WorkspaceHold[]) => void;
}) {
  const { name, org } = ws;
  const r = seed.signInRules;
  const first: S = {
    name,
    password: r.allow_password,
    google: r.allow_google,
    github: r.allow_github,
    emailCode: r.require_email_code,
  };
  // Saving that needs this sign-in proven by a code first: the dialog asks, then the save runs again.
  const [needsCode, setNeedsCode] = useState<null | (() => void)>(null);
  const [saved, setSaved] = useState(first);
  const [s, setS] = useState(first);
  const [deleting, setDeleting] = useState(false);
  const [iconProblem, setIconProblem] = useState("");
  // The icon is kept as a data URL on the workspace; saying so redraws the console, so the selector shows it at once.
  const upload = (file: File | undefined) => {
    if (!file) return;
    if (!ICON_TYPES.includes(file.type)) return setIconProblem("Use a PNG, JPG, SVG or WebP image.");
    if (file.size > ICON_MAX) return setIconProblem("The image is over 64 KB.");
    const reader = new FileReader();
    reader.onload = () => {
      const icon = String(reader.result);
      write(
        (r) => r.setIcon(icon),
        () => {
          ws.icon = icon;
          setIconProblem("");
          say("Workspace icon updated");
        },
        setIconProblem,
      );
    };
    reader.readAsDataURL(file);
  };
  const removeIcon = () =>
    write(
      (r) => r.setIcon(null),
      () => {
        ws.icon = undefined;
        say("Workspace icon removed");
      },
      warn,
    );
  const [exporting, setExporting] = useState(false);
  const exportAudit = () => {
    setExporting(true);
    write(
      (r) => r.exportAudit(),
      (file) => {
        setExporting(false);
        if (!file) return say("The sample workspace has no audit ledger to export.");
        saveFile(file.name, file.text);
        say(
          file.broken === null
            ? `Exported ${file.events} audit events. Every event links to the one before it.`
            : `Exported ${file.events} audit events, but the chain does not link at event ${file.broken}. Tell your security team.`,
        );
      },
      (m) => {
        setExporting(false);
        warn(m);
      },
    );
  };
  // A personal workspace has no rules of its own (User settings has the code switch), and members only read them.
  const fixed = seed.live.on && (r.personal || !canManage);
  const dirty = JSON.stringify(s) !== JSON.stringify(saved);
  const set = <K extends keyof S>(k: K, v: S[K]) => setS((x) => ({ ...x, [k]: v }));
  // Only the sign-in ways this console offers (a self-hosted install's sign-in has only email unless it set up more).
  const providers = parseProviders(setting("VITE_OIDC_PROVIDERS"));
  const offered = (p: "google" | "github") => !providers || providers.includes(p);
  // An admin may switch a method off or require the code, never the other way round (the API refuses it).
  const locked = (k: Flag) => !canLoosen && (k === "emailCode" ? saved.emailCode : !saved[k]);
  const anyLocked = (["password", "google", "github", "emailCode"] as const).some(locked);
  const toggle = (k: Flag, label: string, off = false) => (
    <Switch label={label} checked={s[k]} disabled={fixed || off || locked(k)} onChange={(on) => set(k, on)} />
  );
  const noSignIn = !s.password && !s.google && !s.github;
  // Why Save is off, said in the save bar, which shows on every tab (the field may be on another one).
  const blocked = noSignIn
    ? "Every sign-in method is off. Turn one on under Authentication."
    : !s.name.trim()
      ? "The workspace needs a name."
      : "";
  const rulesChanged = (["password", "google", "github", "emailCode"] as const).some((k) => s[k] !== saved[k]);
  const save = () => {
    const rules = {
      allow_password: s.password,
      allow_google: s.google,
      allow_github: s.github,
      require_email_code: s.emailCode,
    };
    const steps = async () => {
      if (s.name.trim() !== saved.name) await send((x) => x.renameOrg(s.name.trim()));
      if (rulesChanged) await send((x) => x.setSignInRules(rules));
    };
    steps().then(
      () => {
        setSaved(s);
        ws.name = s.name.trim() || ws.name;
        Object.assign(seed.signInRules, rules);
        say("Settings saved");
      },
      (e: unknown) => {
        if (problemType(e) === SECOND_STEP) return setNeedsCode(() => save);
        warn(e instanceof Error ? e.message : String(e));
      },
    );
  };

  return (
    <form
      className="settings ws-settings"
      onSubmit={(e) => {
        e.preventDefault();
        if (blocked || !dirty) return;
        save();
      }}
    >
      {tab === "general" && (
        <>
          <Head title="General" />
          <Card variant="panel" className="panel block" role="region" aria-label="General">
            <SettingRow
              title={org && !selfHosted() ? "Organization name" : "Workspace name"}
              about={
                selfHosted()
                  ? "Shown in the selector at the top right."
                  : "Shown in the selector at the top right and on invoices."
              }
            >
              <Input aria-label="Name" value={s.name} onChange={(e) => set("name", e.target.value)} required />
            </SettingRow>
            <SettingRow
              title="Icon"
              about="Your logo, shown beside the name in the workspace selector. PNG, JPG, SVG or WebP, up to 64 KB."
            >
              <span className="icon-ctl">
                <WorkspaceIcon w={{ name: s.name || name, icon: ws.icon }} />
                <Button asChild variant="outline" size="sm">
                  <label>
                    Upload
                    <input
                      type="file"
                      accept={ICON_TYPES.join(",")}
                      className="sr-only"
                      aria-label="Upload a workspace icon"
                      onChange={(e) => upload(e.target.files?.[0])}
                    />
                  </label>
                </Button>
                {ws.icon && (
                  <Button variant="ghost" size="sm" type="button" onClick={removeIcon}>
                    Remove
                  </Button>
                )}
                {iconProblem && (
                  <span role="alert" className="icon-problem">
                    {iconProblem}
                  </span>
                )}
              </span>
            </SettingRow>
            {/* A self-hosted install keeps its data where it runs: there is no region to show. */}
            {!selfHosted() && (
              <SettingRow
                title="Region"
                about="Where this workspace's data is stored. It is chosen when the workspace is created and cannot be changed."
              >
                <span className="set-fixed">{regionLabel(ws.region ?? "us-east-1")}</span>
              </SettingRow>
            )}
            {/* Point-in-time recovery: the paid build lists the deleted projects and restores one (settings/recovery). */}
            {canManage && (
              <SettingRow
                title="Deleted projects"
                about="Bring back a project deleted inside your plan's restore window, with its environments, secrets and values."
                badge={<GateBadge feature="recovery" />}
              >
                <Paid feature="recovery" action="View" />
              </SettingRow>
            )}
          </Card>
          {/* A self-hosted install is its one workspace: there is nothing to delete it from. */}
          {!selfHosted() && (
            <Card variant="panel" className="panel danger-zone block" role="region" aria-labelledby="set-danger">
              <h2 id="set-danger">Delete {org && !selfHosted() ? "this organization" : "this workspace"}</h2>
              <p className="text-muted-foreground">
                {seed.live.on
                  ? `Deleting closes ${name} at once: nobody can open it and its agents stop. Its data is kept, then removed for good after the retention period that regulations require. It can be deleted once it holds no secrets, and your personal workspace cannot be deleted.`
                  : `Deletes every project, secret, grant and connection in ${name}. Agents lose access at once. This cannot be undone, so export what you need first.`}
              </p>
              <div style={{ marginTop: 12 }}>
                <Button variant="destructive" type="button" onClick={() => setDeleting(true)}>
                  Delete {name}
                </Button>
              </div>
              {/* The name is typed in the dialog, so nothing on the page itself can delete. */}
              <ConfirmDialog
                open={deleting}
                onClose={() => setDeleting(false)}
                title={`Delete ${name}?`}
                confirmLabel={`Delete ${name}`}
                confirmText={name}
                danger
                onConfirm={() =>
                  write(
                    (r) => r.deleteOrg(),
                    () => {}, // on sample data there is nothing to delete
                    warn,
                  )
                }
              >
                {seed.live.on
                  ? "Nobody can open it and its agents stop at once. Its data is kept for the retention period, then removed for good."
                  : "Every project, secret, grant and connection in it goes, and agents lose access at once. This cannot be undone."}
              </ConfirmDialog>
            </Card>
          )}
        </>
      )}

      {tab === "sign-in" && (
        <>
          <Head title="Authentication" />
          <Card variant="panel" className="panel block" role="region" aria-labelledby="set-methods">
            <h2 id="set-methods">Sign-in methods</h2>
            <p className="text-muted-foreground">How users sign in to this workspace. Keep at least one on.</p>
            {fixed && (
              <p className="text-muted-foreground">
                {r.personal
                  ? "Your personal workspace follows your own sign-in settings, under User settings."
                  : "Only owners and admins change how users sign in."}
              </p>
            )}
            {!fixed && anyLocked && (
              <p className="text-muted-foreground">Only owners turn 2FA off or let a sign-in method back in.</p>
            )}
            <SettingRow title="Email and password" about="Users sign in with their email address and a password.">
              {toggle("password", "Allow email and password")}
            </SettingRow>
            {offered("google") && (
              <SettingRow title="Google" about="Users sign in with their Google account.">
                {toggle("google", "Allow Google sign-in")}
              </SettingRow>
            )}
            {offered("github") && (
              <SettingRow title="GitHub" about="Users sign in with their GitHub account.">
                {toggle("github", "Allow GitHub sign-in")}
              </SettingRow>
            )}
            {noSignIn && (
              <Alert variant="destructive">
                <AlertDescription>Every sign-in method is off. Turn one on, or nobody can sign in.</AlertDescription>
              </Alert>
            )}
          </Card>
          <Card variant="panel" className="panel block" role="region" aria-label="Two-factor authentication (2FA)">
            <SettingRow
              title="Require two-factor authentication (2FA)"
              badge={<DocsLink topic="sign-in" />}
              about={
                r.canSend
                  ? "After signing in, everyone enters a 6-digit code sent to their email, whichever sign-in method they used."
                  : "This Locksmith cannot send email, so it cannot require 2FA by email code. Set up email first."
              }
            >
              {toggle("emailCode", "Require 2FA", !r.canSend && !s.emailCode)}
            </SettingRow>
          </Card>
          <AgentSignInCard canManage={canManage} say={say} />
        </>
      )}

      {tab === "sso" && (
        <>
          <Head title="Single sign-on (SSO)" />
          <Card variant="panel" className="panel block" role="region" aria-label="Single sign-on (SSO)">
            <SettingRow
              title="Identity provider"
              about="An OpenID Connect (OIDC) provider, such as Okta, Microsoft Entra ID or Google Workspace."
              badge={
                <>
                  <GateBadge feature="sso" /> <DocsLink topic="sso" />
                </>
              }
            >
              <Paid feature="sso" action="Set up" />
            </SettingRow>
          </Card>
        </>
      )}

      {tab === "scim" && (
        <>
          <Head title="SCIM provisioning" />
          <Card variant="panel" className="panel block" role="region" aria-label="SCIM provisioning">
            <SettingRow
              title="SCIM"
              about="The SCIM 2.0 address and token your identity provider uses."
              badge={
                <>
                  <GateBadge feature="scim" /> <DocsLink topic="scim" />
                </>
              }
            >
              <Paid feature="scim" action="Set up" />
            </SettingRow>
          </Card>
        </>
      )}

      {tab === "audit" && (
        <>
          <Head title="Audit" />
          <Card variant="panel" className="panel block" role="region" aria-label="Audit">
            <SettingRow
              title="Audit file export"
              about="Export the audit ledger as a file, with its proof that nothing was changed. In every plan."
            >
              <Button variant="outline" size="sm" type="button" onClick={exportAudit} disabled={exporting}>
                {exporting ? "Exporting…" : "Export"}
              </Button>
            </SettingRow>
            <SettingRow
              title="Audit streaming"
              about={FEATURES.streaming.about}
              badge={
                <>
                  <GateBadge feature="streaming" /> <DocsLink topic="audit" />
                </>
              }
            >
              <Paid feature="streaming" action="Set up" />
            </SettingRow>
          </Card>
        </>
      )}

      {tab === "github-app" && (
        <>
          <Head title="GitHub App" />
          <GithubAppCard say={say} />
        </>
      )}

      {tab === "holds" && (
        <>
          <Head title="Holds" />
          <HoldsCard holds={holds} setHolds={setHolds} canManage={canManage} say={say} />
        </>
      )}

      <EmailCodeDialog
        api={signInCodes()}
        open={needsCode !== null}
        done={() => {
          const retry = needsCode;
          setNeedsCode(null);
          retry?.();
        }}
        cancel={() => {
          setNeedsCode(null);
          // Turning on 2FA was not saved (the API asked for a code first), so the switch goes back to what is saved.
          setS((x) => ({ ...x, emailCode: saved.emailCode }));
        }}
      />

      {dirty && (
        <div className="savebar" role="status">
          <span>{blocked || "You have unsaved changes."}</span>
          <Button variant="ghost" type="button" onClick={() => setS(saved)}>
            Discard
          </Button>
          <Button type="submit" disabled={!!blocked}>
            Save changes
          </Button>
        </div>
      )}
    </form>
  );
}
