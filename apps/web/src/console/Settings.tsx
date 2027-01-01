// Workspace settings. Kept to what an owner actually changes: the name and icon, how people sign in, getting data
// out, and deleting the workspace. On a control plane the name, the icon, the sign-in rules (methods and a code by
// email, locksmith-roadmap docs/design/email-codes-and-sign-in-rules.md) and the audit export are real.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Card } from "@locksmith-hq/ui/card";
import { Head, SettingsBar, Switch, changedIn, plural, warn } from "./kit";
import { Button } from "@locksmith-hq/ui/button";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Input } from "@locksmith-hq/ui/input";
import { useEffect, useState } from "react";
import * as seed from "./data";
import { currentSecretCount, isLive, send, signInCodes, write } from "./live";
import { withFreshCode } from "./stepUp";
import { EmailCodeDialog, problemType, SECOND_STEP } from "./EmailCode";
import { WorkspaceIcon } from "./WorkspaceIcon";
import { parseProviders } from "./auth";
import { selfHosted, setting } from "./runtimeSettings";
import { FEATURES, GateBadge, LicenceLink, offersUpgrade, salesLink, useLocked, type Feature } from "./plans";
import { paid } from "./paid";
import { opensPaid } from "./permissions";
import { HoldsCard } from "./HoldsCard";
import { GithubAppCard } from "./GithubAppCard";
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

/**
 * Single sign-on or SCIM provisioning on Authentication. A paid build may draw the whole row ("settings/<feature>/row"),
 * so it can say how the connection stands; the open build, and a plan without the feature, say what it is for.
 */
function ProviderRow({ feature, title, about }: { feature: "sso" | "scim"; title: string; about: string }) {
  const Row = paid.pages[`settings/${feature}/row`];
  const badge = (
    <>
      <GateBadge feature={feature} /> <DocsLink topic={feature} />
    </>
  );
  if (!useLocked(feature) && Row) return <Row title={title} about={about} badge={badge} />;
  return (
    <SettingRow title={title} about={about} badge={badge}>
      <Paid feature={feature} action="Set up" />
    </SettingRow>
  );
}

/** Each setting by the name its row has, for the save bar. */
const LABELS = {
  name: "workspace name",
  password: "password sign-in",
  google: "Google sign-in",
  github: "GitHub sign-in",
  emailCode: "two-factor authentication (2FA)",
};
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
  canEdit = true,
  canManage = true,
  canLoosen = true,
  canHold = canManage,
  canDelete = false,
  holds = [],
  setHolds = () => {},
  focus,
  onFocused,
}: {
  /** The open tab (SETTINGS_TABS in nav.ts): each shows only its own settings. */
  tab?: string;
  ws: seed.Workspace;
  say: (note: string) => void;
  /** Whether the viewer changes the workspace's name and icon. */
  canEdit?: boolean;
  /** Whether the viewer changes how users sign in. */
  canManage?: boolean;
  /** Owners only: turning the code off or letting a sign-in method back in (admins only tighten the rules). */
  canLoosen?: boolean;
  /** Whether the viewer places and lifts holds. */
  canHold?: boolean;
  /** Whether the viewer deletes the workspace: owners only, so an admin does not see the card. */
  canDelete?: boolean;
  /** The workspace's live holds, and how the console learns a change to them (the agents pill reads them too). */
  holds?: WorkspaceHold[];
  setHolds?: (items: WorkspaceHold[]) => void;
  /** A card to bring into view, by id, when an old address of a setting that moved here opened the tab. */
  focus?: string;
  onFocused?: () => void;
}) {
  useEffect(() => {
    if (!focus) return;
    document.getElementById(focus)?.scrollIntoView({ block: "start" });
    onFocused?.();
  }, [focus, tab]); // eslint-disable-line react-hooks/exhaustive-deps
  const { name } = ws;
  const r = seed.signInRules;
  const first: S = {
    name,
    password: r.allow_password,
    google: r.allow_google,
    github: r.allow_github,
    emailCode: r.require_email_code,
  };
  // Saving that needs this sign-in proven by a code first: the dialog asks, then the save runs again.
  const [needsCode, setNeedsCode] = useState<null | (() => Promise<void>)>(null);
  const [saved, setSaved] = useState(first);
  const [s, setS] = useState(first);
  const [deleting, setDeleting] = useState(false);
  // How many secrets go with the workspace, said before it is deleted. Read when asked, and left out if it fails.
  const [secrets, setSecrets] = useState<number>();
  const askDelete = () => {
    setDeleting(true);
    if (isLive())
      currentSecretCount().then(
        (n) => setSecrets(n),
        () => undefined,
      );
  };
  const remove = () => {
    setDeleting(false); // the code is asked for in a dialog of its own
    void withFreshCode(() => send((r) => r.deleteOrg())).catch((e: unknown) =>
      warn(e instanceof Error ? e.message : String(e)),
    );
  };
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
  // Members only read them.
  const fixed = seed.live.on && !canManage;
  const nameFixed = seed.live.on && !canEdit;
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
  // Hidden only from a viewer whose role does not open them; a plan without them still shows where they are.
  const opensSso = opensPaid("settings/sso") !== false;
  const opensScim = opensPaid("settings/scim") !== false;
  const opensAllowlist = opensPaid("settings/ip-allowlist") !== false;
  const noSignIn = !s.password && !s.google && !s.github;
  // Why Save is off, said in the save bar, which shows on every tab (the field may be on another one).
  const blocked = noSignIn
    ? "Every sign-in method is off. Turn one on under Authentication."
    : !s.name.trim()
      ? "The workspace needs a name."
      : "";
  const rulesChanged = (["password", "google", "github", "emailCode"] as const).some((k) => s[k] !== saved[k]);
  const save = async () => {
    const rules = {
      allow_password: s.password,
      allow_google: s.google,
      allow_github: s.github,
      require_email_code: s.emailCode,
    };
    try {
      if (s.name.trim() !== saved.name) await send((x) => x.renameOrg(s.name.trim()));
      if (rulesChanged) await send((x) => x.setSignInRules(rules));
    } catch (e) {
      if (problemType(e) === SECOND_STEP) setNeedsCode(() => save);
      else warn(e instanceof Error ? e.message : String(e));
      throw e;
    }
    setSaved(s);
    ws.name = s.name.trim() || ws.name;
    Object.assign(seed.signInRules, rules);
    say("Settings saved");
  };

  return (
    <form
      className="settings ws-settings"
      onSubmit={(e) => {
        e.preventDefault();
        if (blocked || !dirty) return;
        save().catch(() => {}); // already said
      }}
    >
      {tab === "general" && (
        <>
          <Head title="General" />
          <Card variant="panel" className="panel block" role="region" aria-label="General">
            <SettingRow
              title="Workspace name"
              required
              about={
                selfHosted()
                  ? "Shown in the selector at the top right."
                  : "Shown in the selector at the top right and on invoices."
              }
            >
              <Input
                aria-label="Name"
                value={s.name}
                disabled={nameFixed}
                onChange={(e) => set("name", e.target.value)}
                required
              />
            </SettingRow>
            <SettingRow
              title="Icon"
              about="Your logo, shown beside the name in the workspace selector. PNG, JPG, SVG or WebP, up to 64 KB."
            >
              <span className="icon-ctl">
                <WorkspaceIcon w={{ name: s.name || name, icon: ws.icon }} />
                {!nameFixed && (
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
                )}
                {!nameFixed && ws.icon && (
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
            {nameFixed && <p className="text-muted-foreground">Your role does not change the name and icon.</p>}
            {/* A self-hosted install keeps its data where it runs: there is no region to show. */}
            {!selfHosted() && (
              <SettingRow
                title="Region"
                about="Where this workspace's data is stored. It is chosen when the workspace is created and cannot be changed."
              >
                <span className="set-fixed">{regionLabel(ws.region ?? "us-east-1")}</span>
              </SettingRow>
            )}
          </Card>
          {/* A self-hosted install is its one workspace: there is nothing to delete it from. */}
          {canDelete && !selfHosted() && (
            <Card variant="panel" className="panel danger-zone block" role="region" aria-labelledby="set-danger">
              <h2 id="set-danger">Delete this workspace</h2>
              <p className="text-muted-foreground">
                Nobody can open {name} and its agents stop at once. For 30 days any owner can restore it from User
                settings. Then everything in it is erased for good, except the audit log.
              </p>
              <div style={{ marginTop: 12 }}>
                <Button variant="destructive" type="button" onClick={askDelete}>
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
                onConfirm={remove}
              >
                {secrets
                  ? `It holds ${plural(secrets, "secret")}. Export the ones you still need first, with smith export --workspace. Agents and apps that use them stop at once.`
                  : "Agents and apps that use it stop at once."}{" "}
                Any owner can restore it for 30 days.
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
            {fixed && <p className="text-muted-foreground">Only owners and admins change how users sign in.</p>}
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
          {/* Company sign-in sits with the other sign-in settings: an admin looks for it under Authentication. */}
          {(opensSso || opensScim) && (
            <Card variant="panel" className="panel block" role="region" aria-labelledby="set-sso" id="sso">
              <h2 id="set-sso">Identity providers</h2>
              {opensSso && (
                <ProviderRow
                  feature="sso"
                  title="Single sign-on (SSO)"
                  about="Users sign in through your company's OpenID Connect (OIDC) or SAML provider, such as Okta, Microsoft Entra ID or Google Workspace."
                />
              )}
              {opensScim && (
                <ProviderRow
                  feature="scim"
                  title="SCIM provisioning"
                  about="Your identity provider adds and removes users and groups here as they change there, through a SCIM 2.0 address and token."
                />
              )}
            </Card>
          )}
          <Card variant="panel" className="panel block" role="region" aria-label="Two-factor authentication (2FA)">
            <SettingRow
              title="Require two-factor authentication (2FA)"
              badge={<DocsLink topic="sign-in" />}
              about={
                r.canSend
                  ? "After signing in, everyone enters a 6-digit code from their authenticator app, or sent to their email if they have none."
                  : "This Locksmith cannot send email, so it cannot require 2FA. Set up email first."
              }
            >
              {toggle("emailCode", "Require 2FA", !r.canSend && !s.emailCode)}
            </SettingRow>
          </Card>
          {opensAllowlist && (
            <Card variant="panel" className="panel block" role="region" aria-label="IP allowlist" id="ip-allowlist">
              <SettingRow
                title="IP allowlist"
                about="Users open this workspace only from the network addresses you list, in the console and through the API. Agents have a list of their own, on each access key."
                badge={
                  <>
                    <GateBadge feature="ip-allowlist" /> <DocsLink topic="ip-allowlist" />
                  </>
                }
              >
                <Paid feature="ip-allowlist" action="Set up" />
              </SettingRow>
            </Card>
          )}
        </>
      )}

      {tab === "github-app" && (
        <>
          <Head title="GitHub App" />
          <GithubAppCard say={say} />
        </>
      )}

      {tab === "controls" && (
        <>
          <Head title="Workspace controls" />
          <HoldsCard holds={holds} setHolds={setHolds} canManage={canHold} say={say} />
        </>
      )}

      <EmailCodeDialog
        api={signInCodes()}
        open={needsCode !== null}
        done={() => {
          const retry = needsCode;
          setNeedsCode(null);
          retry?.().catch(() => {}); // already said
        }}
        cancel={() => {
          setNeedsCode(null);
          // Turning on 2FA was not saved (the API asked for a code first), so the switch goes back to what is saved.
          setS((x) => ({ ...x, emailCode: saved.emailCode }));
        }}
      />

      {!(dirty && blocked) ? (
        <SettingsBar changed={changedIn(LABELS, s, saved)} onSave={save} onDiscard={() => setS(saved)} />
      ) : (
        <div className="savebar" role="status">
          <span>{blocked}</span>
          <Button variant="ghost" type="button" onClick={() => setS(saved)}>
            Discard
          </Button>
          <Button type="submit" disabled>
            Save changes
          </Button>
        </div>
      )}
    </form>
  );
}
