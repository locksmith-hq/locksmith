// A user's own settings.
import { whenShown } from "./lazy";
import { GitHubMark, GoogleG } from "@locksmith/web-parts/brands";
import { Head, Icon, Switch, warn } from "./kit";
import { AppearanceToggle, type Appearance } from "@locksmith-hq/ui/appearance";
import { viewerRow } from "./Selector";
import { localZone, setTimeZonePref, useTimeZonePref } from "./time";
import { useState } from "react";
import * as seed from "./data";
import { send, signInCodes, write } from "./live";
import { EmailCodeDialog, SECOND_STEP, problemType } from "./EmailCode";
import { Card } from "@locksmith-hq/ui/card";
import { AvatarUpload } from "@locksmith-hq/ui/avatar-upload";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Input } from "@locksmith-hq/ui/input";
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { hostOf } from "./WorkspaceMenu";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { AuthenticatorRow } from "./Authenticator";
import { Dropdown, Option } from "../Dropdown";
import { signOut } from "./auth";

// Pages and dialogs whose code loads when they first show (./lazy.tsx). What the shell itself draws stays above.
const AccountActivity = whenShown(() => import("./AccountActivity").then((m) => m.AccountActivity));
const DeleteAccount = whenShown(() => import("./AccountDeletion").then((m) => m.DeleteAccount));
const DeletedWorkspaces = whenShown(() => import("./AccountDeletion").then((m) => m.DeletedWorkspaces));
const Devices = whenShown(() => import("./Devices").then((m) => m.Devices));
const MyApiKeys = whenShown(() => import("./ApiKeys").then((m) => m.MyApiKeys));

/** The provider a user signed in with, with its mark. */
const LOGIN_ICON: Record<string, React.ReactNode> = {
  google: <GoogleG />,
  github: <GitHubMark />,
  password: <Icon name="key" />,
};

export function Account({
  appearance,
  setAppearance,
  say,
}: {
  appearance: Appearance;
  setAppearance: (a: Appearance) => void;
  say: (note: string) => void;
}) {
  const me = viewerRow();
  const zonePref = useTimeZonePref();
  const [name, setName] = useState(me.name);
  const [saved, setSaved] = useState(me.name);
  const [saving, setSaving] = useState(false);
  const [avatar, setAvatar] = useState(me.avatar);
  const [uploading, setUploading] = useState(false);
  const [problem, setProblem] = useState<string>();
  const login = seed.account.login;
  const [askCode, setAskCode] = useState(seed.account.askEverySignIn ?? false);
  const [savingCode, setSavingCode] = useState(false);
  const [codeRetry, setCodeRetry] = useState<null | (() => void)>(null);
  // Turning it on or off needs this sign-in proven by a code first: the dialog asks, then the change runs again.
  const setAskEverySignIn = (on: boolean) => {
    setSavingCode(true);
    send((r) => r.setAskEverySignIn(on)).then(
      () => {
        setSavingCode(false);
        setAskCode(on);
        seed.account.askEverySignIn = on;
        say(on ? "2FA is on: each sign-in asks for a code" : "2FA is off");
      },
      (e: unknown) => {
        setSavingCode(false);
        if (problemType(e) === SECOND_STEP) return setCodeRetry(() => () => setAskEverySignIn(on));
        warn(e instanceof Error ? e.message : String(e));
      },
    );
  };
  const saveName = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const next = name.trim();
    if (!next || next === saved) return;
    setSaving(true);
    write(
      (r) => r.setDisplayName(next),
      () => {
        setSaving(false);
        setSaved(next);
        setName(next);
        me.name = next;
        seed.account.displayName = next;
        say("Name saved");
      },
      (m) => {
        setSaving(false);
        warn(m);
      },
    );
  };
  const putAvatar = (next: string | null) => {
    setUploading(true);
    write(
      (r) => r.setMyAvatar(next),
      () => {
        setUploading(false);
        setProblem(undefined);
        setAvatar(next ?? undefined);
        me.avatar = next ?? undefined;
        say(next ? "Picture updated" : "Picture removed");
      },
      (m) => {
        setUploading(false);
        setProblem(m);
      },
    );
  };
  return (
    <section>
      <Head title="User settings" />
      <Card variant="panel" className="panel form mb-4">
        <h2>Picture</h2>
        <p className="text-muted-foreground">Shown in the sidebar and to the other users of your workspaces.</p>
        <div style={{ marginTop: 12 }}>
          <AvatarUpload
            name={name || me.email}
            src={avatar}
            busy={uploading}
            error={problem}
            onChange={(url) => putAvatar(url)}
            onRemove={() => putAvatar(null)}
          />
        </div>
      </Card>
      <Card variant="panel" className="panel form mb-4">
        <form className="contents" onSubmit={saveName}>
          <h2>Profile</h2>
          <div className="add grid grid-cols-[minmax(0,1fr)_auto] items-end gap-4 max-[640px]:grid-cols-1">
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
              <span>
                Name
                <RequiredMark />
              </span>
              <Input
                aria-required
                name="name"
                value={name}
                maxLength={100}
                autoComplete="name"
                onChange={(e) => setName(e.target.value)}
              />
            </Label>
            <Button variant="outline" type="submit" disabled={saving || !name.trim() || name.trim() === saved}>
              {saving ? <Spinner /> : null}
              Save
            </Button>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-4 max-[640px]:grid-cols-1">
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
              Email
              <Input value={me.email} disabled />
            </Label>
            <div className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
              Signed in with
              <span
                className="flex h-9 items-center gap-2 rounded-md border border-border px-3 font-normal [&_svg]:size-4"
                data-testid="login-provider"
              >
                {login.name ? (
                  <>
                    {LOGIN_ICON[login.kind] ?? <Icon name="shield" />}
                    {login.name}
                  </>
                ) : (
                  <span className="text-muted-foreground">Not reported by this server</span>
                )}
              </span>
              {seed.account.issuer && (
                <span className="text-[13px] font-normal text-muted-foreground">
                  Through {hostOf(seed.account.issuer)}.
                </span>
              )}
            </div>
          </div>
        </form>
      </Card>
      <Card variant="panel" className="panel form mb-4" role="region" aria-labelledby="account-security">
        <h2 id="account-security">Authentication</h2>
        <p className="text-muted-foreground">How you prove it's you when you sign in, in every workspace.</p>
        <div style={{ marginTop: 16 }}>
          <SettingRow
            title="Sign-in methods"
            about="Every way you have signed in with your verified email opens this same account. We email you when a new one is added."
          >
            <ul className="flex flex-col gap-1.5" data-testid="sign-in-methods">
              {(seed.account.signInMethods ?? []).map((m, i) => (
                <li key={i} className="flex items-center gap-2 text-[13px] [&_svg]:size-4">
                  {LOGIN_ICON[m.kind] ?? <Icon name="shield" />}
                  <span>{m.name}</span>
                  {m.current && (
                    <span
                      className="size-[7px] shrink-0 rounded-full bg-(--live)"
                      role="img"
                      aria-label="This sign-in"
                      title="This sign-in"
                    />
                  )}
                </li>
              ))}
            </ul>
          </SettingRow>
          <SettingRow
            title="Two-factor authentication (2FA)"
            about="After you sign in, enter a 6-digit code from your authenticator app, or sent to your email if you have none. A workspace can also require it for everyone."
          >
            <Switch
              label="Use two-factor authentication"
              checked={askCode}
              disabled={savingCode}
              onChange={(on) => setAskEverySignIn(on)}
            />
          </SettingRow>
          <AuthenticatorRow
            say={say}
            asks={(on) => {
              setAskCode(on);
              seed.account.askEverySignIn = on;
            }}
          />
        </div>
      </Card>
      <Devices say={say} />
      <MyApiKeys say={say} />
      <AccountActivity />
      <DeletedWorkspaces />
      <EmailCodeDialog
        api={signInCodes()}
        open={codeRetry !== null}
        done={() => {
          const retry = codeRetry;
          setCodeRetry(null);
          retry?.();
        }}
        cancel={() => setCodeRetry(null)}
      />
      <Card variant="panel" className="panel form mb-4">
        <h2>Appearance</h2>
        <p className="text-muted-foreground">System follows your computer's light or dark setting.</p>
        <div style={{ maxWidth: 280, marginTop: 12 }}>
          <AppearanceToggle labels value={appearance} onValueChange={setAppearance} />
        </div>
      </Card>
      <Card variant="panel" className="panel form mb-4">
        <h2>Time zone</h2>
        <p className="text-muted-foreground">
          Times in the console show in this zone. Hover a time to see it in UTC. Kept in this browser.
        </p>
        <div style={{ maxWidth: 280, marginTop: 12 }}>
          <Dropdown
            aria-label="Time zone"
            value={zonePref}
            onChange={(v) => setTimeZonePref(v === "utc" ? "utc" : "local")}
          >
            <Option value="local">Browser time ({localZone()})</Option>
            <Option value="utc">UTC</Option>
          </Dropdown>
        </div>
      </Card>
      <Card variant="panel" className="panel block">
        <h2>Sign out</h2>
        <p className="text-muted-foreground">Ends this browser's session. Agents and their grants are not affected.</p>
        <Button variant="outline" type="button" style={{ marginTop: 12 }} onClick={signOut}>
          Sign out
        </Button>
      </Card>
      <DeleteAccount say={say} />
    </section>
  );
}
