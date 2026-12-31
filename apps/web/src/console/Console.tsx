import { DocsLink } from "./docs";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import {
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuAction,
  SidebarMenuFlyout,
  SidebarMenuFlyoutButton,
  SidebarMenuFlyoutContent,
  SidebarMenuFlyoutItem,
  SidebarMenuFlyoutTrigger,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  SidebarProvider,
  SidebarTrigger,
} from "@locksmith-hq/ui/sidebar";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import { Badge } from "@locksmith-hq/ui/badge";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { EnvironmentSwitcher } from "@locksmith-hq/ui/environment-switcher";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { RoleCompare } from "@locksmith-hq/ui/role-compare";
import { Card } from "@locksmith-hq/ui/card";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Input } from "@locksmith-hq/ui/input";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { SecretUsages } from "./secret-usages";
import { McpAttention } from "./mcp-attention";
import { Dropdown, Option } from "../Dropdown";
import { localZone, setTimeZonePref, useTimeZonePref } from "./time";
import { usePaging } from "./pages/kms-parts";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Fragment, useCallback, useContext, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { ArrowRight, Bell, ChevronRight, KeyRound, Menu as MenuIcon, Search, Trash2 } from "lucide-react";
import { KindIcon } from "@locksmith-hq/ui/kind-icon";
import { SYNC_CATALOG } from "@locksmith/integrations";
import type { InviteAccess } from "./InviteUsers";
import { sampleProviders } from "./sampleProviders";
import { cn } from "cn";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { orgNoun, selfHosted } from "./runtimeSettings";
import { toast } from "sonner";
import { Toaster } from "@locksmith-hq/ui/sonner";
import { Stepper } from "@locksmith-hq/ui/stepper";
import { memberTrackOf, Onboarding, ownWork, useMemberSteps, useOnboardingSteps } from "./Onboarding";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { decodePart, pageKey, part, projectRoute } from "./page-key";
import { AddCloudRole, CloudRoleSetup, useCloudRoles } from "./CloudRole";
import { AddDatabase } from "./Database";
import { DatabaseOfSecret } from "./DatabaseTest";
import { AddSshServer } from "./SshServer";
import { useBindings } from "./pages/bindings-data";
import { Dashboard } from "./Dashboard";
import {
  current,
  menuOf,
  movedProjectPage,
  movedSetting,
  navModel,
  pageRedirect,
  scopeHref,
  topIsCurrent,
} from "./nav";
import { ScopeContext, useScope, type Scope } from "./scope";
import { SecretValueField, takeSecretValue } from "./SecretValueField";
import {
  DetailTrail,
  Head,
  Icon,
  agentLogoOf,
  Logo,
  Switch,
  UnderTabs,
  warn,
  type Trail,
  type PageSecrets,
  ScopeNote,
  sentForApproval,
} from "./kit";
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { Pill } from "@locksmith-hq/ui/pill";
import * as seed from "./data";
import { signOut } from "./auth";
import {
  agentIdOf,
  failure,
  isLive,
  learnNew,
  onLearned,
  ownAccessChanged,
  pollingAllowed,
  projectNameOf,
  refName,
  remote,
  send,
  signInCodes,
  stepUpCodes,
  startWorkspace,
  switchOrg,
  warmSeal,
  write,
  waitsForApproval,
} from "./live";
import { changed, liveOffered, onLive, useLive } from "./live-updates";
import { LiveNotice } from "./LiveNotice";
import { EmailCodeDialog, problemType, SECOND_STEP } from "./EmailCode";
import { changeRole, roleName, useMemberRoles } from "./memberRoles";
import { can, opensByGrantOnly, opensPaid, type PermissionKey } from "./permissions";
import { paid, type AccessPick, type HeldRole, type RoleChoice } from "./paid";
import { agentStopper, shownHolds } from "./holds";
import { UpdateNotice } from "./UpdateNotice";
import { PlanAndBilling } from "./PlanAndBilling";
import { StepUpDialog } from "./stepUp";
import { PageSearch } from "./PageSearch";
import { searchEntries } from "./page-search";
import { Activity, ActivityLog, WorkspaceActivity } from "./Activity";
import type { GrantsDb } from "./Grants";
import { keepGiven } from "./grants-given";
import { ShareSheet, Sharing } from "./Sharing";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { PaidAction } from "./PaidAction";
import { PictureTile, WorkspaceIcon } from "./WorkspaceIcon";
import { GitHubMark, GoogleG } from "./SignIn";
import { AvatarUpload, PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { AppearanceToggle, type Appearance, useAppearance } from "@locksmith-hq/ui/appearance";
import { UserPage, userHref, userRouteEmail } from "./UserPage";
import { KIND as SESSION_KIND, Sessions, sessionEnd, inProjectScope, personOf } from "./Sessions";
import { AGENT_TYPE, AgentName, agentTitle } from "./agentName";
import { AgentLogo, agentLabel } from "@locksmith-hq/ui/agent-logo";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import {
  AgentBlockButton,
  BlockedNotice,
  blockOf,
  blockedUntil,
  endOf,
  useAgentBlock,
  type Block,
  type BlockEnd,
} from "./AgentBlock";
import { KebabButton } from "@locksmith-hq/ui/kebab-button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import type { AgentProfile, WorkspaceHold } from "@locksmith/control-plane-client";
import { liveReady, pageFor, withoutSampleOnly } from "./pages";
import { ConnectionMark } from "./pages/integrations";
import { useSecrets } from "./pages/gateway-data";
import { useNotices } from "./pages/platform-store";
import { AnnouncementMenu } from "./Announcements";
import {
  GateBadge,
  Locked,
  PlanContext,
  gateOf,
  lacks,
  planOf as limitsOf,
  livePlan,
  useLocked,
  offersUpgrade,
  type PlanId,
} from "./plans";
import { PRODUCT_ICON } from "./pages/platformNotify";
import { loadWhenIdle, whenShown } from "./lazy";
import "./settings.css";
import { NOW, When, ago, days } from "./kit";
import { AuthenticatorRow } from "./Authenticator";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { type Agent, type Secret, type Session } from "./data";

// Pages and dialogs whose code loads when they first show (./lazy.tsx). What the shell itself draws stays above.
const AccountActivity = whenShown(() => import("./AccountActivity").then((m) => m.AccountActivity));
const DeleteAccount = whenShown(() => import("./AccountDeletion").then((m) => m.DeleteAccount));
const DeletedWorkspaces = whenShown(() => import("./AccountDeletion").then((m) => m.DeletedWorkspaces));
const Devices = whenShown(() => import("./Devices").then((m) => m.Devices));
const ImportSecrets = whenShown(() => import("./ImportSecrets").then((m) => m.ImportSecrets), null);
const AddConnection = whenShown(() => import("./AddConnection").then((m) => m.AddConnection), null);
const InviteUsers = whenShown(() => import("./InviteUsers").then((m) => m.InviteUsers), null);
const GroupPage = whenShown(() => import("./GroupPage").then((m) => m.GroupPage));
const ProjectEnvironments = whenShown(() => import("./ProjectEnvironments").then((m) => m.ProjectEnvironments));
const ProjectProductionAccess = whenShown(() => import("./ProjectEnvironments").then((m) => m.ProjectProductionAccess));
const ProjectOverview = whenShown(() => import("./ProjectOverview").then((m) => m.ProjectOverview));
const CompareEnvironments = whenShown(() => import("./CompareEnvironments").then((m) => m.CompareEnvironments));
const ServiceAccounts = whenShown(() => import("./ServiceAccounts").then((m) => m.ServiceAccounts));
const Environments = whenShown(() => import("./Environments").then((m) => m.Environments));
const Settings = whenShown(() => import("./Settings").then((m) => m.Settings));
const MyApiKeys = whenShown(() => import("./ApiKeys").then((m) => m.MyApiKeys));
const WorkspaceApiKeys = whenShown(() => import("./ApiKeys").then((m) => m.WorkspaceApiKeys));
const ExportRequest = whenShown(() => import("./ExportRequest").then((m) => m.ExportRequest));
const WorkspaceLink = whenShown(() => import("./WorkspaceLink").then((m) => m.WorkspaceLink));
const Diagnostics = whenShown(() => import("./Diagnostics").then((m) => m.Diagnostics));
const AgentKey = whenShown(() => import("./NewAgent").then((m) => m.AgentKey));
const NewAgent = whenShown(() => import("./NewAgent").then((m) => m.NewAgent));
const AgentPlatforms = whenShown(() => import("./AgentPlatforms").then((m) => m.AgentPlatforms));
const GatewaySettings = whenShown(() => import("./GatewaySettings").then((m) => m.GatewaySettings));
const Upgrade = whenShown(() => import("./Upgrade").then((m) => m.Upgrade));
const SessionPage = whenShown(() => import("./SessionPage").then((m) => m.SessionPage));
const AgentLimits = whenShown(() => import("./AgentLimits").then((m) => m.AgentLimits), null);
const Approvals = whenShown(() => import("./Approvals").then((m) => m.Approvals));
const AccessRequests = whenShown(() => import("./AccessRequests").then((m) => m.AccessRequests));
const AgentMcpAccessSection = whenShown(() => import("./pages/mcp-access").then((m) => m.AgentMcpAccessSection), null);
const LiveIntegrations = whenShown(() => import("./pages/integrations").then((m) => m.LiveIntegrations));
const GiveAccess = whenShown(() => import("./Grants").then((m) => m.GiveAccess), null);
const Grants = whenShown(() => import("./Grants").then((m) => m.Grants));

const plural = (n: number, w: string) => `${n} ${n === 1 ? w : `${w}s`}`;
const until = (ts: number | null) =>
  ts === null
    ? "no expiry"
    : ts - NOW < 86400
      ? `expires in ${Math.ceil((ts - NOW) / 3600)}h`
      : `expires in ${days(Math.ceil((ts - NOW) / 86400))}`;

function useRoute() {
  const read = () => location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const [r, setR] = useState(read);
  useEffect(() => {
    const f = () => setR(read());
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return r;
}

const Chevrons = () => (
  <svg
    className="size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round] sel"
    viewBox="0 0 16 16"
    aria-hidden="true"
  >
    <path d="M5 6.5l3-3 3 3M5 9.5l3 3 3-3" />
  </svg>
);
const Check = () => (
  <svg
    className="size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round] tick"
    viewBox="0 0 16 16"
    aria-hidden="true"
  >
    <path d="M3.5 8.5l3 3 6-7" />
  </svg>
);
// How a notification's level reads in the bell menu: the tint of its icon and, when it needs someone, a word.
const LEVEL = {
  urgent: {
    tile: "bg-(--destructive-weak) text-(--destructive-text)",
    word: "Urgent",
    tone: "text-(--destructive-text)",
  },
  action: {
    tile: "bg-(--warning-weak) text-(--warning-text)",
    word: "Needs action",
    tone: "text-(--warning-text)",
  },
  info: { tile: "bg-muted text-muted-foreground", word: "", tone: "" },
} as const;

/** The bell in the top bar: the newest notifications at a glance. The full text is one click away, in the center. */
function HoldNotice({ holds }: { holds: WorkspaceHold[] }) {
  const shown = shownHolds(holds, paid.holdOwners);
  if (!shown.length) return null;
  return (
    <Alert className="mb-6 *:[svg]:text-(--warning-text)" role="status">
      <Icon name="alert" />
      <AlertDescription>
        {shown.map((h) => (
          <p key={h.key} className="m-0">
            {h.reason}
          </p>
        ))}
      </AlertDescription>
    </Alert>
  );
}

function NoticeMenu() {
  const [notices, setNotices] = useNotices();
  const [open, setOpen] = useState(false);
  const unread = notices.filter((n) => !n.read).length;
  const latest = [...notices].sort((a, b) => b.at - a.at).slice(0, 5);
  // Connected, the API records the read first; on sample data only the page changes.
  const read = (id?: string) =>
    write(
      (r) => r.readNotices(id),
      () => setNotices((ns) => ns.map((n) => (!id || n.id === id ? { ...n, read: true } : n))),
      () => undefined,
    );
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          size="icon-sm"
          className="relative"
          aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
          title="Notifications"
        >
          <Bell />
          {unread > 0 && <span className="bell-n">{unread}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-88 gap-0 p-0">
        <div className="flex items-center gap-2 px-4 pt-3 pb-2">
          <b className="text-(length:--font-size-lg)">Notifications</b>
          {unread > 0 && <Badge>{unread} new</Badge>}
          <Button variant="link" size="sm" className="ml-auto" disabled={!unread} onClick={() => read()}>
            Mark all read
          </Button>
        </div>
        {latest.length ? (
          <ul className="flex flex-col gap-0.5 px-2 pb-2">
            {latest.map((n) => {
              const level = LEVEL[n.level];
              return (
                <li key={n.id}>
                  <a
                    href={`#/notifications/${n.id}`}
                    className="flex items-center gap-3 rounded-md px-2 py-2 hover:bg-(--state-hover)"
                    onClick={() => {
                      read(n.id);
                      setOpen(false);
                    }}
                  >
                    <span className={`grid size-8 shrink-0 place-items-center rounded-md ${level.tile}`}>
                      <Icon name={PRODUCT_ICON[n.product] ?? "alert"} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className={`block truncate ${n.read ? "text-muted-foreground" : "font-semibold"}`}>
                        {n.title}
                      </span>
                      <span className="block truncate text-(length:--font-size-xs) text-muted-foreground">
                        {level.word && <span className={`font-semibold ${level.tone}`}>{level.word} · </span>}
                        {n.product} · {ago(n.at)}
                      </span>
                    </span>
                    {!n.read && (
                      <span className="size-2 shrink-0 rounded-full bg-brand">
                        <span className="sr-only">Unread</span>
                      </span>
                    )}
                  </a>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="px-4 py-8 text-center text-muted-foreground">You are all caught up.</p>
        )}
        <div className="border-t p-2">
          <Button asChild variant="outline" size="sm" className="w-full">
            <a href="#/notifications" onClick={() => setOpen(false)}>
              View all notifications
            </a>
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

/** A workspace-style selector: a kit Popover on a quiet button. The menu body is given a way to shut it. */
function Selector({
  className,
  title,
  summary,
  current,
  children,
}: {
  className?: string;
  title: string;
  /** The open page belongs to this menu (User settings to the user menu): it is marked like a sidebar link. */
  current?: boolean;
  summary: React.ReactNode;
  children: (shut: () => void) => React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className={className ? `ws ${className}` : "ws"}>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button variant="ghost" className="org" title={title} aria-current={current ? "page" : undefined}>
            {summary}
          </Button>
        </PopoverTrigger>
        <PopoverContent
          align="start"
          className="ws-menu"
          // Focus starts on the item that is picked (its check mark), not on the first row of the menu.
          onOpenAutoFocus={(e) => {
            const picked = (e.currentTarget as HTMLElement).querySelector<HTMLElement>("[aria-current]");
            if (!picked) return;
            e.preventDefault();
            picked.focus();
          }}
        >
          {children(() => setOpen(false))}
        </PopoverContent>
      </Popover>
    </div>
  );
}

/** The signed-in user: the first member, read when drawn, because signing in replaces the sample rows. */
/** The signed-in person's row; connected, before the members list holds them, a row from their sign-in. */
const viewerRow = (): seed.Member =>
  seed.viewer() ?? {
    name: seed.account.displayName || seed.account.email || "You",
    email: seed.account.email ?? "",
    role: "",
    team: "",
  };

/** The provider a user signed in with, with its mark. */
const LOGIN_ICON: Record<string, React.ReactNode> = {
  google: <GoogleG />,
  github: <GitHubMark />,
  password: <Icon name="key" />,
};

function Account({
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

/** "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_x" -> "cognito-idp.eu-west-1.amazonaws.com". */
const hostOf = (url: string) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

/** A product stops being "Planned" once its first page exists, either built in or in ./pages. */
const built = (p: seed.Product) => {
  if (p.href) return true;
  return !!seed.spaces[p.id]?.some(([t]) => {
    const key = `${p.id}/${t}`;
    return !!pageFor(key) && (!seed.live.on || liveReady(key));
  });
};
/** The wordmark: the product's own typeface in spaced capitals. */
const Word = () => <Wordmark size={18} />;

/** Loading state: the small mark, its dial turning one notch at a time while the bolts draw in and out (all CSS). */
/** Picks who the console is working for: one person, or an organization with members and teams. */
/**
 * Shown on the Create a workspace page (opened by its address) once the user has created as many as one user may
 * (decision WA-3, on any plan); the workspace menu just leaves out New workspace instead.
 */
function WorkspaceLimit({ cap }: { cap: number }) {
  return (
    <p className="text-muted-foreground">
      You have created {plural(cap, "workspace")}, the most one user can create. Workspaces you were invited to
      don&apos;t count. To create another, delete one you no longer use or hand it over to another owner.
    </p>
  );
}

function Workspace({ at, limit, current }: { at: number; limit: number | null; current?: boolean }) {
  const w = seed.workspaces[at]!;
  return (
    <Selector
      title="Switch workspace"
      current={current}
      summary={
        <>
          <WorkspaceIcon w={w} />
          <span>{w.name}</span>
          <Chevrons />
        </>
      }
    >
      {(shut) => (
        <>
          {seed.workspaces.map((x, i) => (
            <Button
              variant="ghost"
              key={x.name}
              type="button"
              aria-current={i === at || undefined}
              onClick={() => {
                // On sample data each workspace is its own account: switching asks to sign in to it. A real
                // person's organizations share one sign-in, so the console just opens the other one.
                if (i !== at && !switchOrg(i)) location.hash = `#/switch/${i}`;
                shut();
              }}
            >
              <WorkspaceIcon w={x} />
              <span>
                {x.name}
                <small>{x.sub}</small>
              </span>
              {i === at && <Check />}
            </Button>
          ))}
          {/* At the limit the menu just leaves out New workspace: no note about it (owner, 2026-12-20). */}
          {limit === null && (
            <a href="#/welcome" onClick={shut}>
              <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                <Icon name="plus" />
              </span>
              New workspace
            </a>
          )}
        </>
      )}
    </Selector>
  );
}

/** Whether a reload would throw away what the user is doing: a dialog is open, or a field has the cursor. */
const writing = () =>
  !!document.querySelector('[role="dialog"], [role="alertdialog"]') ||
  !!document.activeElement?.matches("input, textarea, [contenteditable='true']");

interface Acl {
  viewer: (typeof seed.members)[number];
  /** An owner or admin, by their built-in role: only for what follows the role itself. Else ask `can`. */
  isAdmin: boolean;
  /** Whether the viewer (or the member the sample previews) holds a workspace permission. */
  can: (permission: PermissionKey) => boolean;
  pm: typeof seed.projectMembers;
  setPm: React.Dispatch<React.SetStateAction<typeof seed.projectMembers>>;
  roleIn: (projectId: string) => seed.ProjectRole | undefined;
  /** Sample data only: look at the console as another member to see what they would see. */
  preview: (memberIndex: number) => void;
}

interface Db {
  sessions: Session[];
  secrets: Secret[];
  agents: Agent[];
  paused: boolean;
  revoke: (ids: string[]) => void;
  block: (agent: string, d: BlockEnd) => void;
  unblock: (agent: string) => void;
  pause: () => void;
  resume: () => void;
  setSecrets: React.Dispatch<React.SetStateAction<Secret[]>>;
  setAgents: React.Dispatch<React.SetStateAction<Agent[]>>;
  say: (note: string) => void;
}

export function Console() {
  useEffect(loadWhenIdle, []);
  // A project page's address names its project by its public id or its name, encoded or not ("Web%20App").
  const address = useRoute();
  const route = useMemo(() => projectRoute(address, projectNameOf), [address]);
  const [appearance, setAppearance] = useAppearance();
  // Every page formats times in the zone the viewer chose: re-render the console when they switch it.
  useTimeZonePref();
  const [sessions, setSessions] = useState(seed.sessions);
  // One copy of secrets and grants for the whole console, shared with the Grants, Policies and Overview pages.
  const [secrets, setSecrets] = useSecrets();
  const [agents, setAgents] = useState(seed.agents);
  // Pages that read the shared list (Smith MCP's rule and check forms) see an agent created or removed here.
  useEffect(() => void seed.agents.splice(0, seed.agents.length, ...agents), [agents]);
  const [paused, setPaused] = useState(seed.agentPause.on);
  // The workspace's live holds: the notice under the top bar, the agents pill and Settings > Workspace controls read them.
  const [holds, setHolds] = useState(seed.holds.items);
  const heldAgents = (items: WorkspaceHold[]) => items.some((h) => h.stops.includes("agents"));
  const changeHolds = (items: WorkspaceHold[]) => {
    setHolds(items);
    setPaused(heldAgents(items));
  };
  // Resume lifts the agents stop of every admin hold (the pause, a freeze). A hold that is not the admins' (billing, a
  // licence) keeps agents stopped until its owner lifts it, so the pill names it and offers no Resume. An API that
  // names no hold (an older one, or sample data) is taken to be the admin's pause.
  const otherStop = paused ? agentStopper(holds) : undefined;
  // A short confirmation after an action ("Saved X"): a toast in the corner, never text in the top bar.
  const say = (note: string) => {
    if (note) toast.success(note);
  };
  const [at, setAt] = useState(startWorkspace);
  const ws = seed.workspaces[at]!;
  const live = sessions.filter((s) => s.state === "active");
  const page = route[0] ?? "home";
  // Folded sidebar: an icon-only rail. Remembered per browser; the page works the same if storage is blocked.
  const [brandHover, setBrandHover] = useState(false);
  // Phone: the sidebar is a sheet behind the menu button; opening a page closes it.
  const [menu, setMenu] = useState(false);
  // The open window of an item a paid build added to the user menu.
  const [userWindow, setUserWindow] = useState<string>();
  const UserWindow = paid.userMenu?.find((i) => i.id === userWindow)?.Window;
  const [folded, setFolded] = useState(() => {
    try {
      return localStorage.getItem("locksmith.console.folded") === "1";
    } catch {
      return false;
    }
  });
  const fold = () =>
    setFolded((f) => {
      try {
        localStorage.setItem("locksmith.console.folded", f ? "0" : "1");
      } catch {
        /* keep it for this page only */
      }
      return !f;
    });
  // shortcut: the console has no data to wait for, so every page change waits a fixed second to show the loading state (?load=5000 tries a slow one).
  const where = route.join("/");
  useEffect(() => setMenu(false), [where]);
  // For the phone layout (console.css), where a table's rows stack: each cell carries its column's heading.
  // shortcut: read from the rendered table, so every page's table gets it without changes; move it into the
  // kit's Table if another app needs the same.
  useEffect(() => {
    const main = document.querySelector("main");
    if (!main) return;
    const label = () => {
      for (const table of main.querySelectorAll("table")) {
        const heads = [...table.querySelectorAll("thead th")].map(
          // A heading that holds more than its name (a menu, a count) says its name itself.
          (th) => th.getAttribute("data-label") ?? th.textContent?.trim() ?? "",
        );
        for (const row of table.querySelectorAll("tbody tr"))
          [...row.children].forEach((cell, i) => {
            const text = i > 0 && row.children.length === heads.length ? heads[i] : "";
            if (text && cell.getAttribute("data-label") !== text) cell.setAttribute("data-label", text);
          });
      }
    };
    label();
    const seen = new MutationObserver(label);
    seen.observe(main, { childList: true, subtree: true });
    return () => seen.disconnect();
  }, []);
  const unread = useNotices()[0].filter((n) => !n.read).length;
  const HubPage = pageFor(`hub/${page}`);
  // One subscription per workspace. With a control plane the workspace on screen shows the plan the API reports
  // (`GET /v1/entitlements`); the others show Free until they are opened.
  const [planOf, setPlanOf] = useState<PlanId[]>(() =>
    seed.live.on ? seed.workspaces.map((_, i) => (i === at ? (livePlan.id ?? "Free") : "Free")) : ["Free", "Team"],
  );
  // A user creates at most a few workspaces on any plan (decision WA-3, `GET /v1/me`); invites never count. With no
  // limit (self-hosted, or a server that sets none) nothing stops a new one.
  const created = seed.account.workspaces;
  const wsLimit = created && created.max !== null && created.created >= created.max ? created.max : null;
  const gate = gateOf(route); // the feature this address needs, when it is not in every plan
  const Billing = paid.billing ?? PlanAndBilling; // the billing module replaces the open page when a build has it
  const [viewerAt, preview] = useState(0);
  const [pm, setPm] = useState(seed.projectMembers);
  const viewer = seed.members[viewerAt]!;
  const isAdmin = viewer.role === "Owner" || viewer.role === "Admin";
  const seesBilling = opensPaid("billing", viewer) ?? isAdmin;
  const [onbHeight, setOnbHeight] = useState(0);
  const allowed = (p: PermissionKey) => can(p, viewer);
  const everyProject = allowed("projects.all");
  const acl: Acl = {
    viewer,
    isAdmin,
    can: allowed,
    pm,
    setPm,
    preview,
    roleIn: (pid) => (everyProject ? "Admin" : pm[pid]?.[viewer.email]),
  };
  // A project the viewer cannot open is treated exactly like one that does not exist.
  const proj = page === "secrets" ? seed.projects.find((p) => p.id === route[1] && acl.roleIn(p.id)) : undefined;
  // A product is its own space with its own sidebar. Secrets needs a project first; planned products only have placeholders.
  const product =
    page === "access"
      ? "access"
      : proj
        ? "secrets"
        : page === "app" && seed.spaces[route[1] ?? ""]
          ? route[1]!
          : undefined;
  // The product's own front door (no project open yet): Projects and Secret sharing.
  const lobby = !product && (page === "secrets" || page === "sharing" || page === "sm");
  // The project scope (ScopeSwitch): one project the viewer can open, or "all". Projects belong to the workspace,
  // not to a product, so the scope sits in the header and every product reads it. Secret Management carries it in
  // the address; elsewhere it is remembered per workspace. Someone in exactly one project is simply in it.
  const visible = seed.projects.filter((p) => acl.roleIn(p.id));
  const only = visible.length === 1 && !everyProject ? visible[0]!.id : null;
  const scopeKey = `locksmith.console.scope.${ws.name}`;
  const [saved, setSaved] = useState(() => {
    try {
      return localStorage.getItem(scopeKey) ?? "all";
    } catch {
      return "all";
    }
  });
  // A project's own page lives under Projects: #/projects/<project>/<integrations|settings>, for its admins.
  const pageOf =
    page === "projects" && route[1] && route[1] !== "new"
      ? seed.projects.find((p) => p.id === route[1] && acl.roleIn(p.id) === "Admin")
      : undefined;
  const scope = only ?? proj?.id ?? pageOf?.id ?? (visible.some((p) => p.id === saved) ? saved : "all");
  // Opening a project (a link, a bookmark) makes it the remembered scope, as picking it in the switcher does.
  const opened = proj?.id ?? pageOf?.id;
  useEffect(() => {
    if (!opened || opened === saved) return;
    try {
      localStorage.setItem(scopeKey, opened);
    } catch {
      // private window: remembered for this page only
    }
    setSaved(opened);
  }, [opened]);
  // What the page is drawn for: a new page or a new project scope starts it afresh, so nothing of the old one shows. A
  // change of tab, the toggle of environments or a filter is not a new page (pageKey). A page that reads its own data
  // shows its own loading state; the shell adds no wait.
  const whole = `${pageKey(route)}@${scope}`;
  // Secret Management with one project in scope opens that project.
  useEffect(() => {
    if (page === "secrets" && !route[1] && scope !== "all") location.replace(`#/secrets/${part(scope)}`);
  }, [page, route[1], scope]);
  // Old addresses of a project's settings, environments and syncs open the project's page (see movedProjectPage).
  const movedTo = movedProjectPage(route);
  useEffect(() => {
    if (movedTo) location.replace(movedTo);
  }, [movedTo]);
  // Settings that moved onto the page they act on (see movedSetting): an old address opens the new place, and the card
  // it named is brought into view there.
  const [settingsFocus, setSettingsFocus] = useState<string>();
  useEffect(() => {
    const moved = movedSetting(route);
    if (!moved) return;
    setSettingsFocus(moved.focus);
    location.replace(moved.href);
  }, [page, route[1]]); // eslint-disable-line react-hooks/exhaustive-deps
  // Members and Settings of a project are for its admins only.
  // On a real workspace a project's menu leaves out its sample-only pages (History, Syncs).
  // A product's menu leaves out the pages that would only say they come in a later release.
  const spaces = seed.live.on
    ? {
        ...Object.fromEntries(
          Object.entries(seed.spaces).map(([id, tabs]) => [
            id,
            tabs.filter(([t]) => !pageFor(`${id}/${t}`) || liveReady(`${id}/${t}`)),
          ]),
        ),
        secrets: withoutSampleOnly("secrets", seed.spaces.secrets ?? []).filter(
          // Someone given single secrets sees part of the project: every other environment would look incomplete.
          ([t]) => t !== "compare" || !opensByGrantOnly(scope),
        ),
        access: seed.spaces.access ?? [],
      }
    : seed.spaces;
  const items = (product ? spaces[product]! : []).filter(
    ([t]) =>
      !proj ||
      !["members", "production", "machines", "environments", "settings"].includes(t) ||
      acl.roleIn(proj.id) === "Admin",
  );
  const tab = (product === "access" ? route[1] : route[2]) ?? items[0]?.[0] ?? "";
  // One sidebar for the whole console (change u1-console-navigation): products with their pages, a page's sections as tabs.
  const nav = navModel({
    spaces,
    products: seed.products.map((p) => ({ ...p, planned: !built(p) })),
    // The all-projects pages (Secrets, Overview, Activity, Secret sharing) show their own menu whatever the scope.
    project: scope === "all" || lobby ? undefined : scope,
    projectAdmin: scope !== "all" && acl.roleIn(scope) === "Admin",
    managesProjects: visible.some((p) => acl.roleIn(p.id) === "Admin"),
    can: acl.can,
    opensPaid: (key) => opensPaid(key, viewer),
    // A self-hosted install has no bill: its billing page is the licence page, when the build has one.
    billing: seesBilling && (!selfHosted() || !!paid.billing),
    selfHosted: selfHosted(),
    mcpRequests: "mcp/requests" in paid.pages,
    menu: paid.menu,
    hasPage: (key) => key in paid.pages,
  });
  const here = current(nav, route);
  // The sidebar menu that is unfolded: the open page's, until its chevron folds it or another one's opens. Going to
  // another product unfolds that one.
  const [unfolded, setUnfolded] = useState({
    at: here?.product?.id,
    open: here?.product?.id,
  });
  if (unfolded.at !== here?.product?.id) setUnfolded({ at: here?.product?.id, open: here?.product?.id });
  const openMenu = (id: string | undefined) => setUnfolded((m) => ({ ...m, open: id }));
  // A page no project scopes, so the project switcher would change nothing there: Administration, Projects (but a project's
  // own page), Integrations, the gateway's Policies, and the products that do not read the scope (Certificates, Access
  // Broker, Security), and creating or switching a workspace.
  const workspaceWide =
    here?.product?.id === "workspace" ||
    ["integrations", "projects"].includes(here?.page.id ?? "") ||
    (here?.product?.id === "access" && here.page.id === "settings") ||
    ["certs", "broker", "scan"].includes(here?.product?.id ?? "") ||
    ["welcome", "switch"].includes(route[0] ?? "");
  // A page's own address (#/secrets/<project>/lifecycle) opens its first tab.
  const toTab = pageRedirect(nav, route);
  useEffect(() => {
    if (toTab) location.replace(toTab);
  }, [toTab]);
  // The project the pages that are not addressed by project (Home, Sessions, Grants, Activity) show, if not all.
  const inScope = scope === "all" ? undefined : scope;
  // Picking a scope keeps the open page (and its tab, where the new scope has it); see scopeHref.
  const pickScope = (s: string) => {
    try {
      localStorage.setItem(scopeKey, s);
    } catch {
      // private window: the choice lasts for this page only
    }
    setSaved(s);
    const to = scopeHref(route, s, {
      admin: s !== "all" && acl.roleIn(s) === "Admin",
      tabs: (spaces.secrets ?? [])
        .map(([t]) => t)
        .filter((t) => acl.roleIn(s) === "Admin" || !["members", "production", "machines"].includes(t)),
    });
    if (to && to !== location.hash) location.hash = to;
  };
  const scoped: Scope = { scope, project: inScope, pick: pickScope };
  const tabs = here && "sections" in here.page && here.page.sections.length > 1 ? here.page.sections : [];
  // A detail page open under the page (one server, one key...): its trail from <Crumbs>. The top bar's breadcrumb gets
  // a layer per step and the page's tabs give way to the detail's own, so a page never shows tabs under tabs.
  const [trail, setTrail] = useState<Trail | null>(null);
  const detail = trail && trail.length > 0 ? trail : null;
  // On a phone the tabs scroll sideways; keep the open one in view.
  useEffect(() => {
    document
      .querySelector('.page-tabs [data-slot="tabs-trigger"][data-state="active"]')
      ?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [where]);
  // User Management's rows (users and open invites) once the page has changed them, so the sidebar count follows.
  const [memberCount, setMemberCount] = useState<number>();
  const countOf = (product: string, pg: string) =>
    product === "access" && pg === "sessions"
      ? live.filter((x) => inProjectScope(x, inScope)).length
      : product === "secrets" && pg === "secrets"
        ? seed
            .counted(secrets)
            .filter((x) => (scope === "all" ? visible.some((p) => p.id === x.project) : x.project === scope)).length
        : product === "workspace" && pg === "members"
          ? (memberCount ?? seed.members.length)
          : undefined;
  const count = (n?: number) =>
    n !== undefined && <span className="count ml-auto text-xs font-medium text-muted-foreground">{n}</span>;

  // The page's copy marks the sessions ended; connected, the API revokes their tokens first and the rows still live
  // are read back (with "End all" it ends every live session, also ones reported since the page loaded).
  const ended = (ids: string[]) => (s: Session) =>
    ids.includes(s.id) ? { ...s, state: "revoked" as const, endedAt: NOW } : s;
  const revoke = (ids: string[]) => {
    const open = sessions.filter(seed.isOpen);
    const all = open.length > 0 && open.every((s) => ids.includes(s.id));
    write(
      (r) => r.revokeSessions(ids, all),
      (now) => {
        setSessions((ss) => {
          const marked = ss.map(ended(ids));
          if (!now) return marked;
          const fresh = new Set(now.map((s) => s.id));
          // Keep the ended rows shown under "Recently ended", replace the live ones with what the API lists.
          return [...now, ...marked.filter((s) => !seed.isOpen(s) && !fresh.has(s.id))];
        });
        say(`Ended ${plural(ids.length, "session")}. Their tokens are refused within 10 seconds.`);
      },
      warn,
    );
  };
  // A block lives on the agent (its profile when connected) and holds its live sessions; the agent keeps its sign-in
  // and connection, and the gateway refuses each call it makes until the block ends.
  const holdSessions = (of: (agent: string) => boolean, held: boolean) =>
    setSessions((ss) =>
      ss.map((s) => {
        if (!seed.isOpen(s) || !of(s.agent)) return s;
        return {
          ...s,
          state: held ? "blocked" : s.lastSeen + seed.LIVE_SECS > NOW ? "active" : "ended",
        };
      }),
    );
  const holdMemberSessions = (email: string, held: boolean) =>
    holdSessions((name) => agents.find((a) => a.name === name)?.profile?.person?.email === email, held);
  const setBlock = (name: string, b: Block) =>
    setAgents((as) =>
      as.map((a) =>
        a.name !== name ? a : a.profile ? { ...a, profile: { ...a.profile, block: b ?? null } } : { ...a, block: b },
      ),
    );
  const block = (name: string, d: BlockEnd) =>
    write(
      (r) => r.blockAgent(name, d),
      (answer) => {
        const b = { until: answer ? answer.until : endOf(d) };
        setBlock(name, b);
        holdSessions((agent) => agent === name, true);
        say(`Blocked ${agentLabel(name).name} ${blockedUntil(b)}. Locksmith refuses it within 10 seconds.`);
      },
      warn,
    );
  const unblock = (name: string) =>
    write(
      (r) => r.unblockAgent(name),
      () => {
        setBlock(name, null);
        holdSessions((agent) => agent === name, false);
        say(`Unblocked ${agentLabel(name).name}`);
      },
      warn,
    );
  const pause = () =>
    write(
      (r) => r.pauseAgents(true),
      (now) => {
        setSessions((ss) => ss.map(ended(live.map((s) => s.id))));
        if (now) setHolds(now.holds);
        setPaused(true);
        say("Agents paused. Every agent is refused within 10 seconds.");
      },
      warn,
    );
  // The pill follows what the server says after the resume, never the click: another hold can still stop agents.
  const resume = () =>
    write(
      (r) => r.pauseAgents(false),
      (now) => {
        if (!now) {
          setPaused(false);
          return say("Agents resumed");
        }
        setHolds(now.holds);
        setPaused(now.paused);
        if (!now.paused) return say("Agents resumed");
        const by = now.holds.find((h) => h.stops.includes("agents"));
        warn(by ? `Agents are still paused: ${by.reason}` : "Agents are still stopped.");
      },
      (message) => {
        // pauseAgents read the holds again on a refusal, so a hold that blocks Resume shows up.
        setHolds([...seed.holds.items]);
        warn(message);
      },
    );
  // Connected, the Sessions page reads the live sessions again when the server says they changed. Where the server has no
  // live updates it reads every 15 seconds while it is open, visible and in use (pollingAllowed), so a tab left open does
  // not keep the database awake.
  const onSessions = seed.live.on && product === "access" && tab === "sessions";
  const readSessions = () =>
    write(
      (r) => r.sessions(),
      (now) =>
        now &&
        setSessions((ss) => {
          const fresh = new Set(now.map((s) => s.id));
          return [...now, ...ss.filter((s) => !seed.isOpen(s) && !fresh.has(s.id))];
        }),
      () => {}, // a missed refresh keeps what is shown; the next one tries again
    );
  useLive("sessions", readSessions, onSessions);
  useEffect(() => {
    if (!onSessions) return;
    const t = setInterval(() => pollingAllowed() && changed("sessions"), 15_000);
    return () => clearInterval(t);
  }, [onSessions]);
  // A session that ends because its agent went quiet for 15 minutes changes nothing on the server, so no message says so: read again once
  // the next one is due to end. The browser's clock may be ahead, so not sooner than in 15 seconds.
  const nextEnd = onSessions
    ? Math.min(...sessions.filter(seed.isOpen).map((s) => s.lastSeen + seed.LIVE_SECS))
    : Infinity;
  useEffect(() => {
    if (nextEnd === Infinity) return;
    const wait = Math.max(nextEnd * 1000 - Date.now() + 2_000, 15_000);
    const t = setTimeout(() => changed("sessions"), Math.min(wait, 2 ** 31 - 1));
    return () => clearTimeout(t);
  }, [nextEnd, sessions]);
  // Connected, the holds are read again when the viewer opens another page or comes back to the tab (at most every 10
  // seconds), and when the server says they changed, so a hold placed while the console was open (billing, a quarantine,
  // another admin) shows its notice, and a lifted one stops showing, without a reload.
  const holdsReadAt = useRef(Date.now());
  const readHolds = () => {
    holdsReadAt.current = Date.now();
    write(
      (r) => r.holds(),
      // Only an answer from the API replaces the holds: without one, a paused workspace stays shown as paused.
      (now) => now && changeHolds(now),
      () => {}, // a failed read keeps what is shown; the next page or focus tries again
    );
  };
  useLive("holds", readHolds, seed.live.on);
  useEffect(() => {
    if (!seed.live.on) return;
    const reread = () => {
      if (document.visibilityState === "hidden" || Date.now() - holdsReadAt.current < 10_000) return;
      readHolds();
    };
    reread();
    window.addEventListener("focus", reread);
    return () => window.removeEventListener("focus", reread);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- changeHolds only sets state
  }, [address]);
  // What a connected app, another user or another tab made shows without a reload: read on opening a page and on coming
  // back to the tab, at most every 5 seconds, and when the server says something changed. A look that comes too soon
  // waits for its turn instead of being dropped. No timer reads it again: a page left open does not poll.
  // The viewer's own access is looked at with it. When it changed, or they left the workspace, the console opens again
  // with what they may see now: at once, or by a button when that would throw away something they are writing.
  const learnedAt = useRef(0);
  const toldOfAccess = useRef(false);
  useEffect(
    () =>
      onLearned((found) => {
        setAgents((as) => [...as, ...found.agents.filter((n) => !as.some((a) => a.name === n.name))]);
        setPm((now) => ({ ...now, ...found.projectMembers }));
      }),
    [],
  );
  useEffect(() => {
    if (!seed.live.on) return;
    let later: ReturnType<typeof setTimeout> | undefined;
    const learn = (opened = false) => {
      clearTimeout(later);
      if (document.visibilityState === "hidden") return;
      const wait = learnedAt.current + 5_000 - Date.now();
      if (wait > 0) {
        later = setTimeout(() => learn(opened), wait);
        return;
      }
      learnedAt.current = Date.now();
      learnNew().catch(() => {}); // a failed read keeps what is shown; the next look tries again
      // The server says when access changed, so opening a page asks only where it cannot.
      if (opened && liveOffered()) return;
      ownAccessChanged().then(
        (changed) => {
          if (!changed || toldOfAccess.current) return;
          if (!writing()) return location.reload();
          toldOfAccess.current = true;
          toast("Your access in this workspace changed", {
            description: "Reload to see what you can open now.",
            duration: Infinity,
            action: { label: "Reload", onClick: () => location.reload() },
          });
        },
        () => {},
      );
    };
    learn(true);
    const look = () => learn();
    const unhear = onLive("access", look);
    window.addEventListener("focus", look);
    return () => {
      unhear();
      clearTimeout(later);
      window.removeEventListener("focus", look);
    };
  }, [address]);
  const db: Db = {
    sessions,
    secrets,
    agents,
    paused,
    revoke,
    block,
    unblock,
    pause,
    resume,
    setSecrets,
    setAgents,
    say,
  };

  // The sidebar's content: drawn in the sidebar, and on a phone in the menu sheet the top bar's menu button opens.
  const sideInner = (
    <>
      <a
        className="brand flex h-7 items-center gap-2.5 px-1.5 text-[15px] font-bold tracking-[-0.01em]"
        href="#/home"
        aria-label="Locksmith home"
        onMouseEnter={() => setBrandHover(true)}
        onMouseLeave={() => setBrandHover(false)}
      >
        <Logo size={36} open={brandHover} />
        <Word />
      </a>
      <nav className="nav flex flex-col gap-0.5" aria-label="Console">
        <SidebarMenu>
          {nav.top.map((t) => (
            <SidebarMenuItem key={t.id}>
              {/* Folded, the label comes back as a tooltip on hover and keyboard focus. */}
              <SidebarMenuButton asChild tooltip={t.label}>
                <a href={t.href} aria-current={topIsCurrent(nav, here, t) ? "page" : undefined}>
                  <Icon name={t.icon} />
                  <span className="min-w-0 flex-1 truncate">{t.label}</span>
                  {count(t.id === "notifications" ? unread || undefined : undefined)}
                </a>
              </SidebarMenuButton>
            </SidebarMenuItem>
          ))}
          {(
            [
              // Administration is live, so it sits with the products under its own heading; Coming holds only what is not built yet.
              ["Products", nav.products],
              ["Workspace", [nav.workspace]],
              // A self-hosted install shows what it has, not what the hosted product plans.
              ["Coming", selfHosted() ? [] : nav.planned],
            ] as const
          ).map(([group, list]) => (
            <Fragment key={group}>
              {list.length > 0 && (
                // Folded, a heading becomes a thin divider between its groups.
                <SidebarGroupLabel asChild>
                  <li className="nav-h">{group}</li>
                </SidebarGroupLabel>
              )}
              {list.map((p) => {
                const open = (pg: (typeof p.pages)[number]) => (here?.page === pg ? "page" : undefined);
                return (
                  // One product is unfolded at a time: opening another folds it, both animated.
                  <Collapsible
                    key={p.id}
                    asChild
                    open={unfolded.open === p.id}
                    onOpenChange={(o) => openMenu(o ? p.id : undefined)}
                  >
                    <SidebarMenuItem data-open={here?.product === p || undefined}>
                      {/* Folded, hovering or focusing a product shows its name and pages beside the rail. */}
                      <SidebarMenuFlyout>
                        <SidebarMenuFlyoutTrigger>
                          <SidebarMenuButton asChild>
                            <a href={p.href} onClick={() => openMenu(p.id)}>
                              <Icon name={p.icon} />
                              <span className="min-w-0 flex-1 truncate">{p.name}</span>
                            </a>
                          </SidebarMenuButton>
                        </SidebarMenuFlyoutTrigger>
                        <SidebarMenuFlyoutContent title={p.name}>
                          {p.pages.map((pg) => (
                            <SidebarMenuFlyoutItem key={pg.id}>
                              <SidebarMenuFlyoutButton href={pg.sections[0]!.href} aria-current={open(pg)}>
                                <span className="min-w-0 flex-1 truncate">{pg.label}</span>
                                {count(countOf(p.id, pg.id))}
                              </SidebarMenuFlyoutButton>
                            </SidebarMenuFlyoutItem>
                          ))}
                        </SidebarMenuFlyoutContent>
                      </SidebarMenuFlyout>
                      {/* Folds and unfolds the pages without leaving the open one. */}
                      <CollapsibleTrigger asChild>
                        <SidebarMenuAction className="chev" aria-label={`${p.name} pages`}>
                          <ChevronRight aria-hidden="true" />
                        </SidebarMenuAction>
                      </CollapsibleTrigger>
                      <CollapsibleContent className="nav-pages">
                        <SidebarMenuSub>
                          {p.pages.map((pg) => (
                            <SidebarMenuSubItem key={pg.id}>
                              <SidebarMenuSubButton asChild>
                                <a href={pg.sections[0]!.href} aria-current={open(pg)}>
                                  <span className="min-w-0 flex-1 truncate">{pg.label}</span>
                                  {count(countOf(p.id, pg.id))}
                                </a>
                              </SidebarMenuSubButton>
                            </SidebarMenuSubItem>
                          ))}
                        </SidebarMenuSub>
                      </CollapsibleContent>
                    </SidebarMenuItem>
                  </Collapsible>
                );
              })}
            </Fragment>
          ))}
        </SidebarMenu>
      </nav>
      <div className="side-foot mt-auto flex flex-col gap-3">
        <Selector
          className="user"
          current={menuOf(route) === "user"}
          title={`${viewerRow().name}, your account`}
          summary={
            <>
              <PictureAvatar
                name={viewerRow().name}
                src={viewerRow().avatar}
                className="size-[26px] *:data-[slot=avatar-fallback]:text-foreground"
              />
              <span className="min-w-0 flex-1">
                <span className="flex min-w-0 items-center gap-1.5">
                  <span className="truncate">{viewerRow().name.split(" ")[0]}</span>
                  {/* A self-hosted install has no plan to buy here: its plan comes with a licence, if any. */}
                  {(!selfHosted() || planOf[at] !== "Free") && <Badge className="tier shrink-0">{planOf[at]}</Badge>}
                </span>
                <small>{viewerRow().email}</small>
              </span>
              <Chevrons />
            </>
          }
        >
          {(shut) => (
            <>
              <a href="#/account" onClick={shut}>
                <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="sessions" />
                </span>
                User settings
              </a>
              {paid.userMenu?.map((item) => (
                <Button
                  key={item.id}
                  variant="ghost"
                  type="button"
                  onClick={() => {
                    shut();
                    setMenu(false);
                    setUserWindow(item.id);
                  }}
                >
                  <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                    <Icon name={item.icon} />
                  </span>
                  {item.label}
                </Button>
              ))}
              <AppearanceToggle labels value={appearance} onValueChange={setAppearance} />
              <Button variant="ghost" type="button" onClick={signOut}>
                <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="power" />
                </span>
                Sign out
              </Button>
            </>
          )}
        </Selector>
      </div>
    </>
  );

  return (
    <Shell plan={planOf[at]!} scope={scoped}>
      {/* The sidebar's fold state is the kit's (tooltips, flyouts, the toggle and its ⌘B shortcut follow it). */}
      <SidebarProvider className="contents" open={!folded} onOpenChange={(o) => o === folded && fold()}>
        <div className="app grid h-screen grid-cols-[236px_minmax(0,1fr)]" data-folded={folded || undefined}>
          <aside className="side flex flex-col gap-5 overflow-auto border-r border-border bg-sidebar px-3 py-3.5">
            {sideInner}
          </aside>

          <div className="work min-w-0 overflow-auto">
            <header
              className="sticky top-0 z-[2] flex min-h-[60px] flex-wrap items-center gap-3 border-b border-border bg-[color-mix(in_srgb,var(--background)_92%,transparent)] px-7 py-2.5 backdrop-blur-[8px] min-[861px]:flex-nowrap max-[860px]:px-4"
              aria-label={proj ? "Project" : "Workspace"}
              data-paused={paused}
            >
              <Button
                variant="ghost"
                type="button"
                className="fold menu-btn"
                aria-label="Menu"
                title="Menu"
                onClick={() => setMenu(true)}
              >
                <MenuIcon className="size-[18px]" aria-hidden="true" />
              </Button>
              <SidebarTrigger className="fold" />
              <nav className="crumbbar" aria-label="Breadcrumb">
                {/* Workspace / project: the project scope comes first, then the product. */}
                {/* The project switcher only on pages a project scopes: Administration is about the whole workspace (UX review L1). */}
                {(everyProject || visible.length > 0) && !workspaceWide && (
                  <ScopeSwitch
                    // The all-projects pages are about every project, whatever project was picked last.
                    shown={lobby && !only ? "all" : scope}
                    projects={visible}
                    all={!only}
                    canCreate={everyProject}
                  />
                )}
                {here && "sections" in here.page && (
                  <>
                    {here.product && (
                      <>
                        {(everyProject || visible.length > 0) && !workspaceWide && <i aria-hidden="true">/</i>}
                        <span>{here.product.name}</span>
                      </>
                    )}
                    {/* The page, then a detail's trail: the list links back, the item is where you are. The list's
                        name is left out when it only repeats the page's. */}
                    {(!detail || detail[0]![0] !== here.page.label) && (
                      <>
                        <i aria-hidden="true">/</i>
                        {detail ? (
                          <a className="crumb-link" href={here.page.sections[0]?.href}>
                            {here.page.label}
                          </a>
                        ) : (
                          // The project switcher already names the project, so its page adds the open tab.
                          <span aria-current="page">
                            {here.page === nav.projectPage ? here.section.label : here.page.label}
                          </span>
                        )}
                      </>
                    )}
                    {detail?.map(([label, href], i) => (
                      <Fragment key={`${i}:${label}`}>
                        <i aria-hidden="true">/</i>
                        {href && i < detail.length - 1 ? (
                          <a className="crumb-link" href={href}>
                            {label}
                          </a>
                        ) : (
                          <span aria-current={i === detail.length - 1 ? "page" : undefined}>{label || "…"}</span>
                        )}
                      </Fragment>
                    ))}
                  </>
                )}
              </nav>
              <div
                className="top-notes m-0 flex min-w-0 flex-1 flex-wrap items-baseline justify-start gap-x-3 gap-y-1 max-[860px]:basis-full min-[861px]:justify-end"
                aria-live="polite"
                aria-atomic="true"
              >
                {paused && (
                  <b className="inline-flex items-center gap-[7px] font-semibold text-[var(--destructive-text)]">
                    <span
                      className="size-2 -translate-y-px rounded-full border-[1.5px] border-[var(--destructive)] bg-[var(--destructive)]"
                      aria-hidden="true"
                    />
                    {otherStop ? "Agents stopped" : "Agents paused"}
                  </b>
                )}
                {paused && (
                  <span className="text-[13px] text-muted-foreground">
                    <span>
                      {otherStop ? "No token is issued until this pause ends" : "No token is issued until you resume"}
                    </span>
                  </span>
                )}
                {viewerAt !== 0 && (
                  <span className="previewing">
                    Previewing as {viewer.name} · {viewer.role}
                  </span>
                )}
              </div>
              <div className="top-tools flex flex-none items-center gap-1.5">
                {viewerAt !== 0 && (
                  <Button variant="outline" size="sm" type="button" onClick={() => preview(0)}>
                    Stop preview
                  </Button>
                )}
                {paused && !otherStop && acl.can("holds.manage") && (
                  <Button type="button" onClick={resume}>
                    <Icon name="unlock" />
                    Resume agents
                  </Button>
                )}
                <PageSearch
                  entries={searchEntries(nav, {
                    planned: !selfHosted(),
                    canDelete: !selfHosted() && acl.can("workspace.delete"),
                  })}
                />
                <LiveNotice />
                <AnnouncementMenu />
                <NoticeMenu />
                <Workspace at={at} limit={wsLimit} current={menuOf(route) === "workspace"} />
              </div>
            </header>
            <main
              className="mx-auto w-full max-w-[1240px] px-7 pt-7 pb-[calc(40px+var(--onb-h,0px))]"
              // The page can scroll past Locksmith Setup's panel or pill, so it never hides the last row for good.
              style={{ "--onb-h": `${onbHeight}px` } as CSSProperties}
            >
              {/* A paid build's notice for owners and admins on every page, such as a licence that ends soon. */}
              {paid.Banner && (
                <paid.Banner
                  isAdmin={seesBilling}
                  owner={viewer.role === "Owner"}
                  compact={page !== "home" && page !== "billing"}
                />
              )}
              {/* Why changes are stopped, when a hold stops them (a quarantine, a quota, an admin). */}
              <HoldNotice holds={holds} />
              {/* A self-hosted install's owners and admins: a newer release is out. */}
              <UpdateNotice asked={acl.can("workspace.settings")} />
              {/* A page with tabs: its title, then the tabs, then the open tab's own header and data (UnderTabs). */}
              {here && tabs.length > 0 && !detail && (
                <>
                  <PageHeader title={here.page.label} />
                  <div className="page-tabs mb-6 border-b border-border">
                    {/* A tab never repeats the page title above it: the first tab of Secrets is "All secrets" (an acronym keeps its case: "All MCP servers"). */}
                    <PageTabs
                      label={here.page.label}
                      current={here.section.id}
                      items={tabs.map((t) => ({
                        id: t.id,
                        href: t.href,
                        label:
                          t.label === here.page.label
                            ? `All ${t.label.replace(/^[A-Z][a-z]/, (c) => c.toLowerCase())}`
                            : t.label,
                      }))}
                    />
                  </div>
                </>
              )}
              <DetailTrail.Provider value={setTrail}>
                <UnderTabs.Provider
                  value={here && tabs.length > 0 && !detail ? [here.page.label, here.section.label] : null}
                >
                  <Fragment key={whole}>
                    {gate &&
                    // A product this build does not have yet says so (Soon): no plan would bring its pages. A
                    // self-hosted install gets them with a licence.
                    (selfHosted() || !nav.planned.some((p) => p.id === here?.product?.id)) &&
                    ((lacks(planOf[at]!, gate) && !paid.ownLock?.includes(gate)) ||
                      !pageFor(`${route[0] === "app" ? route[1] : route[0]}/${route[2]}`)) ? (
                      <section>
                        {/* A page with no tabs draws its own title, so its locked notice needs one here. */}
                        {here && tabs.length === 0 && (
                          <PageHeader
                            title={here.page.id === "overview" && here.product ? here.product.name : here.page.label}
                          />
                        )}
                        <Locked feature={gate} />
                      </section>
                    ) : page === "secrets" ? (
                      route[1] ? (
                        <Project
                          db={db}
                          acl={acl}
                          id={route[1]}
                          tab={proj ? tab : undefined}
                          env={route[3]}
                          adding={route[4] === "add" ? route[5] : undefined}
                        />
                      ) : (
                        <AllSecrets db={db} acl={acl} />
                      )
                    ) : page === "access" ? (
                      tab === "agents" ? (
                        <Agents key={route[2] ?? ""} db={db} />
                      ) : tab === "platforms" ? (
                        <AgentPlatforms say={say} />
                      ) : tab === "approvals" ? (
                        <Approvals key={route[2] ?? ""} say={say} focus={route[2]} />
                      ) : tab === "activity" ? (
                        <Activity
                          session={route[2] === "session" ? route[3] : undefined}
                          blocked={route[2] === "blocked"}
                        />
                      ) : tab === "sessions" ? (
                        route[2] ? (
                          <SessionPage key={route[2]} id={decodePart(route[2])} db={db} />
                        ) : (
                          <Sessions db={db} />
                        )
                      ) : tab === "grants" ? (
                        <Grants key={route[2] ?? ""} db={db} />
                      ) : tab === "settings" ? (
                        <GatewaySettings
                          db={db}
                          owner={acl.can("policies.manage")}
                          admin={acl.can("agents.manage")}
                          canPause={acl.can("holds.manage")}
                        />
                      ) : (
                        // A page's own address follows its tab: MCP servers opens a server and one of its tabs there.
                        <Soon id="access" tab={tab} sub={route.slice(2).join("/") || undefined} say={say} />
                      )
                    ) : page === "approvals" ? (
                      <AccessRequests
                        key={where}
                        say={say}
                        focus={route[1] === "ask" ? undefined : route[1]}
                        ask={
                          route[1] !== "ask"
                            ? undefined
                            : route[2] === "server"
                              ? { server: route[3] }
                              : { secret: route[2] }
                        }
                        projects={visible}
                        secrets={db.secrets.filter((s) => acl.roleIn(s.project))}
                      />
                    ) : HubPage ? (
                      <HubPage sub={route[1]} say={say} agents={{ list: agents, block, unblock }} />
                    ) : page === "upgrade" && offersUpgrade() ? (
                      <Upgrade
                        plan={planOf[at]!}
                        setPlan={(p) => {
                          setPlanOf((x) => x.map((v, i) => (i === at ? p : v)));
                          say(`${ws.name} is now on ${p}`);
                        }}
                        say={say}
                      />
                    ) : page === "billing" ? (
                      <Billing
                        ws={at}
                        name={ws.name}
                        plan={planOf[at]!}
                        setPlan={(p) => {
                          setPlanOf((x) => x.map((v, i) => (i === at ? p : v)));
                          say(`${ws.name} is now on ${p}`);
                        }}
                      />
                    ) : page === "projects" && route[1] && route[1] !== "new" ? (
                      !pageOf ? (
                        <EmptyState
                          kind="no-access"
                          title={`There is no project named ${route[1]}, or you do not manage it`}
                          action={
                            <Button asChild variant="outline">
                              <a href="#/projects">Back to projects</a>
                            </Button>
                          }
                        />
                      ) : route[2] === "settings" ? (
                        <ProjectSettings p={pageOf} db={db} />
                      ) : route[2] === "integrations" ? (
                        <ProjectTab key={pageOf.id} db={db} project={pageOf.id} tab="syncs" />
                      ) : route[2] ? (
                        <NotFound />
                      ) : (
                        <ProjectOverview
                          key={pageOf.id}
                          p={pageOf}
                          secrets={db.secrets}
                          sessions={live.filter((s) => s.project === pageOf.id).length}
                        />
                      )
                    ) : page === "projects" ? (
                      <Projects db={db} acl={acl} all startNaming={route[1] === "new"} />
                    ) : page === "environments" ? (
                      <Environments env={route[1]} tab={route[2]} secrets={db.secrets} setSecrets={db.setSecrets} />
                    ) : page === "service-accounts" && acl.can("service_accounts.manage") ? (
                      <ServiceAccounts id={route[1]} secrets={db.secrets} say={say} />
                    ) : page === "settings" ? (
                      <Settings
                        key={ws.name}
                        // The tab the nav opened, so the content matches the highlighted tab.
                        tab={here?.page.id === "settings" ? here.section.id : "general"}
                        ws={ws}
                        say={say}
                        canEdit={acl.can("workspace.settings")}
                        canManage={acl.can("sign_in.rules")}
                        canLoosen={acl.can("sign_in.loosen")}
                        canHold={acl.can("holds.manage")}
                        canDelete={acl.can("workspace.delete")}
                        holds={holds}
                        setHolds={changeHolds}
                        focus={settingsFocus}
                        onFocused={() => setSettingsFocus(undefined)}
                      />
                    ) : page === "integrations" ? (
                      seed.live.on ? (
                        <LiveIntegrations />
                      ) : (
                        <Integrations say={say} />
                      )
                    ) : page === "sharing" ? (
                      <Sharing secrets={db.secrets.filter((s) => acl.roleIn(s.project) === "Admin")} />
                    ) : page === "sm" && route[1] === "activity" ? (
                      <section>
                        <Head title="Activity" />
                        <ActivityLog area="secrets" scope={visible.map((p) => p.id)} />
                      </section>
                    ) : page === "sm" ? (
                      <Soon id="secrets" tab={route[1]} space="secrets-lobby" sub={route[2]} say={say} />
                    ) : page === "activity" && acl.can("audit.view") ? (
                      <WorkspaceActivity />
                    ) : page === "api-keys" && acl.can("api_keys.manage") ? (
                      <WorkspaceApiKeys say={say} />
                    ) : page === "diagnostics" && acl.can("diagnostics.export") && selfHosted() ? (
                      <Diagnostics say={say} />
                    ) : page === "export" && route[1] && route[2] ? (
                      <ExportRequest org={route[1]} id={route[2]} workspace={ws.name} />
                    ) : page === "workspace" && route[1] && route[2] ? (
                      <WorkspaceLink org={route[1]} page={route.slice(2)} />
                    ) : page === "members" && route[1] === "user" ? (
                      <UserPage
                        key={route[2] ?? ""}
                        email={userRouteEmail(route[2] ?? "")}
                        pm={acl.pm}
                        agents={db.agents}
                        sessions={db.sessions}
                        canManage={acl.can("sign_in.recover")}
                        viewerEmail={viewer.email}
                      />
                    ) : page === "members" && route[1] === "groups" && route[2] ? (
                      <GroupPage key={route[2]} id={decodePart(route[2])} />
                    ) : page === "members" ? (
                      <Members acl={acl} tab={route[1]} onCount={setMemberCount} onAgentsHeld={holdMemberSessions} />
                    ) : page === "account" ? (
                      <Account appearance={appearance} setAppearance={setAppearance} say={say} />
                    ) : page === "app" ? (
                      <Soon id={route[1]} tab={product ? tab : undefined} sub={route[3]} say={say} />
                    ) : page === "switch" ? (
                      <SignInTo
                        at={Number(route[1])}
                        from={ws.name}
                        signIn={(i) => {
                          setAt(i);
                          location.hash = "#/home";
                        }}
                      />
                    ) : page === "welcome" ? (
                      wsLimit !== null ? (
                        <section>
                          <Head title="Create a workspace" />
                          <WorkspaceLimit cap={wsLimit} />
                        </section>
                      ) : (
                        <Welcome
                          create={(w) =>
                            write(
                              (r) => r.createOrg(w.name),
                              () => {
                                seed.workspaces.push(w);
                                if (seed.account.workspaces) seed.account.workspaces.created += 1;
                                setPlanOf((x) => [...x, "Free"]);
                                setAt(seed.workspaces.length - 1);
                              },
                              warn,
                            )
                          }
                        />
                      )
                    ) : route[0] && !["home", "activity", "upgrade"].includes(route[0]) ? (
                      // Activity (admins only) and Upgrade (only where upgrades are offered) exist; a viewer who cannot
                      // open them lands on Home, as before, rather than being told the page does not exist.
                      <NotFound />
                    ) : (
                      <Hub db={db} name={ws.name} />
                    )}
                  </Fragment>
                </UnderTabs.Provider>
              </DetailTrail.Provider>
            </main>
          </div>
        </div>
      </SidebarProvider>
      <Sheet open={menu} onOpenChange={setMenu}>
        <SheetContent side="left" className="side-sheet gap-5 overflow-auto bg-sidebar px-3 py-3.5">
          <SheetTitle className="sr-only">Menu</SheetTitle>
          {/* The phone menu is never folded, whatever the desktop sidebar is. */}
          <SidebarProvider className="contents" open onOpenChange={() => {}}>
            {sideInner}
          </SidebarProvider>
        </SheetContent>
      </Sheet>
      {UserWindow && <UserWindow onClose={() => setUserWindow(undefined)} />}
      {isAdmin ? (
        <OnboardingDock workspace={ws.name} db={db} onHeight={setOnbHeight} />
      ) : (
        <MemberOnboarding
          workspace={ws.name}
          email={viewer.email}
          track={memberTrackOf(seed.projects.map((p) => acl.roleIn(p.id)))}
          db={db}
          onHeight={setOnbHeight}
        />
      )}
      <StepUpDialog api={stepUpCodes()} />
      <Toaster
        theme={appearance}
        position="bottom-right"
        // Toasts rise above Locksmith Setup (its panel or pill) in the same corner.
        offset={{ bottom: onbHeight ? onbHeight + 32 : 24 }}
        mobileOffset={{ bottom: onbHeight ? onbHeight + 24 : 16 }}
      />
    </Shell>
  );
}

/** `project`: the project in the header's scope; the dashboard then counts only its sessions and secrets. */
/** What the shell gives every page: the workspace's plan and the project scope. */
function Shell({ plan, scope, children }: { plan: PlanId; scope: Scope; children: React.ReactNode }) {
  return (
    <PlanContext value={plan}>
      <ScopeContext value={scope}>{children}</ScopeContext>
    </PlanContext>
  );
}

/** A member's own first steps, on every page: a member who can only view gets the short track. */
function MemberOnboarding({
  workspace,
  email,
  track,
  db,
  onHeight,
}: {
  workspace: string;
  email: string;
  track: "member" | "viewer";
  db: Db;
  onHeight: (px: number) => void;
}) {
  const sso = seed.account.login.kind === "sso";
  const own = ownWork({
    email,
    agents: db.agents,
    sessions: db.sessions,
    events: seed.events,
    nameOf: refName,
  });
  const steps = useMemberSteps({
    workspace: `${workspace}:${track}`,
    write: track === "member",
    ...own,
    twoFactor: Boolean(seed.account.askEverySignIn) || sso,
    canTwoFactor: seed.signInRules.canSend || sso,
  });
  return <Onboarding workspace={`${workspace}:${track}`} track={track} steps={steps} onHeight={onHeight} />;
}

/** Onboarding for owners and admins, on every page; it reads the whole workspace, not only the project in scope. */
function OnboardingDock({ workspace, db, onHeight }: { workspace: string; db: Db; onHeight: (px: number) => void }) {
  const steps = useOnboardingSteps({
    workspace,
    secrets: db.secrets,
    agents: db.agents,
    sessions: db.sessions.length,
    members: seed.members,
  });
  return <Onboarding workspace={workspace} steps={steps} onHeight={onHeight} />;
}

/** A connection's state from its last check, in the words of design CV-2. */
const CONNECTION_STATUS: Record<
  seed.ConnectionStatus,
  [label: string, tone: "live" | "warning" | "danger" | undefined]
> = {
  active: ["Connected", "live"],
  reconnect: ["Needs reconnect", "warning"],
  failing: ["Failing", "danger"],
  paused: ["Paused", undefined],
};
function ConnectionPill({ status }: { status?: seed.ConnectionStatus }) {
  if (!status) return <Pill title="Not checked yet">Not checked</Pill>;
  const [label, tone] = CONNECTION_STATUS[status];
  return <Pill tone={tone}>{label}</Pill>;
}

function Hub({ db, name }: { db: Db; name: string }) {
  const { project } = useScope();
  const mine = <T extends { project: string }>(xs: T[]) => (project ? xs.filter((x) => x.project === project) : xs);
  return (
    <section className="hub">
      <Head title={`${name} home`} />
      <ScopeNote what="sessions and secrets" />
      <McpAttention />
      <Dashboard
        sessions={mine(db.sessions)}
        secrets={mine(db.secrets)}
        agents={db.agents}
        // Whoever reads this page is active now, whatever the API last recorded.
        members={seed.members.map((m) => (m.email === seed.viewer()?.email ? { ...m, seen: NOW } : m))}
        paused={db.paused}
        now={NOW}
        // A member sees their own sessions only, so the counts of blocked calls are about their agents too.
        ownAgents={
          can("agents.view")
            ? undefined
            : db.agents.filter((a) => a.profile?.person?.email === seed.viewer()?.email).map((a) => a.name)
        }
      />
    </section>
  );
}

/** An address the console has no page for: a mistyped or old link. Says so, rather than showing another page. */
function NotFound() {
  return (
    <section>
      <EmptyState
        kind="no-results"
        title="Page not found"
        action={
          <Button asChild variant="outline">
            <a href="#/home">Back to home</a>
          </Button>
        }
      >
        This address has no page. The link may be mistyped or out of date.
      </EmptyState>
    </section>
  );
}

/** A project's page that lives in its own module: with the list of secrets, and Give access over it when it asks. */
export function ProjectTab({ db, project, tab, sub }: { db: GrantsDb; project: string; tab: string; sub?: string }) {
  const [giving, setGiving] = useState<string | null>(null);
  const { setSecrets, say } = db;
  const secrets = useMemo<PageSecrets>(
    () => ({
      add: (s) =>
        setSecrets((ss) =>
          ss.some((x) => x.id === s.id)
            ? ss
            : [
                {
                  ...s,
                  project,
                  version: 1,
                  updated: NOW,
                  lastUsed: null,
                  grants: [],
                },
                ...ss,
              ],
        ),
      give: setGiving,
    }),
    [setSecrets, project],
  );
  return (
    <>
      <Soon id="secrets" tab={tab} project={project} sub={sub} say={say} secrets={secrets} />
      {giving && (
        <GiveAccess
          open
          db={db}
          start="agent"
          first={[`key:${giving}`]}
          onClose={() => setGiving(null)}
          onGiven={keepGiven}
        />
      )}
    </>
  );
}

function Soon({
  id,
  tab,
  space,
  project,
  sub,
  say,
  secrets,
}: {
  id?: string;
  tab?: string;
  space?: string;
  project?: string;
  sub?: string;
  say: (note: string) => void;
  secrets?: PageSecrets;
}) {
  const p = [...seed.products, ...seed.extras].find((x) => x.id === id);
  if (!p) return <NotFound />;
  const key = space ?? p.id;
  const Page = pageFor(`${key}/${tab}`);
  // Connected to the API, a page that still runs on example data says so instead of showing made-up rows.
  const offline = !!Page && seed.live.on && !liveReady(`${key}/${tab}`);
  if (Page && opensPaid(`${key}/${tab}`) === false)
    return (
      <EmptyState kind="no-access" title="You do not have access to this page">
        Ask a workspace owner or admin for a role that opens it.
      </EmptyState>
    );
  if (Page && !offline) return <Page project={project} sub={sub} say={say} secrets={secrets} />;
  const item = seed.spaces[key]?.find(([t]) => t === tab);
  if (tab && !item && !Page) return <NotFound />;
  const what = item ? `The ${item[1]} page in ${p.name}` : p.name;
  return (
    <section>
      <Head title={item ? item[1] : p.name} />
      <EmptyState
        title={offline ? `${what} is not available in this release` : `${what} is planned and not available yet`}
      >
        {offline
          ? "It comes in a later release. There is nothing to set up today."
          : "There is nothing to set up today."}
      </EmptyState>
    </section>
  );
}

function Integrations({ say }: { say: (note: string) => void }) {
  const [rows, setRows] = useState(seed.connections);
  const [kind, setKind] = useState<seed.Kind | "All">("All");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const shown = rows.filter((c) => kind === "All" || c.kind === kind);
  // The connection whose Remove waits for its confirmation (UX review M6).
  const gone = rows.find((c) => c.id === removing);
  const add = (c: Pick<seed.Connection, "name" | "provider" | "scope" | "kind">) => {
    setRows((r) => [...r, { ...c, id: `c_new${r.length}`, icon: "relay", uses: [] }]);
    say(`Connected ${c.name}`);
  };
  const remove = (c: seed.Connection) => {
    setRows((r) => r.filter((x) => x !== c));
    setRemoving(null);
    say(`Removed ${c.name}`);
  };
  return (
    <section>
      <Head title="Integrations">
        <Button type="button" onClick={() => setAdding(true)} disabled={adding}>
          <Icon name="plus" />
          Add connection
        </Button>
      </Head>
      {adding && (
        <AddConnection
          providers={sampleProviders}
          onClose={() => setAdding(false)}
          onConnect={async ({ project, provider, body }) => {
            const category = SYNC_CATALOG.find((t) => t.id === provider.id)?.category;
            add({
              name: body.name,
              provider: provider.name,
              scope: project ?? "All projects",
              kind:
                category === "CI and source control"
                  ? "Source and CI"
                  : category === "Data and infrastructure"
                    ? "Databases"
                    : "Cloud",
            });
          }}
        />
      )}
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(kind)} aria-label="Kind">
          {(["All", ...seed.kinds] as const).map((k) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setKind(k)}>
              {k}
              {k !== "All" && <span className="n">{rows.filter((c) => c.kind === k).length}</span>}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {shown.length === 0 ? (
        <EmptyState title={`No ${kind === "All" ? "" : `${kind.toLowerCase()} `}connections yet`}>
          Add one, then pick it from inside a product.
        </EmptyState>
      ) : (
        <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs conns">
          {shown.map((c) => (
            <li
              key={c.id}
              className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
            >
              <ConnectionMark provider={c.provider} icon={c.icon} />
              <div>
                <b>{c.name}</b>{" "}
                <span className="text-muted-foreground small">
                  {c.provider} · {c.kind}
                </span>
                <p>
                  {c.uses.length === 0
                    ? "Not used by any product yet."
                    : c.uses.map(([p, what]) => (
                        <span key={p} className="use">
                          <b>{p}</b> {what}
                        </span>
                      ))}
                </p>
                {c.problem && (
                  <p className="warn">
                    <Icon name="alert" />
                    {c.problem}
                  </p>
                )}
              </div>
              {/* Three fixed columns on a wide screen (who may pick it, its state, its actions), so they line up
                  down the list whatever each row holds. */}
              <span className="flex flex-wrap items-center gap-x-3 gap-y-1.5 self-center text-[13px] text-muted-foreground max-[640px]:col-start-2 min-[641px]:grid min-[641px]:grid-cols-[176px_136px_120px] min-[641px]:gap-4">
                <span className="truncate" title="Which projects may pick this connection">
                  {c.scope}
                </span>
                <span className="min-[641px]:justify-self-start">
                  <ConnectionPill status={c.status} />
                </span>
                <span className="inline-flex items-center gap-2 min-[641px]:justify-self-end">
                  {c.status === "reconnect" && (
                    <Button type="button" size="sm" variant="outline" onClick={() => setAdding(true)}>
                      Reconnect
                    </Button>
                  )}
                  <RowActions
                    name={c.name}
                    actions={[
                      {
                        label: "Remove",
                        run: () => setRemoving(c.id),
                        danger: true,
                      },
                    ]}
                  />
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
      {gone && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRemoving(null)}
          title={`Remove ${gone.name}?`}
          confirmLabel="Remove"
          onConfirm={() => remove(gone)}
        >
          {gone.uses.length
            ? `Removing it stops ${gone.uses.map(([p, what]) => `${what} in ${p}`).join(", ")}.`
            : "No product uses it yet, so nothing stops."}
        </ConfirmDialog>
      )}
    </section>
  );
}

export function Members({
  acl,
  tab,
  onCount,
  onAgentsHeld,
}: {
  acl: Acl;
  tab?: string;
  onCount?: (n: number) => void;
  /** A user's agents were blocked (`held`) or unblocked. */
  onAgentsHeld?: (email: string, held: boolean) => void;
}) {
  const at = tab === "groups" || tab === "roles" ? tab : "users";
  const roles = seed.roles;
  const [users, setUsers] = useState(() => seed.members.map((m, i) => ({ ...m, i, invited: m.invited ?? false })));
  useEffect(() => onCount?.(users.length), [users.length, onCount]);
  const [inviting, setInviting] = useState(false);
  // A new invite's link, held only while its panel is open. On sample data there is none.
  const [link, setLink] = useState<{
    email: string;
    url: string;
    emailed: boolean;
  } | null>(null);
  const noGroups = useLocked("groups");
  const Groups = paid.pages["members/groups"];
  const RolesPage = paid.pages["members/roles"];
  // Every plan lists each user's groups (the API reads them on Free too, often none). Giving groups and project roles
  // at invite is the Team plan's, and needs a build that applies them: only then does Invite users offer them.
  const groupsOf = (u: (typeof users)[number]) => u.groups ?? (u.team ? [u.team] : []);
  // A click anywhere on a row opens the user's page, except on its controls (the role menu, the row's actions) and
  // on anything a control opened in a portal, which is outside the row.
  const openRow = (e: React.MouseEvent<HTMLTableRowElement>, email: string) => {
    const t = e.target as HTMLElement;
    if (!e.currentTarget.contains(t) || t.closest("a, button, input, select, [role=combobox], [role=menu]")) return;
    location.hash = userHref(email);
  };
  const plan = useContext(PlanContext);
  const cap = limitsOf(plan).users; // null on a per-seat plan: seats are bought on the billing page
  const full = cap !== null && users.length >= cap;
  const elevated = (role: string) => roles.find((r) => r.name === role)?.can.includes("sm.all");
  // Roles a paid build adds. Whoever holds one keeps it on any plan; giving one takes the plan's feature.
  const added = useMemberRoles(at === "users" && acl.can("members.roles"));
  const noCustomRoles = useLocked("customRoles");
  const opensAll = (u: (typeof users)[number]) => {
    const held = u.role === "Member" ? added.held.get(u.email) : undefined;
    return !!held?.everyProject && !held.ended;
  };
  // Without project roles (the open product, Free), every user works on every project, whoever looks.
  const projectsOf = (u: (typeof users)[number]) =>
    noGroups || elevated(u.role) || opensAll(u)
      ? "All projects"
      : (u.projects ?? seed.projects.filter((p) => acl.pm[p.id]?.[u.email]).map((p) => p.id)).join(", ") || "None yet";
  // What the viewer may do here, as the API enforces it: only an owner makes or manages another owner, a member with a
  // role of their own acts only on members, and nobody changes their own role from this table.
  const owner = acl.can("owners.manage");
  const grantsRoles = acl.can("members.roles");
  const grantable = roles.filter((r) => (r.name === "Owner" ? owner : r.name === "Member" || grantsRoles));
  const within = (u: (typeof users)[number]) =>
    u.i !== 0 && (owner || (acl.isAdmin ? u.role !== "Owner" : u.role === "Member"));
  const may = (u: (typeof users)[number]) => ({
    role: grantsRoles && within(u),
    block: !u.invited && acl.can("agents.stop") && within(u),
    // An invite that gives more than the member role was made with more than inviting takes.
    invite: !!u.invited && acl.can("members.invite") && within(u) && (grantsRoles || !u.groups?.length),
    remove: !u.invited && acl.can("members.remove") && within(u),
  });
  // The added roles a user's menu offers: all of them, or only the one they hold when the plan gives no more.
  const rolesFor = (u: (typeof users)[number]): (RoleChoice | HeldRole)[] => {
    const held = added.held.get(u.email);
    const offered = noCustomRoles || u.invited ? [] : added.roles.filter((r) => r.id !== held?.id);
    return held ? [held, ...offered] : offered;
  };
  const giveRole = (u: (typeof users)[number], to: Parameters<typeof changeRole>[2]) =>
    changeRole(u.email, { role: u.role, held: added.held.get(u.email) }, to, (role, held) => {
      setUsers((us) => us.map((x) => (x.email === u.email ? { ...x, role } : x)));
      added.set(u.email, held);
    });
  const [comparing, setComparing] = useState<string | null>(null);
  const compared = users.find((u) => u.email === comparing);
  const joined = users.length; // users and open invites, as the list shows them
  const givesAccess = !noGroups && grantsRoles && (!seed.live.on || !!paid.inviteGroups);
  const [inviteGroups, setInviteGroups] = useState<{ id: string; name: string }[]>([]);
  const openInvite = () => {
    setLink(null);
    setInviting(true);
    // The groups an invite can give: the paid build's, or the sample's (named by their name).
    if (!givesAccess) return setInviteGroups([]);
    if (!seed.live.on) return setInviteGroups(seed.groups.map((g) => ({ id: g.name, name: g.name })));
    paid.inviteGroups?.().then(setInviteGroups, () => setInviteGroups([]));
  };
  const known = new Map(
    users.map((u) => [u.email.toLowerCase(), u.invited ? ("invited" as const) : ("user" as const)]),
  );
  const findUsers = useCallback(async (text: string) => {
    if (seed.live.on) return remote.findInviteCandidates(text);
    const t = text.toLowerCase();
    return seed.inviteCandidates.filter((c) => c.email.includes(t) || (c.name ?? "").toLowerCase().includes(t));
  }, []);
  const sendInvite = (email: string, a: InviteAccess) =>
    new Promise<{ url?: string; emailed?: boolean }>((resolve, reject) =>
      write(
        (r) => r.invite(email, a.role, givesAccess ? { groups: a.groups, projects: a.projects } : undefined),
        (made) =>
          resolve(
            // Sample data makes no link, and says it emails one.
            made
              ? {
                  url: `${location.origin}${location.pathname}#/invite/${made.token}`,
                  emailed: made.emailed,
                }
              : { emailed: true },
          ),
        (message) => reject(new Error(message)),
      ),
    );
  const invited = (made: { email: string; access: InviteAccess }[]) => {
    if (!made.length) return;
    setUsers((us) => [
      ...us,
      ...made.map(({ email, access }) => {
        const names = access.groups.map((id) => inviteGroups.find((g) => g.id === id)?.name ?? id);
        return {
          name: email.split("@")[0]!,
          email,
          role: access.role,
          team: names.join(", "),
          groups: names,
          i: -1,
          invited: true,
        };
      }),
    ]);
  };
  return (
    <section>
      <Head title="User Management">
        {at === "users" && acl.can("members.invite") && (
          <Button
            type="button"
            onClick={openInvite}
            disabled={inviting || full}
            title={full ? `The ${plan} plan has ${cap} users` : undefined}
          >
            <Icon name="plus" />
            Invite users
          </Button>
        )}
      </Head>
      <PageTabs
        className="mb-5"
        label="User Management"
        current={at}
        items={[
          {
            id: "users",
            href: "#/members",
            label: (
              <>
                Users <span className="n">{joined}</span>
              </>
            ),
          },
          {
            id: "groups",
            href: "#/members/groups",
            // On real data the groups are the paid page's to read; the sample count would be wrong there.
            label: (
              <>
                Groups {!seed.live.on && <span className="n">{seed.groups.length}</span>}
                <GateBadge feature="groups" />
              </>
            ),
          },
          {
            id: "roles",
            href: "#/members/roles",
            label: (
              <>
                Roles
                {!RolesPage && <GateBadge feature="groups" />}
              </>
            ),
          },
        ]}
      />

      {at === "users" && full && (
        <Alert>
          <AlertDescription>
            This workspace has {users.length} of the {cap} users in the {plan} plan. Nobody is removed
            {offersUpgrade() ? (
              <>
                ; to invite more,{" "}
                <a className="ls-link" href="#/upgrade">
                  see the plans
                </a>
                .
              </>
            ) : (
              "."
            )}
          </AlertDescription>
        </Alert>
      )}
      {at === "users" && (
        <>
          {link && (
            <Card variant="panel" className="panel once" role="status">
              <h2>{link.emailed ? `Invite emailed to ${link.email}` : `Send this link to ${link.email}`}</h2>
              <p>
                {link.emailed
                  ? "Locksmith emailed them this link. You can also send it yourself: it is shown once here and works for 7 days."
                  : "It is shown once and works for 7 days. Locksmith does not email it: whoever opens it and signs in with that address joins the workspace."}
              </p>
              <code className="block break-all" data-sentry-block>
                {link.url}
              </code>
              <Button variant="outline" size="sm" type="button" style={{ marginTop: 12 }} onClick={() => setLink(null)}>
                Close
              </Button>
            </Card>
          )}
          {inviting && (
            <InviteUsers
              roles={grantable.map((r) => r.name)}
              known={known}
              projects={seed.projects.map((p) => p.id)}
              groups={inviteGroups}
              projectRoles={givesAccess}
              room={cap === null ? null : Math.max(0, cap - users.length)}
              emailNote={
                seed.live.on
                  ? selfHosted()
                    ? "Each user gets a link that works once, for 7 days. Locksmith emails it when this install sends email; you can also copy it."
                    : "Each user gets a link that works once, for 7 days. Copy each link after sending: Locksmith does not email it yet."
                  : "Each user gets an email with a link that works once, for 7 days."
              }
              search={findUsers}
              send={sendInvite}
              onDone={invited}
              onClose={() => setInviting(false)}
            />
          )}
          {compared && (
            <ChangeRole
              u={compared}
              roles={grantable.map((r) => ({
                ...r,
                people: users.filter((x) => x.role === r.name && !x.invited).length,
              }))}
              onSave={(role) => giveRole(compared, { builtIn: role })}
              onClose={() => setComparing(null)}
            />
          )}
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>User</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Groups</TableHead>
                  <TableHead>Projects</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((u) => (
                  <TableRow
                    key={u.email}
                    className="cursor-pointer hover:bg-muted/50"
                    onClick={(e) => openRow(e, u.email)}
                  >
                    <TableCell>
                      <span className="flex items-center gap-3">
                        <PictureAvatar name={u.name} src={u.avatar} />
                        <span className="min-w-0">
                          <a className="strong text-foreground no-underline hover:underline" href={userHref(u.email)}>
                            {u.name}
                          </a>
                          <br />
                          <span className="text-[13px] text-muted-foreground">{u.email}</span>
                        </span>
                      </span>
                    </TableCell>
                    <TableCell>
                      {/* No endpoint changes a pending invite's role: connected, it is shown, not offered. */}
                      {!may(u).role || (u.invited && isLive()) ? (
                        roleName(u.role, added.held.get(u.email))
                      ) : (
                        <Dropdown
                          aria-label={`Role of ${u.name}`}
                          // One width for every row, so the role column reads as a column whichever role is picked.
                          className={added.roles.length || added.held.size ? "w-48" : "w-28"}
                          value={(u.role === "Member" && added.held.get(u.email)?.id) || u.role}
                          onChange={(e) => {
                            const custom = rolesFor(u).find((r) => r.id === e);
                            giveRole(u, custom ? { added: custom } : { builtIn: e }).catch((e: unknown) =>
                              warn(failure(e)),
                            );
                          }}
                        >
                          {grantable.map((r) => (
                            <Option key={r.name}>{r.name}</Option>
                          ))}
                          {rolesFor(u).map((r) => (
                            <Option key={r.id} value={r.id}>
                              {r.name}
                              {"ended" in r && r.ended ? " (ended)" : ""}
                            </Option>
                          ))}
                        </Dropdown>
                      )}
                    </TableCell>
                    <TableCell>
                      {groupsOf(u).length ? (
                        groupsOf(u).join(", ")
                      ) : (
                        <span className="text-muted-foreground">None</span>
                      )}
                    </TableCell>
                    <TableCell className={elevated(u.role) || opensAll(u) ? "text-muted-foreground" : undefined}>
                      {u.invited ? <span className="text-muted-foreground">After they accept</span> : projectsOf(u)}
                    </TableCell>
                    <TableCell>
                      {u.invited ? (
                        <Badge variant="secondary" data-by="agent">
                          Invited
                        </Badge>
                      ) : u.agentsBlock ? (
                        <Badge
                          variant="destructive"
                          title="Every agent they connected is refused, and they cannot connect a new one"
                        >
                          Agents blocked {blockedUntil(u.agentsBlock)}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground">
                          {u.joined
                            ? `Joined ${ago(u.joined)}`
                            : u.seen !== undefined
                              ? `Active ${ago(u.seen)}`
                              : u.invited
                                ? "Invited"
                                : ""}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="num nowrap">
                      {Object.values(may(u)).some(Boolean) && (
                        <MemberActions
                          u={u}
                          may={may(u)}
                          // The comparison knows the built-in roles only.
                          onRole={
                            may(u).role && !u.invited && !added.held.get(u.email)
                              ? () => setComparing(u.email)
                              : undefined
                          }
                          preview={
                            u.i > 0
                              ? () => {
                                  acl.preview(u.i);
                                  location.hash = "#/secrets";
                                }
                              : undefined
                          }
                          onUnblock={() =>
                            write(
                              (r) => r.unblockMemberAgents(u.email),
                              () => {
                                setUsers((us) => us.map((x) => (x === u ? { ...x, agentsBlock: null } : x)));
                                onAgentsHeld?.(u.email, false);
                                toast.success(`Unblocked ${u.name}'s agents`);
                              },
                              warn,
                            )
                          }
                          onBlock={(d) =>
                            write(
                              (r) => r.blockMemberAgents(u.email, d),
                              (answer) => {
                                const b = {
                                  until: answer ? answer.until : endOf(d),
                                };
                                setUsers((us) => us.map((x) => (x === u ? { ...x, agentsBlock: b } : x)));
                                onAgentsHeld?.(u.email, true);
                                toast.success(
                                  `Blocked ${u.name}'s agents ${blockedUntil(b)}. Locksmith refuses them within 10 seconds.`,
                                );
                              },
                              warn,
                            )
                          }
                          onNewLink={
                            u.invited
                              ? () =>
                                  write(
                                    // The link is kept only as a hash, so it cannot be shown again: the invite is
                                    // made again with the same role, and the old link stops working.
                                    // Only invites the viewer may make again are offered (mayManage). If the
                                    // new invite still fails, the old one is gone: the row goes and the
                                    // message says so.
                                    async (r) => {
                                      await r.cancelInvite(u.email);
                                      try {
                                        return await r.invite(u.email, u.role);
                                      } catch (e) {
                                        setUsers((us) => us.filter((x) => x !== u));
                                        const why = e instanceof Error ? e.message : String(e);
                                        throw new Error(
                                          `The old invite for ${u.email} was cancelled, but a new one could not be made: ${why} Invite them again.`,
                                        );
                                      }
                                    },
                                    (made) => {
                                      if (!made) {
                                        toast.info("Sample data makes no invite link.");
                                        return;
                                      }
                                      setLink({
                                        email: u.email,
                                        url: `${location.origin}${location.pathname}#/invite/${made.token}`,
                                        emailed: made.emailed,
                                      });
                                      toast.success(`New invite link for ${u.email}`, {
                                        description: "The old link no longer works.",
                                      });
                                    },
                                    warn,
                                  )
                              : undefined
                          }
                          onRemove={() =>
                            write(
                              (r) => (u.invited ? r.cancelInvite(u.email) : r.removeMember(u.email)),
                              () => {
                                setUsers((us) => us.filter((x) => x !== u));
                                toast.success(u.invited ? `Cancelled the invite for ${u.email}` : `Removed ${u.name}`);
                              },
                              warn,
                            )
                          }
                        />
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </>
      )}

      {at === "roles" && RolesPage ? (
        <RolesPage users={users} />
      ) : (
        at !== "users" && (noGroups || !Groups ? <Locked feature="groups" /> : <Groups at={at} users={users} />)
      )}
    </section>
  );
}

/**
 * A project's members and their roles. Groups and project roles are Team features and paid code, so the page comes
 * from a paid build (`paid.pages["projects/members"]`); without it, or on a plan without the feature, it is locked.
 */
function ProjectMembers({ acl, id }: { acl: Acl; id: string }) {
  const locked = useLocked("groups");
  const Page = paid.pages["projects/members"];
  if (!locked && Page) return <Page acl={acl} id={id} />;
  return (
    <section>
      <Head title="Members" />
      <Locked feature="groups" />
    </section>
  );
}

/**
 * Everything that can be done to one user, behind the row's vertical kebab: preview the console as them, block or
 * unblock their agents, and remove them (or cancel their invite) after a confirmation.
 */
function MemberActions({
  u,
  may,
  onRole,
  preview,
  onBlock,
  onUnblock,
  onNewLink,
  onRemove,
}: {
  u: seed.Member;
  /** What the viewer may do to this user or invite. */
  may: { block: boolean; invite: boolean; remove: boolean };
  /** Compare the roles and pick another. */
  onRole?: () => void;
  preview?: () => void;
  onBlock: (d: BlockEnd) => void;
  onUnblock: () => void;
  /** An open invite: make a new link (the old one stops working). */
  onNewLink?: () => void;
  onRemove: () => void;
}) {
  const block = useAgentBlock({
    name: u.name,
    onBlock,
    icon: <PictureAvatar name={u.name} src={u.avatar} />,
    person: true,
  });
  const [removing, setRemoving] = useState(false);
  return (
    <>
      <DropdownMenu modal={false}>
        <DropdownMenuTrigger asChild>
          <KebabButton type="button" label={`Actions for ${u.name}`} />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-56">
          {preview && <DropdownMenuItem onSelect={preview}>Preview as {u.name.split(" ")[0]}</DropdownMenuItem>}
          {onRole && <DropdownMenuItem onSelect={onRole}>Change role</DropdownMenuItem>}
          {may.block &&
            (u.agentsBlock ? (
              <DropdownMenuItem onSelect={onUnblock}>Unblock agents</DropdownMenuItem>
            ) : (
              <DropdownMenuSub>
                <DropdownMenuSubTrigger>Block agents</DropdownMenuSubTrigger>
                <DropdownMenuSubContent className="min-w-56">{block.items}</DropdownMenuSubContent>
              </DropdownMenuSub>
            ))}
          {may.invite && onNewLink && <DropdownMenuItem onSelect={onNewLink}>New invite link</DropdownMenuItem>}
          {(may.invite || may.remove) && (
            <>
              {(preview || onRole || may.block || onNewLink) && <DropdownMenuSeparator />}
              <DropdownMenuItem variant="destructive" onSelect={() => setRemoving(true)}>
                {u.invited ? "Cancel invite" : "Remove from workspace"}
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {block.dialogs}
      <ConfirmDialog
        danger
        open={removing}
        onClose={() => setRemoving(false)}
        onConfirm={onRemove}
        title={u.invited ? `Cancel the invite for ${u.email}?` : `Remove ${u.name} from this workspace?`}
        confirmLabel={u.invited ? "Cancel invite" : "Remove"}
      >
        {u.invited
          ? "Their invite link stops working. You can invite them again later."
          : "They lose access to every project here at once. The agents they connected are deleted, with their sessions and access. You can invite them again later, and they connect their agents again."}
      </ConfirmDialog>
    </>
  );
}

/** The built-in roles side by side, with what the user gains or loses before it is saved. */
function ChangeRole({
  u,
  roles: offered,
  onSave,
  onClose,
}: {
  u: seed.Member;
  roles: (seed.Role & { people: number })[];
  onSave: (role: string) => Promise<unknown>;
  onClose: () => void;
}) {
  const [role, setRole] = useState(u.role);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  // The least allowed first.
  const cols = [...offered].reverse();
  const save = () => {
    setBusy(true);
    setProblem("");
    onSave(role).then(onClose, (e: unknown) => {
      setBusy(false);
      setProblem(failure(e));
    });
  };
  return (
    <Modal onClose={onClose} wide>
      <ModalHeader icon={<PictureAvatar name={u.name} src={u.avatar} />} iconTone="plain">
        <ModalTitle>Change {u.name}&apos;s role</ModalTitle>
      </ModalHeader>
      <ModalBody className="grid gap-4">
        <RoleCompare
          roles={cols}
          can={[
            ...seed.permissions.map(([, key, what]) => ({
              what,
              roles: cols.map((r) => r.can.includes(key)),
            })),
            {
              what: "Manage owners and delete the workspace",
              roles: cols.map((r) => r.name === "Owner"),
            },
          ]}
          current={u.role}
          value={role}
          onValueChange={setRole}
        />
        {problem && (
          <p role="alert" className="m-0 text-[13px] text-(--destructive-text)">
            {problem}
          </p>
        )}
      </ModalBody>
      <ModalFooter>
        <Button variant="ghost" type="button" disabled={busy} onClick={onClose}>
          Cancel
        </Button>
        <Button type="button" disabled={busy || role === u.role} onClick={save}>
          {busy && <Spinner />}
          Change role
        </Button>
      </ModalFooter>
    </Modal>
  );
}

/** Moving to another workspace: it is a different account, so it asks to sign in (sample: one button). */
function SignInTo({ at, from, signIn }: { at: number; from: string; signIn: (i: number) => void }) {
  const w = seed.workspaces[at];
  if (!w)
    return (
      <EmptyState
        kind="no-results"
        title="There is no such workspace"
        action={
          <Button asChild variant="outline">
            <a href="#/home">Back to {from}</a>
          </Button>
        }
      />
    );
  return (
    <section>
      <Head title={`Sign in to ${w.name}`} />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" onClick={() => signIn(at)}>
          Sign in to {w.name}
        </Button>
        <Button asChild variant="ghost">
          <a href="#/home">Stay in {from}</a>
        </Button>
      </div>
    </section>
  );
}

function Welcome({ create }: { create: (w: (typeof seed.workspaces)[number]) => void }) {
  const [name, setName] = useState("");
  return (
    <form
      className="welcome"
      onSubmit={(e) => {
        e.preventDefault();
        create({ name: name.trim(), sub: "Owner" });
        location.hash = "#/home";
      }}
    >
      <Head title="Create a workspace" />
      <div className="add grid items-end gap-4" style={{ margin: "16px 0 20px", gridTemplateColumns: "auto 1fr" }}>
        <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
          <span>
            Workspace name
            <RequiredMark />
          </span>
          <Input
            required
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Acme"
            maxLength={100}
            autoComplete="off"
          />
        </Label>
      </div>
      <Button type="submit" disabled={!name.trim()}>
        Create workspace
      </Button>
    </form>
  );
}

/**
 * The project scope, next to the workspace switcher: "All projects" or one project the viewer can open. Someone in
 * exactly one project gets no choice (`all` false and one project): the switcher just names it.
 */
function ScopeSwitch({
  shown,
  projects,
  all,
  canCreate,
}: {
  /** The scope the switcher shows: the all-projects pages show "all" whatever project is in scope. */
  shown: string;
  projects: seed.Project[];
  all: boolean;
  /** Workspace admins create projects; the switcher offers it like the workspace menu offers a new workspace. */
  canCreate: boolean;
}) {
  const { pick } = useScope();
  const scope = shown;
  const [q, setQ] = useState("");
  const found = projects.filter((x) => x.id.includes(q.trim().toLowerCase()));
  const label = scope === "all" ? "All projects" : scope;
  const face = (
    <>
      {scope === "all" ? (
        <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
          <Icon name="grid" />
        </span>
      ) : (
        <PictureTile scope name={scope} src={projects.find((x) => x.id === scope)?.avatar} />
      )}
      <span>
        {label}
        <small>{scope === "all" ? `${plural(projects.length, "project")}` : "Project"}</small>
      </span>
    </>
  );
  if (!all && projects.length <= 1 && !canCreate)
    return (
      // Laid out like the switcher's button (`.org`: the name over its small label), without the chevron or menu.
      <span className="org scope inline-flex items-center gap-2 px-2.5" title="Your project">
        {face}
      </span>
    );
  return (
    <Selector
      title="Switch project"
      summary={
        <>
          {face}
          <Chevrons />
        </>
      }
    >
      {(shut) => {
        const choose = (s: string) => {
          shut();
          setQ("");
          pick(s);
        };
        return (
          <>
            {all && (
              <Button
                variant="ghost"
                type="button"
                aria-current={scope === "all" || undefined}
                onClick={() => choose("all")}
              >
                <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="grid" />
                </span>
                All projects
                {scope === "all" && <Check />}
              </Button>
            )}
            {projects.length > 6 && (
              <Input
                type="search"
                aria-label="Find a project"
                placeholder="Find a project"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            )}
            {found.map((x) => (
              <Button
                variant="ghost"
                type="button"
                key={x.id}
                aria-current={x.id === scope || undefined}
                onClick={() => choose(x.id)}
              >
                <PictureTile scope name={x.id} src={x.avatar} />
                {x.id}
                {x.id === scope && <Check />}
              </Button>
            ))}
            {found.length === 0 && q && <p className="text-muted-foreground small">No project matches “{q}”.</p>}
            {projects.length === 0 && <p className="text-muted-foreground small">No projects yet.</p>}
            {canCreate && (
              <a href="#/projects/new" onClick={shut}>
                <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="plus" />
                </span>
                New project
              </a>
            )}
          </>
        );
      }}
    </Selector>
  );
}

/** Secret Management with "All projects" in scope: every secret the viewer can see, with its project. */
function AllSecrets({ db, acl }: { db: Db; acl: Acl }) {
  const [q, setQ] = useState("");
  const [sharing, setSharing] = useState<Secret | null>(null);
  // Sharing a saved secret is for those who manage its project (owners, admins, the project's admins).
  const canShare = (s: Secret) => acl.roleIn(s.project) === "Admin";
  const mine = seed.projects.filter((p) => acl.roleIn(p.id));
  const rows = db.secrets.filter(
    (s) =>
      mine.some((p) => p.id === s.project) && `${s.project}/${s.env}/${s.name}`.toLowerCase().includes(q.toLowerCase()),
  );
  // A workspace can hold thousands of secrets: show them a page at a time, back to the first on a new search.
  const { view, pager } = usePaging(rows, q, "secret");
  return (
    <section>
      <Head title="Secrets" />
      {mine.length === 0 ? (
        acl.isAdmin ? (
          <EmptyState
            title="No projects yet"
            action={
              <Button asChild>
                <a href="#/projects">
                  <Icon name="plus" />
                  New project
                </a>
              </Button>
            }
          >
            A project holds the secrets of one codebase. Create one to start adding secrets.
          </EmptyState>
        ) : (
          <EmptyState kind="no-access" title="You are not in any project yet">
            Ask {orgNoun() === "workspace" ? "a workspace" : "an organization"} admin to add you to one.
          </EmptyState>
        )
      ) : (
        <>
          <label className="relative mb-4 flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full">
            <span className="sr-only">Find a secret</span>
            <Icon name="search" />
            <Input type="search" placeholder="Find a secret" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          {rows.length === 0 ? (
            q ? (
              <EmptyState kind="no-results" title={`No secret matches “${q}”`} />
            ) : (
              <EmptyState title="No secrets yet in these projects">Open a project and add one.</EmptyState>
            )
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {/* The secret's name leads: it is what a person scans for; where it lives follows. */}
                  <TableHead>Name</TableHead>
                  <TableHead>Project</TableHead>
                  <TableHead>Environment</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Updated</TableHead>
                  <TableHead className="w-12">
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {view.rows.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell className="font-mono font-medium">{s.name}</TableCell>
                    <TableCell>
                      <a className="ls-link" href={`#/secrets/${part(s.project)}/secrets/${part(s.env)}`}>
                        {s.project}
                      </a>
                    </TableCell>
                    <TableCell
                      className={
                        seed.projects.find((x) => x.id === s.project)?.prod.includes(s.env)
                          ? "text-(--warning-text)"
                          : undefined
                      }
                    >
                      {s.env}
                    </TableCell>
                    <TableCell>
                      {s.cloudRole ? <Badge variant="outline">Cloud role</Badge> : <Version n={s.version} />}
                    </TableCell>
                    <TableCell>
                      <When at={s.updated} />
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        name={s.name}
                        actions={[
                          {
                            label: "Open",
                            run: () => (location.hash = `#/secrets/${part(s.project)}/secrets/${part(s.env)}`),
                          },
                          ...(canShare(s) && !s.cloudRole
                            ? [
                                {
                                  label: "Share by link",
                                  run: () => setSharing(s),
                                },
                              ]
                            : []),
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {pager}
        </>
      )}
      {sharing && <ShareSheet open onClose={() => setSharing(null)} secrets={[]} secret={sharing} />}
    </section>
  );
}

function ProjectAccess({ db, id }: { db: Db; id: string }) {
  const all = db.secrets.filter((s) => s.project === id).flatMap((s) => s.grants.map((g) => ({ s, g })));
  // One environment at a time, or all, and a search by agent or secret: a project can hold many grants.
  const envs = seed.projects.find((p) => p.id === id)?.envs ?? [...new Set(all.map((r) => r.s.env))];
  const [env, setEnv] = useState("All");
  const [q, setQ] = useState("");
  const found = all.filter((r) => `${r.g.agent} ${r.s.name}`.toLowerCase().includes(q.trim().toLowerCase()));
  const rows = found.filter((r) => env === "All" || r.s.env === env);
  // The grant whose revoke waits for its confirmation (UX review M6: no red link in the row).
  const [revoking, setRevoking] = useState<(typeof rows)[number] | null>(null);
  return (
    <section>
      <Head title="Access" />
      {revoking && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRevoking(null)}
          title={`Revoke ${revoking.g.agent}'s access to ${revoking.s.name}?`}
          confirmLabel="Revoke"
          onConfirm={() => {
            const { s, g } = revoking;
            setRevoking(null);
            write(
              (r) => r.revoke(s.id, g.agent),
              () =>
                db.setSecrets((ss) =>
                  ss.map((x) => (x.id === s.id ? { ...x, grants: x.grants.filter((y) => y !== g) } : x)),
                ),
              warn,
            );
          }}
        >
          {revoking.g.agent} can no longer use {revoking.s.name} in {revoking.s.env}. Its live sessions keep what they
          already read until they end.
        </ConfirmDialog>
      )}
      {all.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center gap-4">
          <ToggleGroup type="single" value={env} aria-label="Environment">
            {["All", ...envs].map((e) => (
              <ToggleGroupItem key={e} size="sm" value={e} onClick={() => setEnv(e)}>
                {e}
                <span className="n">{e === "All" ? found.length : found.filter((r) => r.s.env === e).length}</span>
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full">
            <span className="sr-only">Find an agent or secret</span>
            <Icon name="search" />
            <Input
              type="search"
              placeholder="Find an agent or secret"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
        </div>
      )}
      {all.length === 0 ? (
        <EmptyState title="No agent has access yet">Grant an agent access to a secret in this project.</EmptyState>
      ) : rows.length === 0 ? (
        <EmptyState
          kind="no-results"
          title="No access matches these filters"
          action={
            <Button
              variant="outline"
              size="sm"
              type="button"
              onClick={() => {
                setEnv("All");
                setQ("");
              }}
            >
              Clear filters
            </Button>
          }
        />
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Agent</TableHead>
                <TableHead>Secret</TableHead>
                <TableHead>Environment</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead className="w-12">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ s, g }) => (
                <TableRow key={s.id + g.agent}>
                  <TableCell className="strong">{g.agent}</TableCell>
                  <TableCell className="mono">{s.name}</TableCell>
                  <TableCell className={seed.isProd(s.project, s.env) ? "text-(--warning-text)" : undefined}>
                    {s.env}
                  </TableCell>
                  <TableCell className="text-muted-foreground">{until(g.expires)}</TableCell>
                  <TableCell className="text-right">
                    <RowActions
                      name={`${g.agent} on ${s.name} in ${s.env}`}
                      actions={[
                        {
                          label: "Revoke",
                          run: () => setRevoking({ s, g }),
                          danger: true,
                        },
                      ]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

function ProjectSettings({ p, db }: { p: seed.Project; db: Db }) {
  const [deleting, setDeleting] = useState(false);
  const [name, setName] = useState(p.id);
  const [description, setDescription] = useState(p.description);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const next = projectSlug(name);
  // A project made before names were kept lower case ("Shop Api") keeps its name until someone edits the field: the
  // page neither offers nor saves a rename nobody asked for (self-host trial 8).
  const edited = name !== p.id;
  const renamed = edited && !!next && next !== p.id;
  const taken = renamed && seed.projects.some((x) => x.id === next);
  const changed = renamed || description.trim() !== p.description;
  const save = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!next || taken || !changed) return;
    const was = p.id;
    const about = description.trim();
    setBusy(true);
    setProblem(undefined);
    write(
      (r) =>
        r.saveProject(was, {
          ...(renamed ? { name: next } : {}),
          ...(about !== p.description ? { description: about } : {}),
        }),
      () => {
        setBusy(false);
        p.description = about;
        setDescription(about);
        if (renamed) {
          seed.renameProject(was, next);
          db.setSecrets((ss) => ss.map((x) => (x.project === was ? { ...x, project: next } : x)));
          setName(next);
          db.say(`Renamed ${was} to ${next}`);
          location.replace(`#/projects/${part(next)}/settings`);
        } else db.say(`Saved ${was}`);
      },
      (m) => {
        setBusy(false);
        setProblem(m);
      },
    );
  };
  const remove = () =>
    write(
      (r) => r.deleteProject(p.id),
      () => {
        seed.projects.splice(seed.projects.indexOf(p), 1);
        db.setSecrets((ss) => ss.filter((s) => s.project !== p.id));
        db.say(`Deleted ${p.id}`);
        location.hash = "#/secrets";
      },
      warn,
    );
  return (
    // As wide as the workspace's Settings page: a name field the width of the screen reads as a paragraph.
    <section className="max-w-[860px]">
      <Head title="Settings" />
      <Card variant="panel" className="panel form mb-4">
        <form className="contents" onSubmit={save}>
          <h2>Name and description</h2>
          <div className="mt-3 flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
                <span>
                  Name
                  <RequiredMark />
                </span>
                <Input
                  name="name"
                  required
                  autoComplete="off"
                  maxLength={200}
                  value={name}
                  disabled={busy}
                  // UX review L6: an editable field on the panel's grey reads as disabled; give it the page's white.
                  className="bg-background dark:bg-background"
                  aria-invalid={taken || !next || undefined}
                  aria-describedby="project-name-hint"
                  onChange={(e) => setName(e.target.value)}
                />
              </Label>
              <span
                id="project-name-hint"
                className={cn(
                  "text-[13px] font-normal",
                  taken || !next ? "text-(--destructive-text)" : "text-muted-foreground",
                )}
              >
                {!next
                  ? "Enter a name."
                  : taken
                    ? `There is already a project named ${next}.`
                    : edited && next !== name.trim()
                      ? `It will be called ${next}.`
                      : "Lower case letters, numbers and dashes."}
              </span>
            </div>
            <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
              Description
              <Textarea
                name="description"
                rows={2}
                maxLength={4096}
                value={description}
                disabled={busy}
                placeholder="What this project is"
                onChange={(e) => setDescription(e.target.value)}
              />
            </Label>
            {problem && (
              <Alert variant="destructive">
                <AlertDescription>{problem}</AlertDescription>
              </Alert>
            )}
            <div className="flex justify-end">
              <Button variant="outline" type="submit" disabled={busy || !changed || !next || taken}>
                {busy ? <Spinner /> : null}
                Save
              </Button>
            </div>
          </div>
        </form>
      </Card>
      <ProjectPicture p={p} db={db} />
      <ProjectEnvironments p={p} embedded />
      <Card variant="panel" className="panel block">
        <h2>Delete project</h2>
        <p className="text-muted-foreground">
          Deletes every secret and grant in {p.id}. Agents lose access at once. This cannot be undone.
        </p>
        <div style={{ marginTop: 12 }}>
          <Button variant="destructive" type="button" onClick={() => setDeleting(true)}>
            Delete project
          </Button>
        </div>
        {/* The name is typed in the dialog, so nothing on the page itself can delete. */}
        <ConfirmDialog
          open={deleting}
          onClose={() => setDeleting(false)}
          title={`Delete ${p.id}?`}
          confirmLabel="Delete project"
          confirmText={p.id}
          danger
          onConfirm={remove}
        >
          Every secret and grant in it goes, and agents lose access at once. This cannot be undone.
        </ConfirmDialog>
      </Card>
    </section>
  );
}

/** A project's name as the API keeps it: lower case, letters, digits and dashes. */
const projectSlug = (name: string) =>
  name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");

/**
 * "New project": a dialog with the project's name, what it is, and its picture. It starts with the workspace's default
 * environments; on success it opens the new project.
 */
function NewProjectDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [avatar, setAvatar] = useState<string>();
  const [picks, setPicks] = useState<AccessPick[]>([]);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const groupsLocked = useLocked("groups");
  const access = groupsLocked ? undefined : paid.projectAccess;
  // With project roles in the build, Access is a second step; without them it is one line under the details.
  const [chosenStep, setStep] = useState(0);
  const last = access ? 1 : 0;
  // A plan change can take Access away while it is open: then the details are the only step.
  const step = Math.min(chosenStep, last);
  const id = projectSlug(name);
  const taken = !!id && seed.projects.some((p) => p.id === id);
  const reset = () => {
    setName("");
    setDescription("");
    setAvatar(undefined);
    setPicks([]);
    setProblem(undefined);
    setBusy(false);
    setStep(0);
  };
  const create = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!id || taken) return;
    if (step < last) {
      setProblem(undefined);
      setStep(step + 1);
      return;
    }
    setBusy(true);
    setProblem(undefined);
    try {
      const envs = await send((r) => r.createProject(id, description.trim()));
      const made = Object.assign(seed.newProject(id, envs ?? seed.defaults.envs), {
        description: description.trim(),
      });
      seed.projects.push(made);
      // The picture goes once the project exists; a refused picture leaves the project made, without one.
      if (avatar)
        await send((r) => r.setProjectAvatar(id, avatar)).then(
          () => (made.avatar = avatar),
          (err: unknown) => warn(`Created ${id}, but its picture was not saved: ${(err as Error).message}`),
        );
      // Then its access; a refusal leaves the project made, and its Members page can finish the job.
      if (access && picks.length)
        await access
          .apply(id, picks)
          .catch((err: unknown) =>
            warn(`Created ${id}, but not everyone was added to it: ${(err as Error).message}. See its Members page.`),
          );
      toast.success(`Created ${id}`, {
        description: "It starts with the workspace's default environments.",
      });
      onOpenChange(false);
      reset();
      location.hash = `#/secrets/${part(id)}`;
    } catch (err) {
      setBusy(false);
      setProblem((err as Error).message);
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (busy) return;
        onOpenChange(o);
        if (!o) reset();
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <form className="contents" onSubmit={(e) => void create(e)}>
          <DialogHeader>
            <DialogTitle>New project</DialogTitle>
            <DialogDescription>
              A project holds the secrets of one codebase. It starts with the workspace's default environments.
            </DialogDescription>
            <DocsLink topic="projects" />
            {access && (
              <Stepper steps={["Details", "Access"]} current={step} label="New project steps" className="mt-3" />
            )}
          </DialogHeader>
          <div className="flex flex-col gap-4 py-2">
            {step === 0 && (
              <>
                <AvatarUpload
                  name={id || "New project"}
                  src={avatar}
                  shape="square"
                  hint="Shown in the project switcher and list."
                  onChange={setAvatar}
                  onRemove={() => setAvatar(undefined)}
                />
                <div className="flex flex-col gap-1.5">
                  <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
                    <span>
                      Name
                      <RequiredMark />
                    </span>
                    <Input
                      name="name"
                      required
                      autoFocus
                      autoComplete="off"
                      placeholder="my-project"
                      maxLength={200}
                      value={name}
                      aria-invalid={taken || undefined}
                      aria-describedby="new-project-name"
                      onChange={(e) => setName(e.target.value)}
                    />
                  </Label>
                  <span
                    id="new-project-name"
                    className={cn(
                      "text-[13px] font-normal",
                      taken ? "text-(--destructive-text)" : "text-muted-foreground",
                    )}
                  >
                    {taken
                      ? `There is already a project named ${id}.`
                      : id && id !== name.trim()
                        ? `It will be called ${id}.`
                        : "Lower case letters, numbers and dashes."}
                  </span>
                </div>
                <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
                  Description
                  <Textarea
                    name="description"
                    rows={3}
                    maxLength={4096}
                    placeholder="What this project is, for example: Public REST API and background workers"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                  />
                </Label>
                {!access && (
                  <div className="flex flex-col gap-1.5 text-[13px] leading-5">
                    <span className="flex items-center gap-2 font-semibold text-foreground">
                      Access <GateBadge feature="groups" />
                    </span>
                    <span className="text-muted-foreground">
                      Everyone in the workspace has access.
                      {groupsLocked && " Upgrade for groups and project roles to choose who has access and their role."}
                    </span>
                  </div>
                )}
              </>
            )}
            {access && step === 1 && (
              <div className="text-[13px] leading-5">
                <access.Picker value={picks} onChange={setPicks} disabled={busy} />
              </div>
            )}
            {problem && (
              <Alert variant="destructive">
                <AlertDescription>{problem}</AlertDescription>
              </Alert>
            )}
          </div>
          <DialogFooter>
            {step === 0 ? (
              <Button type="button" variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
            ) : (
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => {
                  setProblem(undefined);
                  setStep(step - 1);
                }}
              >
                Back
              </Button>
            )}
            <Button type="submit" disabled={busy || !id || taken}>
              {busy ? <Spinner /> : null}
              {step < last ? "Next" : "Create project"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** A project's picture on its Settings page (project admins). */
function ProjectPicture({ p, db }: { p: seed.Project; db: Db }) {
  const [src, setSrc] = useState(p.avatar);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const put = (next: string | null) => {
    setBusy(true);
    write(
      (r) => r.setProjectAvatar(p.id, next),
      () => {
        setBusy(false);
        setProblem(undefined);
        setSrc(next ?? undefined);
        p.avatar = next ?? undefined;
        db.say(next ? `Updated the picture of ${p.id}` : `Removed the picture of ${p.id}`);
      },
      (m) => {
        setBusy(false);
        setProblem(m);
      },
    );
  };
  return (
    <Card variant="panel" className="panel form mb-4">
      <h2>Picture</h2>
      <p className="text-muted-foreground">Shown in the project switcher and the projects list.</p>
      <div style={{ marginTop: 12 }}>
        <AvatarUpload
          name={p.id}
          src={src}
          shape="square"
          busy={busy}
          error={problem}
          onChange={(url) => put(url)}
          onRemove={() => put(null)}
        />
      </div>
    </Card>
  );
}

/** The projects list: in Secret Management, and as the organization's own Projects page (`all`). */
function Projects({
  db,
  acl,
  all = false,
  startNaming = false,
}: {
  db: Db;
  acl: Acl;
  all?: boolean;
  /** Opened from "New project" in the project switcher (#/projects/new): the name field is already open. */
  startNaming?: boolean;
}) {
  const mine = seed.projects.filter((p) => acl.roleIn(p.id));
  const plan = useContext(PlanContext);
  const projectCap = limitsOf(plan).projects;
  const projectsFull = projectCap !== null && seed.projects.length >= projectCap;
  const [naming, setNaming] = useState(false);
  useEffect(() => {
    if (startNaming && acl.can("projects.all") && !projectsFull) setNaming(true);
  }, [startNaming]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <section>
      <Head title={all ? "Projects" : "Secret Management"}>
        {/* Point-in-time recovery: the paid build lists the deleted projects and restores one (settings/recovery). */}
        {all && (opensPaid("settings/recovery", acl.viewer) ?? acl.can("projects.all")) && seed.live.on && (
          <PaidAction feature="recovery" label="Deleted projects" />
        )}
        {acl.can("projects.all") && (
          <Button
            type="button"
            onClick={() => setNaming(true)}
            disabled={projectsFull || naming}
            title={projectsFull ? `The ${plan} plan has ${projectCap} projects` : undefined}
          >
            <Icon name="plus" />
            New project
          </Button>
        )}
      </Head>
      <NewProjectDialog open={naming} onOpenChange={setNaming} />
      {projectsFull && acl.can("projects.all") && (
        <Alert>
          <AlertDescription>
            This workspace has {seed.projects.length} of the {projectCap} projects in the {plan} plan.
            {offersUpgrade() && (
              <>
                {" "}
                To add another,{" "}
                <a className="ls-link" href="#/upgrade">
                  see the plans
                </a>
                .
              </>
            )}
          </AlertDescription>
        </Alert>
      )}
      {mine.length === 0 &&
        (acl.can("projects.all") ? (
          <EmptyState
            title="No projects yet"
            action={
              naming ? undefined : (
                <Button type="button" onClick={() => setNaming(true)}>
                  <Icon name="plus" />
                  New project
                </Button>
              )
            }
          >
            A project holds the secrets of one codebase, split by environment.
          </EmptyState>
        ) : (
          <EmptyState kind="no-access" title="You are not in any project yet">
            Ask {orgNoun() === "workspace" ? "a workspace" : "an organization"} admin to add you to one.
          </EmptyState>
        ))}
      {mine.length > 0 && (
        <div className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
          {mine.map((p) => {
            const own = seed.counted(db.secrets).filter((s) => s.project === p.id);
            const withAccess = new Set(own.flatMap((s) => s.grants.map((g) => g.agent))).size;
            return (
              <a
                key={p.id}
                className="row proj-row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
                // The Projects list opens a project's page, for those who manage it; anyone else gets its secrets.
                href={all && acl.roleIn(p.id) === "Admin" ? `#/projects/${part(p.id)}` : `#/secrets/${part(p.id)}`}
              >
                <PictureAvatar name={p.id} src={p.avatar} shape="square" />
                <span>
                  <b>{p.id}</b>
                  <p>{p.description}</p>
                </span>
                <span className="meta">
                  <span>{plural(p.envs.length, "environment")}</span>
                  <span>{plural(own.length, "secret")}</span>
                  <span>{plural(withAccess, "agent")}</span>
                  <Icon name="arrow" />
                </span>
              </a>
            );
          })}
        </div>
      )}
    </section>
  );
}

function Project({
  db,
  acl,
  id,
  tab,
  env: envParam,
  adding: addName,
}: {
  db: Db;
  acl: Acl;
  id: string;
  tab?: string;
  env?: string;
  /** The address asks for the Add secret form with this name filled in (`…/secrets/<env>/add/<name>`). */
  adding?: string;
}) {
  const p = seed.projects.find((x) => x.id === id);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  // What the row's menu asked the open detail to start with; `n` remounts it when the same row is picked again.
  const [start, setStart] = useState<{ step?: DetailStep; n: number }>({
    n: 0,
  });
  // What the name field holds, so the form can say what the secret will be called before it is saved.
  const [typedName, setTypedName] = useState("");
  // A menu's step opens the row once: cleared after it mounts, so a row that a search hides and shows again opens closed
  // and does not take the focus from the search box.
  useEffect(() => {
    if (start.step) setStart((x) => ({ n: x.n }));
  }, [start.step]);
  const [importing, setImporting] = useState(false);
  const [addingRole, setAddingRole] = useState(false);
  const [addingServer, setAddingServer] = useState(false);
  const [addingDatabase, setAddingDatabase] = useState(false);
  const [adding, setAdding] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<Secret | null>(null);
  const [sharing, setSharing] = useState<Secret | null>(null);
  const role = acl.roleIn(id);
  const canEdit = role !== "Viewer";
  // Adding a role of the company's cloud account is for those who manage the project, where the gateway can use one.
  const cloudRoles = useCloudRoles(role === "Admin");
  // Production on a real workspace (protect_production): its managers and the users given production access write
  // there; anyone else is refused by the API, so the console says so before they type a value. Null while unknown.
  const [prodOk, setProdOk] = useState<boolean | null>(null);
  useEffect(() => {
    if (!seed.live.on || acl.isAdmin || !p) return;
    let on = true;
    const me = [acl.viewer.email, acl.viewer.name];
    send((r) => r.productionAccess(id)).then(
      (a) => {
        const now = Date.now() / 1000;
        if (!on || !a) return;
        const live = a.items.filter((g) => g.expires === null || g.expires > now);
        // Access given to a group, or to a user the console cannot name, may be the viewer's: then the console
        // leaves the button on and lets the API decide.
        const unsure = live.some((g) => g.group || g.who.startsWith("user:"));
        setProdOk(a.canManage || live.some((g) => !g.group && me.includes(g.who)) ? true : unsure ? null : false);
      },
      () => on && setProdOk(null),
    );
    return () => {
      on = false;
    };
  }, [id, acl.isAdmin, acl.viewer.email]);
  const protecting = seed.policies.items.find((x) => x.policy === "protect_production")?.enabled ?? true;
  const locked = (e: string) => seed.live.on && protecting && !!p?.prod.includes(e) && prodOk === false;
  // The form opens once: its address gives way to the environment's own, so a reload or Back does not open it again.
  useEffect(() => {
    if (!addName || !envParam) return;
    const e = decodePart(envParam);
    if (p?.envs.includes(e) && canEdit && !locked(e)) {
      setTypedName(decodePart(addName));
      setAdding(true);
      warmSeal(id, e);
    }
    location.replace(`#/secrets/${part(id)}/secrets/${part(e)}`);
  }, [addName, envParam]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!p || !role)
    return (
      <EmptyState
        kind="no-access"
        title={`There is no project named ${id}, or you were not added to it`}
        action={
          <Button asChild variant="outline">
            <a href="#/secrets">Back to projects</a>
          </Button>
        }
      />
    );
  if (tab === "members") return <ProjectMembers acl={acl} id={id} />;
  if (tab === "environments") return <ProjectEnvironments p={p} />;
  if (tab === "production") return <ProjectProductionAccess p={p} />;
  if (tab === "compare" && !opensByGrantOnly(id))
    return (
      <CompareEnvironments
        key={id}
        p={p}
        secrets={db.secrets}
        canAdd={(e) => canEdit && !locked(e)}
        canManage={role === "Admin"}
      />
    );
  if (tab && !["secrets", "access", "activity", "settings", "sharing"].includes(tab))
    return <ProjectTab key={`${id}/${tab}`} db={db} project={id} tab={tab} sub={envParam} />;
  // Sharing a saved secret is for those who manage the project; anyone in it may share a new value.
  if (tab === "sharing")
    return (
      <Sharing
        key={id}
        project={id}
        secrets={role === "Admin" ? db.secrets.filter((s) => s.project === id && !s.cloudRole) : []}
      />
    );
  if (tab === "access") return <ProjectAccess db={db} id={id} />;
  if (tab === "activity")
    return (
      <section>
        <Head title="Activity" />
        <ActivityLog area="secrets" scope={[id]} />
      </section>
    );
  if (tab === "settings") return <ProjectSettings p={p} db={db} />;
  // A secret lives in an environment: a project with none has nowhere to put one yet.
  if (p.envs.length === 0)
    return (
      <EmptyState
        title={`${id} has no environments yet`}
        action={
          <Button asChild>
            <a href={`#/projects/${part(id)}/settings`}>Add an environment</a>
          </Button>
        }
      >
        A secret lives in an environment, such as development or production. Add one to start.
      </EmptyState>
    );
  // With none named, the project opens where work starts: its first environment that is not production, unless only
  // others hold secrets. Production is opened on purpose.
  const asked = envParam && decodePart(envParam);
  const env = asked && p.envs.includes(asked) ? asked : openingEnv(p, db.secrets);
  const prodLocked = locked(env);
  const rows = db.secrets.filter(
    (s) => s.project === id && s.env === env && s.name.toLowerCase().includes(q.toLowerCase()),
  );
  const patch = (sid: string, f: (s: Secret) => Secret) =>
    db.setSecrets((ss) => ss.map((s) => (s.id === sid ? f(s) : s)));
  // Restricting a secret (PK-3) is for those who manage the project; the API refuses anyone else and says why.
  const canRestrict = role === "Admin";
  const restrict = (s: Secret) =>
    write(
      (r) => r.restrict(s.id, s.project, s.env, !s.restricted),
      () => {
        patch(s.id, (x) => ({ ...x, restricted: !s.restricted }));
        toast.success(s.restricted ? `${s.name} is open to the project again` : `Restricted ${s.name}`, {
          description: s.restricted
            ? "The project's developers and their agents use it again."
            : "Only workspace owners and admins, project admins and users given it on the Grants page reach it.",
        });
      },
      warn,
    );
  // The row leaves the table as soon as the API confirms; the dialog's button spins until then and stays open on a failure.
  const remove = (s: Secret) =>
    send((r) => r.deleteSecret(s.project, s.env, s.id)).then(
      () => {
        db.setSecrets((ss) => ss.filter((x) => x.id !== s.id));
        if (open === s.id) setOpen(null);
        toast.success(`Deleted ${s.name}`, {
          description: `It is gone from ${s.env}.`,
        });
      },
      (e: Error) => {
        if (waitsForApproval(e)) {
          sentForApproval(`${s.name} is deleted`, s.project);
          return;
        }
        toast.error(`${s.name} was not deleted`, { description: e.message });
        throw e;
      },
    );
  // Opens a row on a step its menu picked; with no step, a click toggles the row.
  const show = (sid: string, step?: DetailStep) => {
    setStart((x) => ({ step, n: x.n + 1 }));
    setOpen(step || open !== sid ? sid : null);
  };

  const names = db.secrets.filter((s) => s.project === id && s.env === env).map((s) => s.name);
  const newName = keyName(typedName);
  const badName = !newName || /^\d/.test(newName) || names.includes(newName);
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (saving) return;
    const form = e.currentTarget;
    const name = newName;
    // The value is read once, sent once, and the field is cleared now: the console never keeps what was typed.
    // The name stays, so a failed save only needs the value pasted again.
    // A name already taken is said beside the name, and leaves the value where it is.
    if (badName) return;
    const value = takeSecretValue(form);
    if (!value) return;
    // Sealing loads WebAssembly and the API may be waking up: say so at once, then turn the same toast into the result.
    setSaving(true);
    const busy = toast.loading(`Encrypting and saving ${name}…`);
    send((r) => r.addSecret(id, env, name, value)).then(
      (newId) => {
        db.setSecrets((ss) => [
          {
            id: newId ?? `sec_new_${ss.length}`,
            project: id,
            env,
            name,
            version: 1,
            updated: NOW,
            lastUsed: null,
            grants: [],
          },
          ...ss,
        ]);
        toast.success(`Saved ${name}`, {
          id: busy,
          description: `Encrypted in ${env}. Let an agent use it from Agent Gateway.`,
        });
        setSaving(false);
        setAdding(false);
      },
      (err: Error) => {
        if (waitsForApproval(err)) {
          // Its name is there already, with no value yet.
          const made = seed.secrets.find((s) => s.project === id && s.env === env && s.name === name);
          if (made) db.setSecrets((ss) => [made, ...ss.filter((x) => x.id !== made.id)]);
          sentForApproval(`${name} gets its value`, id, busy);
          setSaving(false);
          setAdding(false);
          return;
        }
        toast.error(`${name} was not saved`, {
          id: busy,
          description: err.message,
        });
        setSaving(false);
        (form.elements.namedItem("value") as HTMLElement | null)?.focus();
      },
    );
  };

  return (
    <section>
      <Head
        title="Secrets"
        tools={
          <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-72 [&_[data-slot=input]]:pl-9 max-[860px]:flex-1 max-[860px]:basis-full max-[860px]:[&_[data-slot=input]]:w-full">
            <span className="sr-only">Find a secret</span>
            <Icon name="search" />
            <Input type="search" placeholder="Find a secret" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
        }
      >
        <Button
          type="button"
          variant="outline"
          onClick={() => {
            setImporting(true);
            warmSeal(id, env);
          }}
          disabled={importing || !canEdit || prodLocked}
          title={
            role === "Viewer"
              ? "Viewers cannot import secrets"
              : prodLocked
                ? `${env} is a production environment. The workspace owner or the project's admin can give you production access.`
                : undefined
          }
        >
          <Icon name="upload" />
          Import
        </Button>
        {cloudRoles && (
          <Button
            type="button"
            variant="outline"
            onClick={() => setAddingRole(true)}
            disabled={addingRole || prodLocked}
          >
            <Icon name="aws" />
            Add cloud role
          </Button>
        )}
        {role === "Admin" && acl.can("bindings.manage") && (
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setAddingDatabase(true);
              warmSeal(id, env);
            }}
            disabled={addingDatabase || prodLocked}
          >
            <Icon name="db" />
            Add database
          </Button>
        )}
        {role === "Admin" && acl.can("bindings.manage") && (
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setAddingServer(true);
              warmSeal(id, env);
            }}
            disabled={addingServer || prodLocked}
          >
            <Icon name="server" />
            Add SSH server
          </Button>
        )}
        <Button
          type="button"
          onClick={() => {
            setAdding(true);
            setTypedName("");
            warmSeal(id, env);
          }}
          disabled={adding || !canEdit || prodLocked}
          title={
            role === "Viewer"
              ? "Viewers cannot add secrets"
              : prodLocked
                ? `${env} is a production environment. The workspace owner or the project's admin can give you production access.`
                : undefined
          }
        >
          <Icon name="plus" />
          Add secret
        </Button>
      </Head>
      <EnvironmentSwitcher
        className="mb-4"
        project={id}
        environments={p.envs.map((name) => ({
          name,
          secrets: db.secrets.filter((s) => s.project === id && s.env === name).length,
          production: p.prod.includes(name),
        }))}
        value={env}
        onValueChange={(v) => {
          location.hash = `#/secrets/${part(id)}/secrets/${part(v)}`;
          setOpen(null);
        }}
      />
      {/* A disabled button shows no tooltip, so the reason is written out. */}
      {(role === "Viewer" || prodLocked) && (
        <p className="small mb-3 text-muted-foreground" role="note">
          {role === "Viewer"
            ? "You can view this project's secrets but not add or import them: viewers only read."
            : `${env} is a production environment, so adding and importing need production access. The workspace owner or the project's admin can give it to you.`}
        </p>
      )}

      <ImportSecrets
        open={importing}
        onClose={() => setImporting(false)}
        project={id}
        env={env}
        existing={
          new Map(
            db.secrets
              .filter((s) => s.project === id && s.env === env)
              .map((s) => [s.name, { id: s.id, version: s.version, cloudRole: s.cloudRole }]),
          )
        }
        onImported={(done) =>
          db.setSecrets((ss) => {
            const next = ss.map((s) => {
              const d = done.find((x) => !x.isNew && x.id === s.id);
              return d ? { ...s, version: d.version, updated: NOW } : s;
            });
            const added = done
              .filter((x) => x.isNew)
              .map((x, n) => ({
                id: x.id ?? `sec_new_${ss.length + n}`,
                project: id,
                env,
                name: x.name,
                version: x.version,
                updated: NOW,
                lastUsed: null,
                grants: [],
              }));
            return [...added, ...next];
          })
        }
      />
      {addingRole && (
        <AddCloudRole
          project={id}
          env={env}
          taken={names}
          onClose={() => setAddingRole(false)}
          onAdded={(name, newId) => {
            const sid = newId ?? `sec_new_${db.secrets.length}`;
            const made = {
              id: sid,
              project: id,
              env,
              name,
              version: 0,
              updated: NOW,
              lastUsed: null,
              cloudRole: true,
            };
            db.setSecrets((ss) => [{ ...made, grants: [] }, ...ss]);
            setAddingRole(false);
            setQ("");
            setOpen(sid);
            toast.success(`Added ${name}`, {
              description: "Now set up your cloud to trust Locksmith.",
            });
          }}
        />
      )}
      {addingServer && (
        <AddSshServer
          project={id}
          env={env}
          taken={names}
          onClose={() => setAddingServer(false)}
          onAdded={(name, newId, waits) => {
            const sid = newId ?? `sec_new_${db.secrets.length}`;
            const made = {
              id: sid,
              project: id,
              env,
              name,
              version: waits ? 0 : 1,
              updated: NOW,
              lastUsed: null,
            };
            db.setSecrets((ss) => [{ ...made, grants: [] }, ...ss]);
            setAddingServer(false);
            setQ("");
            setOpen(sid);
            toast.success(`Added ${name}`, {
              description: waits
                ? "Its key waits for approval. Then give agents access to it."
                : "Now give agents access to it.",
            });
          }}
        />
      )}
      {addingDatabase && (
        <AddDatabase
          project={id}
          env={env}
          taken={names}
          onClose={() => setAddingDatabase(false)}
          onAdded={(name, newId, waits) => {
            const sid = newId ?? `sec_new_${db.secrets.length}`;
            const made = {
              id: sid,
              project: id,
              env,
              name,
              version: waits ? 0 : 1,
              updated: NOW,
              lastUsed: null,
            };
            db.setSecrets((ss) => [{ ...made, grants: [] }, ...ss]);
            setAddingDatabase(false);
            setQ("");
            setOpen(sid);
            toast.success(`Added ${name}`, {
              description: waits
                ? "Its password waits for approval. Then give agents access to it."
                : "Now give agents access to it.",
            });
          }}
        />
      )}
      {adding && (
        <Modal onClose={() => !saving && setAdding(false)}>
          <form className="contents" onSubmit={add} aria-label="Add secret" aria-busy={saving}>
            <ModalHeader>
              <ModalTitle>Add a secret to {env}</ModalTitle>
              <ModalDescription>
                The value is encrypted in this browser before it is sent. After you save it, nobody can read it back
                here: not you, not an agent. It can only be replaced by a new version.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              {/* While it saves, the name can neither change nor count as taken by the secret being made. */}
              <KeyNameField
                inert={saving}
                value={typedName}
                onValueChange={setTypedName}
                environment={env}
                taken={saving ? [] : names}
                onNewVersion={(name) => {
                  const there = db.secrets.find((s) => s.project === id && s.env === env && s.name === name);
                  setAdding(false);
                  setQ("");
                  if (there) show(there.id, "rotate");
                }}
              />
              <SecretValueField busy={saving} />
            </ModalBody>
            <ModalFooter>
              <Button variant="ghost" type="button" disabled={saving} onClick={() => setAdding(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={saving || (typedName !== "" && badName)}>
                {saving && <Spinner />}
                {saving ? "Saving…" : "Save secret"}
              </Button>
            </ModalFooter>
          </form>
        </Modal>
      )}

      {rows.length === 0 ? (
        q ? (
          <EmptyState kind="no-results" title={`No secret matches “${q}”`}>
            Nothing in {env} has that name.
          </EmptyState>
        ) : (
          <EmptyState title={`No secrets in ${env} yet`}>
            Add one, then let an agent use it from Agent Gateway.
          </EmptyState>
        )
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Version</TableHead>
                <TableHead>Updated</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead className="w-12">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((s) => (
                <Fragment key={s.id}>
                  <TableRow data-state={open === s.id ? "selected" : undefined}>
                    <TableCell>
                      <Button
                        variant="ghost"
                        type="button"
                        className="cell-btn"
                        aria-expanded={open === s.id}
                        onClick={() => show(s.id)}
                      >
                        <Icon name="arrow" />
                        {s.name}
                      </Button>
                      {s.restricted && (
                        <Badge variant="outline" className="ml-2" title="Only those given it reach it">
                          Restricted
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      {s.cloudRole ? <Badge variant="outline">Cloud role</Badge> : <Version n={s.version} />}
                    </TableCell>
                    <TableCell>
                      <When at={s.updated} />
                    </TableCell>
                    <TableCell className={s.lastUsed === null ? "text-muted-foreground" : undefined}>
                      <When at={s.lastUsed} />
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        name={s.name}
                        actions={[
                          {
                            label: open === s.id ? "Hide details" : "Details",
                            run: () => show(s.id),
                          },
                          ...(canEdit && !s.cloudRole
                            ? [
                                {
                                  label: "New version",
                                  run: () => show(s.id, "rotate"),
                                },
                              ]
                            : []),
                          ...(canRestrict
                            ? [
                                {
                                  label: s.restricted ? "Open to the project" : "Restrict",
                                  run: () => restrict(s),
                                },
                                {
                                  label: "Give access",
                                  run: () => (location.hash = "#/access/grants/~users"),
                                },
                                ...(s.cloudRole
                                  ? []
                                  : [
                                      {
                                        label: "Share by link",
                                        run: () => setSharing(s),
                                      },
                                    ]),
                              ]
                            : []),
                          // Whoever manages the project has it all already.
                          ...(canRestrict
                            ? []
                            : [
                                {
                                  label: "Ask for access",
                                  run: () => (location.hash = `#/approvals/ask/${part(s.id)}`),
                                },
                              ]),
                          ...(canEdit
                            ? [
                                {
                                  label: "Delete",
                                  run: () => setDeleting(s),
                                  danger: true,
                                },
                              ]
                            : []),
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                  {open === s.id && (
                    <TableRow className="detail hover:bg-transparent">
                      <TableCell colSpan={5} className="p-0 whitespace-normal">
                        {s.cloudRole ? (
                          <div className="bg-muted/40 px-6 py-5">
                            <CloudRoleSetup s={s} />
                          </div>
                        ) : (
                          <SecretDetail
                            key={start.n}
                            s={s}
                            db={db}
                            canEdit={canEdit}
                            start={start.step}
                            patch={(f) => patch(s.id, f)}
                            onDelete={() => setDeleting(s)}
                            onShare={canRestrict ? () => setSharing(s) : undefined}
                          />
                        )}
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <ConfirmDialog
        danger
        open={deleting !== null}
        onClose={() => setDeleting(null)}
        onConfirm={() => (deleting ? remove(deleting) : undefined)}
        title={deleting ? `Delete ${deleting.name} from ${deleting.env}?` : ""}
        confirmLabel="Delete secret"
        confirmText={deleting?.name}
      >
        <div className="grid gap-3">
          {deleting && <SecretUsages project={deleting.project} env={deleting.env} secretId={deleting.id} />}
          <p>
            Every version is removed and any agent that uses it is refused from its next call. This cannot be undone
            here.
          </p>
        </div>
      </ConfirmDialog>
      {sharing && <ShareSheet open onClose={() => setSharing(null)} secrets={[]} secret={sharing} />}
    </section>
  );
}

type DetailStep = "rotate";

/** The environment a project opens on when the address names none. */
function openingEnv(p: Pick<seed.Project, "id" | "envs" | "prod">, secrets: Pick<Secret, "project" | "env">[]) {
  const order = [...p.envs.filter((e) => !p.prod.includes(e)), ...p.envs.filter((e) => p.prod.includes(e))];
  return order.find((e) => secrets.some((s) => s.project === p.id && s.env === e)) ?? order[0]!;
}

/** A secret's current version; one made without a value (through the hub MCP) has none yet. */
const Version = ({ n }: { n: number }) =>
  n > 0 ? (
    <span className="mono">v{n}</span>
  ) : (
    <Badge variant="outline" title="Add a version to give it a value">
      No value yet
    </Badge>
  );

/** A secret's row, opened: its versions, a new version, and delete. Never a value: nobody can read one back here. */
function SecretDetail({
  s,
  db,
  canEdit,
  start,
  patch,
  onDelete,
  onShare,
}: {
  s: Secret;
  db: Db;
  canEdit: boolean;
  start?: DetailStep;
  patch: (f: (s: Secret) => Secret) => void;
  onDelete: () => void;
  /** Share the current version by link: owners, admins and the project's admins only. */
  onShare?: () => void;
}) {
  const [rotating, setRotating] = useState(canEdit && start === "rotate");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();
  // From the API when it answers; until then (and on sample data) the versions the row already knows.
  const [versions, setVersions] = useState<{ version: number; at: number | null }[] | null>(null);
  useEffect(() => {
    if (!isLive()) return;
    let on = true;
    send((r) => r.versions(s.project, s.env, s.id)).then(
      (v) => on && v && setVersions(v),
      () => undefined,
    );
    return () => {
      on = false;
    };
  }, [s.project, s.env, s.id]);
  // The sealer and the environment's seal key load while the value is pasted, so Save only waits for the write.
  useEffect(() => {
    if (rotating) warmSeal(s.project, s.env);
  }, [rotating, s.project, s.env]);

  const shown =
    versions ??
    Array.from({ length: s.version }, (_, i) => ({
      version: s.version - i,
      at: i ? null : s.updated,
    }));
  const next = s.version + 1;
  const [bindings] = useBindings();
  const database = bindings.find((b) => b.kind === "pg" && b.spec.secret_id === s.id);
  // "Restore this version": the older value comes back as a new version on top; nothing is rewritten.
  const [restoring, setRestoring] = useState<number | null>(null);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreError, setRestoreError] = useState<string>();
  const closeRestore = () => {
    if (restoreBusy) return;
    setRestoring(null);
    setRestoreError(undefined);
  };
  const restore = (from: number) => {
    setRestoreBusy(true);
    setRestoreError(undefined);
    send((r) => r.restoreVersion(s.project, s.env, s.id, from)).then(
      (version) => {
        const v = version ?? next;
        patch((x) => ({ ...x, version: v, updated: NOW }));
        setVersions((vs) => (vs ? [{ version: v, at: NOW }, ...vs.filter((x) => x.version !== v)] : vs));
        setRestoreBusy(false);
        setRestoring(null);
        db.say(`${s.name} is now v${v}, with the value of v${from}`);
      },
      (err: Error) => {
        setRestoreBusy(false);
        if (waitsForApproval(err)) {
          setRestoring(null);
          sentForApproval(`v${from} of ${s.name} comes back`, s.project);
          return;
        }
        setRestoreError(`v${from} was not restored: ${err.message}`);
      },
    );
  };

  const save = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (saving) return;
    // Read once, sent once, and the field is cleared now: the console never keeps what was typed.
    const form = e.currentTarget;
    const value = takeSecretValue(form);
    if (!value) {
      setError("Paste the new value first.");
      form.querySelector("textarea")?.focus();
      return;
    }
    setError(undefined);
    setSaving(true);
    send((r) => r.newVersion(s.project, s.env, s.id, s.version, value)).then(
      (version) => {
        const v = version ?? next;
        patch((x) => ({ ...x, version: v, updated: NOW }));
        setVersions((vs) => (vs ? [{ version: v, at: NOW }, ...vs.filter((x) => x.version !== v)] : vs));
        setSaving(false);
        setRotating(false);
        db.say(`${s.name} is now v${v}`);
      },
      (err: Error) => {
        setSaving(false);
        if (waitsForApproval(err)) {
          setRotating(false);
          sentForApproval(`${s.name} gets its new value`, s.project);
          return;
        }
        setError(`v${next} was not saved: ${err.message} Paste the value again to retry.`);
      },
    );
  };

  return (
    <div className="flex flex-col gap-5 bg-muted/40 px-6 py-5">
      {database && <DatabaseOfSecret b={database} canTest={can("bindings.manage")} />}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="m-0 text-sm font-semibold">Versions</h3>
          <p className="m-0 text-[13px] text-muted-foreground">
            Agents get the current version unless they ask for an older one by number. Older versions are kept.
          </p>
        </div>
        <div className="flex gap-2">
          {onShare && (
            <Button variant="outline" size="sm" type="button" onClick={onShare}>
              <Icon name="share" />
              Share by link
            </Button>
          )}
          {canEdit && !rotating && (
            <Button variant="outline" size="sm" type="button" onClick={() => setRotating(true)}>
              <Icon name="rotate" />
              New version
            </Button>
          )}
        </div>
      </div>

      {rotating && (
        <Modal
          onClose={() => {
            if (saving) return;
            setRotating(false);
            setError(undefined);
          }}
        >
          <form
            noValidate
            className="contents"
            onSubmit={save}
            aria-label={`New version of ${s.name}`}
            aria-busy={saving}
          >
            <ModalHeader icon={<Icon name="key" />}>
              <ModalTitle>New version of {s.name}</ModalTitle>
              <ModalDescription>
                Saved as v{next} in {s.env}, the new current version. v{s.version} and every older version stay in the
                history, and agents get v{next} from their next call.
              </ModalDescription>
            </ModalHeader>
            <ModalBody>
              <SecretValueField
                label={`Value for v${next}`}
                placeholder="Paste the new value"
                error={error}
                busy={saving}
                autoFocus
                onEdit={() => error && setError(undefined)}
              />
            </ModalBody>
            <ModalFooter>
              <Button
                variant="ghost"
                type="button"
                disabled={saving}
                onClick={() => {
                  setRotating(false);
                  setError(undefined);
                }}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={saving}>
                {saving && <Spinner />}
                {saving ? `Saving v${next}…` : `Save v${next}`}
              </Button>
            </ModalFooter>
          </form>
        </Modal>
      )}

      {restoring !== null && (
        <Modal onClose={closeRestore}>
          <ModalHeader icon={<Icon name="key" />}>
            <ModalTitle>
              Restore v{restoring} of {s.name}
            </ModalTitle>
            <ModalDescription>
              The value of v{restoring} is saved again as v{next}, the new current version. v{s.version} and every older
              version stay in the history.
            </ModalDescription>
          </ModalHeader>
          <ModalBody className="grid gap-3 text-[13px]">
            <p className="m-0 text-muted-foreground">
              Agents get v{next} from now on, unless they ask for a version by number. The value is never shown, and the
              restore is recorded in Activity.
            </p>
            {restoreError && (
              <p role="alert" className="m-0 text-destructive">
                {restoreError}
              </p>
            )}
          </ModalBody>
          <ModalFooter>
            <Button variant="outline" type="button" disabled={restoreBusy} onClick={closeRestore}>
              Cancel
            </Button>
            <Button type="button" disabled={restoreBusy} onClick={() => restore(restoring)}>
              {restoreBusy && <Spinner />}
              {restoreBusy ? `Restoring as v${next}…` : `Restore as v${next}`}
            </Button>
          </ModalFooter>
        </Modal>
      )}

      <ol className="m-0 list-none overflow-hidden rounded-lg border border-border bg-card p-0">
        {shown.slice(0, 5).map((v, i) => (
          <li
            key={v.version}
            className="flex min-h-11 items-center gap-3 border-t border-border px-4 text-[13px] first:border-t-0"
          >
            <span className="mono w-10 font-semibold">v{v.version}</span>
            {i === 0 ? <Badge variant="secondary">Current</Badge> : null}
            <span className="ml-auto text-muted-foreground">
              {v.at !== null ? `Saved ${ago(v.at)}` : isLive() ? "" : "Earlier"}
            </span>
            {canEdit && i > 0 && (
              <Button
                variant="ghost"
                size="sm"
                type="button"
                aria-label={`Restore v${v.version}`}
                onClick={() => setRestoring(v.version)}
              >
                <Icon name="rotate" />
                Restore
              </Button>
            )}
          </li>
        ))}
        {shown.length > 5 && (
          <li className="border-t border-border px-4 py-2.5 text-[13px] text-muted-foreground">
            And {plural(shown.length - 5, "older version")}.
          </li>
        )}
      </ol>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
        <p className="m-0 flex items-center gap-2 text-[13px] text-muted-foreground">
          <Icon name="lock" />
          Nobody can read a value back here, not you and not an agent. It can only be replaced.
        </p>
        {canEdit && (
          <Button variant="ghost" size="sm" type="button" className="text-(--destructive-text)" onClick={onDelete}>
            <Trash2 />
            Delete secret
          </Button>
        )}
      </div>
    </div>
  );
}

/** Everything known about an agent, as label and value rows of the Agents page's details. */
/** The label-and-value grid of an agent's facts in its side panel. */
const FACTS =
  "m-0 grid grid-cols-[104px_minmax(0,1fr)] gap-x-3.5 gap-y-1.5 sm:grid-cols-[130px_minmax(0,1fr)] text-[13px] [&>dd]:m-0 [&>dd]:wrap-anywhere [&>dt]:text-muted-foreground";

/**
 * An agent's facts in its side panel, in two parts: what it is (`about`: its kind, sign-in and client) and where and when
 * it was seen (`activity`: its connection, addresses and calls), so the long technical lines sit apart from the summary.
 */
function AgentProfileFacts({ p, part }: { p: AgentProfile; part: "about" | "activity" }) {
  const at = (iso: string | null) => (iso ? ago(Math.floor(Date.parse(iso) / 1000)) : null);
  const all: [string, React.ReactNode][] = [
    [
      "Type",
      p.type === "person"
        ? `A user's agent: it acts with ${p.person?.email ?? "their"} access`
        : "Agent identity: it has only the grants given to it",
    ],
    [
      "Signs in with",
      {
        oauth: "Sign-in from its MCP client",
        enrollment_secret: "An access key",
        workload_identity: "A workload identity",
      }[p.credential],
    ],
    [
      "Client",
      p.product ? [p.mcp?.title ?? p.product, p.mcp?.version && `v${p.mcp.version}`].filter(Boolean).join(" ") : null,
    ],
    ["MCP client", p.mcp?.name ? <span className="mono">{p.mcp.name}</span> : null],
    ["Protocol", p.mcp?.protocol_version ? <span className="mono">{p.mcp.protocol_version}</span> : null],
    ["Features", p.mcp?.capabilities.length ? p.mcp.capabilities.join(", ") : null],
    [
      "Registered as",
      p.registration
        ? [p.registration.name, p.registration.software_id, p.registration.software_version].filter(Boolean).join(" · ")
        : null,
    ],
    ["Returns to", p.registration?.returns_to ?? null],
  ];
  const seen: [string, React.ReactNode][] = [
    [
      "Connected",
      p.connected ? [at(p.connected.at), p.connected.timezone, p.connected.location].filter(Boolean).join(" · ") : null,
    ],
    ["From browser", p.connected?.user_agent ? <span className="mono">{p.connected.user_agent}</span> : null],
    ["From address", p.connected?.ip ? <span className="mono">{p.connected.ip}</span> : null],
    ["First seen", at(p.usage.first_seen_at)],
    ["Last seen", at(p.usage.last_seen_at) ?? "Not yet"],
    ["Calls", p.usage.calls.toLocaleString()],
    [
      "Last address",
      (p.usage.last_ip ?? p.mcp?.ip) ? <span className="mono">{p.usage.last_ip ?? p.mcp?.ip}</span> : null,
    ],
    [
      "Last User-Agent",
      (p.usage.last_user_agent ?? p.mcp?.user_agent) ? (
        <span className="mono">{p.usage.last_user_agent ?? p.mcp?.user_agent}</span>
      ) : null,
    ],
  ];
  const rows = part === "about" ? all : seen;
  return (
    <>
      {rows
        .filter(([, v]) => v !== null && v !== undefined && v !== "")
        .map(([k, v]) => (
          <Fragment key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </Fragment>
        ))}
    </>
  );
}

/**
 * The agent's sessions of the last day in its side panel, live first, each linking to the session page with what the
 * agent did in it.
 */
function AgentSessions({ db, agent }: { db: Db; agent: string }) {
  const ss = db.sessions
    .filter((s) => s.agent === agent)
    .sort((x, y) => Number(y.state === "active") - Number(x.state === "active") || y.started - x.started);
  return (
    <section aria-labelledby="agent-sessions" className="grid gap-3 border-t border-border p-4 text-[13px]">
      <header className="grid gap-0.5">
        <h3 id="agent-sessions" className="m-0 flex items-center gap-2 text-[14px] font-semibold">
          Sessions
          <Badge variant="secondary">{ss.length}</Badge>
        </h3>
        <p className="m-0 text-muted-foreground">
          {ss.length === 0 ? "No session in the last day." : "The last day. Open one to see each call it made."}
        </p>
      </header>
      {ss.length > 0 && (
        <ul
          className="m-0 grid max-h-[240px] list-none grid-cols-[minmax(0,1fr)] gap-1 overflow-y-auto p-0"
          aria-label={`Sessions of ${agent}`}
        >
          {ss.map((s) => (
            <li key={s.id}>
              <a
                href={`#/access/sessions/${encodeURIComponent(s.id)}`}
                className="flex items-center gap-2 rounded-[10px] border border-border px-3 py-2 text-foreground no-underline hover:bg-accent"
              >
                {s.state === "active" && <LiveDot label="Live" className="shrink-0" />}
                {!s.project && s.kind ? (
                  <KindIcon kind={s.kind} className="size-3.5 shrink-0 text-muted-foreground" />
                ) : null}
                <span className="min-w-0 flex-1 truncate">
                  {s.project
                    ? `${s.secrets.join(", ")} in ${s.project} / ${s.env}`
                    : (SESSION_KIND[s.kind ?? ""] ?? s.kind ?? s.secrets.join(", "))}
                </span>
                <span className="shrink-0 text-muted-foreground">
                  {s.state === "active" ? `started ${ago(s.started)}` : `${s.state} ${ago(sessionEnd(s))}`}
                </span>
                <ArrowRight className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
              </a>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

type AccessFilter = "all" | "soon" | "none";
const ACCESS_FILTERS: [AccessFilter, string][] = [
  ["all", "All"],
  ["soon", "Expiring soon"],
  ["none", "No expiry"],
];

/**
 * What an agent can use, in its side panel: search, a quick filter by expiry, and the secrets grouped by project and
 * environment under sticky headers, in a list that scrolls on its own. Each row says when access ends and when the
 * secret was last used; its menu revokes access (after a confirmation) or opens the Grants page filtered to the agent.
 */
function AgentGrants({ db, agent }: { db: Db; agent: string }) {
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<AccessFilter>("all");
  const [revoking, setRevoking] = useState<Secret | null>(null);
  const expiresOf = (s: Secret) => s.grants.find((g) => g.agent === agent)?.expires ?? null;
  const soon = (s: Secret) => {
    const e = expiresOf(s);
    return e !== null && e - NOW < 86400;
  };
  const gs = db.secrets.filter((s) => s.grants.some((g) => g.agent === agent));
  const count: Record<AccessFilter, number> = {
    all: gs.length,
    soon: gs.filter(soon).length,
    none: gs.filter((s) => expiresOf(s) === null).length,
  };
  const needle = q.trim().toLowerCase();
  const found = gs
    .filter((s) => (filter === "soon" ? soon(s) : filter === "none" ? expiresOf(s) === null : true))
    .filter((s) => !needle || `${s.name} ${s.project} ${s.env}`.toLowerCase().includes(needle))
    .sort((x, y) => `${x.project}/${x.env}/${x.name}`.localeCompare(`${y.project}/${y.env}/${y.name}`));
  const groups = new Map<string, Secret[]>();
  for (const s of found)
    groups.set(`${s.project}\u0000${s.env}`, [...(groups.get(`${s.project}\u0000${s.env}`) ?? []), s]);
  const grantsHref = `#/access/grants/${encodeURIComponent(agent)}`;
  const revoke = (s: Secret) =>
    write(
      (r) => r.revoke(s.id, agent),
      () => {
        db.setSecrets((ss) =>
          ss.map((x) => (x.id === s.id ? { ...x, grants: x.grants.filter((g) => g.agent !== agent) } : x)),
        );
        db.say(`${agent} can no longer use ${s.name} in ${s.project}/${s.env}`);
      },
      warn,
    );
  return (
    <section aria-labelledby="agent-access" className="grid gap-3 border-t border-border p-4 text-[13px]">
      <header className="flex items-center justify-between gap-3">
        <div className="grid gap-0.5">
          <h3 id="agent-access" className="m-0 flex items-center gap-2 text-[14px] font-semibold">
            Secret access
            <Badge variant="secondary">{gs.length}</Badge>
          </h3>
          <p className="m-0 text-muted-foreground">
            {gs.length === 0
              ? "No secrets yet."
              : `Through Locksmith, across ${plural(new Set(gs.map((s) => s.project)).size, "project")}. It never sees a value.`}
          </p>
        </div>
        <Button asChild variant="outline" size="sm">
          <a href={grantsHref}>Manage</a>
        </Button>
      </header>
      {gs.length === 0 ? (
        <EmptyState kind="first-use" title="This agent can't use any secret yet">
          Open a secret in Secrets, or go to <a href={grantsHref}>Grants</a>, and give this agent access.
        </EmptyState>
      ) : (
        <>
          <div className="grid gap-2">
            <InputGroup>
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                type="search"
                aria-label="Search this agent's secrets"
                placeholder="Search secrets, projects or environments"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </InputGroup>
            <ToggleGroup type="single" value={filter} aria-label="Filter by expiry" className="justify-self-start">
              {ACCESS_FILTERS.map(([k, label]) => (
                <ToggleGroupItem key={k} size="sm" value={k} onClick={() => setFilter(k)} disabled={count[k] === 0}>
                  {label}
                  <span className="n">{count[k]}</span>
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          </div>
          {found.length === 0 ? (
            <p className="m-0 rounded-[10px] border border-dashed border-border p-4 text-center text-muted-foreground">
              Nothing matches{needle ? ` "${q.trim()}"` : ""}.{" "}
              <Button
                variant="link"
                size="sm"
                type="button"
                className="h-auto p-0"
                onClick={() => {
                  setQ("");
                  setFilter("all");
                }}
              >
                Clear search
              </Button>
            </p>
          ) : (
            <div className="max-h-[360px] overflow-y-auto rounded-[12px] border border-border bg-card">
              {[...groups].map(([key, ss]) => {
                const [project, env] = key.split("\u0000");
                return (
                  <div key={key} role="group" aria-label={`${project} / ${env}`}>
                    <div className="sticky top-0 z-[1] flex items-center justify-between border-b border-border bg-muted px-3 py-1.5 text-[12px] font-medium text-muted-foreground">
                      <span>
                        <span className="text-foreground">{project}</span> / {env}
                      </span>
                      <span>{ss.length}</span>
                    </div>
                    <ul className="m-0 list-none p-0">
                      {ss.map((s) => {
                        const e = expiresOf(s);
                        return (
                          <li
                            key={s.id}
                            className="flex items-center gap-3 border-b border-border px-3 py-2 last:border-b-0 hover:bg-accent/50"
                          >
                            <KeyRound className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                            <span className="grid min-w-0 flex-1 gap-0.5">
                              <span className="mono truncate text-[13px]" title={s.name}>
                                {s.name}
                              </span>
                              <span className="small text-muted-foreground">
                                {s.lastUsed === null ? "Not used yet" : `Used ${ago(s.lastUsed)}`}
                              </span>
                            </span>
                            <span
                              className={cn(
                                "small shrink-0 whitespace-nowrap",
                                soon(s) ? "text-(--warning-text)" : "text-muted-foreground",
                              )}
                            >
                              {until(e)}
                            </span>
                            <RowActions
                              name={s.name}
                              actions={[
                                {
                                  label: "Open in Grants",
                                  run: () => (location.hash = grantsHref),
                                },
                                {
                                  label: "Revoke access",
                                  run: () => setRevoking(s),
                                  danger: true,
                                },
                              ]}
                            />
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
      <ConfirmDialog
        danger
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        onConfirm={() => (revoking ? revoke(revoking) : undefined)}
        title={revoking ? `Stop ${agent} from using ${revoking.name}?` : ""}
        confirmLabel="Revoke access"
      >
        {revoking
          ? `${agent} is refused from its next call that needs ${revoking.name} in ${revoking.project}/${revoking.env}. The secret itself is not changed.`
          : ""}
      </ConfirmDialog>
    </section>
  );
}

/** "via locksmith plugin" for an agent whose client named itself with a note, else null. */
const viaOf = (name: string) => {
  const v = agentLabel(name).via;
  return v ? `via ${v}` : null;
};

/** An agent's second line: its client and version, and the plugin it came through (the user's email is in its name). */
/** A user's agent signs in from its MCP client; any other is a service with an access key or a workload identity. */
const isUserAgent = (a: Agent) => a.profile?.type === "person" || (!a.profile && a.icon === "s_claude");

/** An agent's logo for the title of a window about it. */
const agentIcon = (a: Agent) => (
  <AgentLogo logo={agentLogoOf(a)} name={a.name} type={a.profile?.type ?? "agent_identity"} />
);

const lineOf = (a: Agent) =>
  [a.machine, viaOf(a.name), a.profile ? null : a.description].filter(Boolean).join(" · ") || a.description;

export function Agents({ db }: { db: Db }) {
  // `#/access/agents/<name>` (from the Grants page) opens that agent's side panel.
  const [open, setOpen] = useState<string | null>(() => {
    try {
      return decodeURIComponent(location.hash.split("/")[3] ?? "") || null;
    } catch {
      return null;
    }
  });
  const [adding, setAdding] = useState(false);
  const [once, setOnce] = useState<string | null>(null);
  // The real access key (enrollment secret), held only while its panel is open. On sample data there is none.
  const [enroll, setEnroll] = useState<string | null>(null);
  // The agent whose authentication revoke (a user's agent) or key reset (a service) waits for its confirmation.
  const [signingOut, setSigningOut] = useState<string | null>(null);
  // The agent whose removal waits for its confirmation: removing one cannot be undone.
  const [removing, setRemoving] = useState<string | null>(null);
  const remove = () => {
    const it = db.agents.find((x) => x.name === removing);
    if (!it) return;
    write(
      (r) => r.deleteAgent(it.name),
      () => {
        setOpen(null);
        db.setAgents((as) => as.filter((x) => x !== it));
        db.say(`Removed ${it.name}`);
      },
      warn,
    );
  };
  const leaving = db.agents.find((x) => x.name === signingOut);
  // Both replace the agent's enrollment secret, which is also a user's agent's refresh token: a user's agent then has
  // to sign in again, so its live sessions end too and no new key is shown; a service gets its new key once.
  const signOut = async () => {
    // A service's new key is shown once and its old one stops working, so the code that shows it has to be here first.
    try {
      if (leaving && !isUserAgent(leaving)) await AgentKey.fetch();
    } catch {
      const m =
        "The console could not load the page that shows the new key, so nothing was changed. Reload and try again.";
      warn(m);
      throw new Error(m);
    }
    await new Promise<void>((done, fail) =>
      write(
        (r) => r.rotateEnrollment(signingOut ?? ""),
        (secret) => {
          const name = signingOut ?? "";
          const it = db.agents.find((x) => x.name === name);
          setOpen(null);
          if (it && isUserAgent(it)) {
            const ids = db.sessions.filter((s) => s.agent === name && seed.isOpen(s)).map((s) => s.id);
            if (ids.length) db.revoke(ids);
            db.say(
              `Revoked the authentication of ${agentTitle(name, it)}. Its user signs in again from the client to use it.`,
            );
          } else {
            setEnroll(secret ?? null);
            setOnce(name);
          }
          done();
        },
        (m) => {
          warn(m);
          fail(new Error(m));
        },
      ),
    );
  };
  const grantsOf = (name: string) => db.secrets.filter((s) => s.grants.some((g) => g.agent === name));
  // Only owners and admins enroll an agent, give it a new key or remove it; the API refuses anyone else at the end.
  const enrolls = can("agents.manage");
  // The one a member connected from their own client is theirs to block, sign out and remove.
  const own = (a: Agent) => a.profile?.person !== undefined && a.profile.person?.email === seed.viewer()?.email;
  const signedIn = (a: Agent) => a.lastSeen !== null || db.sessions.some((s) => s.agent === a.name);
  // A service that never signed in has no key in use yet: the button makes its first one.
  const firstKey = (a: Agent | undefined) => a !== undefined && !isUserAgent(a) && !signedIn(a);
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<FilterValue>({});
  const isLiveAgent = (name: string) => db.sessions.some((s) => s.agent === name && s.state === "active");
  const statusOf = (a: Agent) => (blockOf(a) ? "Blocked" : isLiveAgent(a.name) ? "Live" : "Idle");
  const options = (f: (a: Agent) => string) => [...new Set(db.agents.map(f))].sort();
  const shown = db.agents.filter((a) => {
    const pick = (k: string, v: string) => !filters[k]?.length || filters[k]!.includes(v);
    if (!pick("person", personOf(a))) return false;
    if (!pick("type", a.profile?.type === "person" ? AGENT_TYPE.person : AGENT_TYPE.agent_identity)) return false;
    if (!pick("client", a.profile?.product || "Unknown")) return false;
    if (!pick("status", statusOf(a))) return false;
    if (!q) return true;
    return [a.name, a.description, a.machine, a.profile?.person?.email ?? "", a.profile?.product ?? ""]
      .join(" ")
      .toLowerCase()
      .includes(q.toLowerCase());
  });
  // The agent whose side panel is open.
  const chosen = db.agents.find((x) => x.name === open);
  const a = chosen;
  // A user's own tool connects by signing in; New agent is for code that runs without a user.
  const connectTool = (
    <Button asChild variant="outline">
      <a href="#/mcp">Connect an AI tool</a>
    </Button>
  );
  return (
    <section>
      {/* With no agent the empty state carries the one next step, and there is nothing to filter. */}
      <Head
        title="Agents"
        tools={
          db.agents.length === 0 ? null : (
            <FilterBar
              defaultValue={filters}
              onChange={setFilters}
              filters={[
                { key: "person", label: "User", options: options(personOf) },
                {
                  key: "type",
                  label: "Agent",
                  options: [AGENT_TYPE.person, AGENT_TYPE.agent_identity],
                },
                {
                  key: "client",
                  label: "Client",
                  options: options((a) => a.profile?.product || "Unknown"),
                },
                {
                  key: "status",
                  label: "Status",
                  options: ["Live", "Blocked", "Idle"],
                },
              ]}
            >
              <InputGroup className="h-8 w-64">
                <InputGroupAddon>
                  <Search />
                </InputGroupAddon>
                <InputGroupInput
                  aria-label="Search agents"
                  placeholder="Agent, user or client"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                />
              </InputGroup>
            </FilterBar>
          )
        }
      >
        {db.agents.length ? (
          <>
            {connectTool}
            {enrolls && (
              <Button type="button" onClick={() => setAdding(true)} disabled={adding}>
                <Icon name="plus" />
                New agent
              </Button>
            )}
          </>
        ) : null}
      </Head>
      {/* A form in steps, so it opens in a centred modal rather than pushing the list down. */}
      {adding && <NewAgent db={db} onClose={() => setAdding(false)} />}
      {once && (
        <Card variant="panel" className="panel once block" role="status">
          <h2>Connect {once} now</h2>
          <AgentKey name={once} secret={enroll} />
          <Button
            variant="outline"
            size="sm"
            type="button"
            style={{ marginTop: 12 }}
            onClick={() => {
              setOnce(null);
              setEnroll(null);
            }}
          >
            I have copied it
          </Button>
        </Card>
      )}
      {db.agents.length === 0 ? (
        adding || once ? null : (
          <EmptyState
            title="No agents yet"
            action={
              <>
                {connectTool}
                {enrolls && (
                  <Button type="button" onClick={() => setAdding(true)}>
                    <Icon name="plus" />
                    New agent
                  </Button>
                )}
              </>
            }
          >
            {enrolls
              ? "Connect the AI tool you work in, or create an agent for code that runs without a user."
              : "Connect the AI tool you work in. For code that runs without a user, ask an owner or admin to create an agent."}
          </EmptyState>
        )
      ) : shown.length === 0 ? (
        <EmptyState kind="no-results" size="compact" title="No agent matches">
          Clear the filters or the search to see every agent.
        </EmptyState>
      ) : (
        <ul className="m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
          {shown.map((a) => {
            const gs = grantsOf(a.name);
            const b = blockOf(a);
            return (
              <li key={a.name} className="[&+&]:border-t [&+&]:border-border">
                <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3.5 py-2.5 pr-4 pl-2 min-[761px]:grid-cols-[minmax(0,1fr)_auto_140px_76px]">
                  <Button
                    variant="ghost"
                    type="button"
                    className="flex h-auto min-w-0 items-center justify-start gap-3 rounded-[10px] px-2 py-1 text-left text-[length:inherit] leading-[inherit] font-[inherit] font-normal hover:bg-accent"
                    aria-haspopup="dialog"
                    onClick={() => setOpen(a.name)}
                  >
                    <AgentLogo logo={agentLogoOf(a)} name={a.name} type={a.profile?.type ?? "agent_identity"} />
                    <span className="grid min-w-0 gap-0.5">
                      <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        <AgentName
                          name={a.name}
                          agent={a}
                          className="text-[14px] leading-5 font-semibold text-foreground"
                        />
                        {isLiveAgent(a.name) && <LiveDot label="Has a live session" className="shrink-0" />}
                        {a.profile && (
                          <Badge variant="secondary" className="shrink-0">
                            {a.profile.type === "person" ? AGENT_TYPE.person : AGENT_TYPE.agent_identity}
                          </Badge>
                        )}
                        {b && (
                          <Badge variant="destructive" className="shrink-0" title={`Blocked ${blockedUntil(b)}`}>
                            Blocked
                          </Badge>
                        )}
                      </span>
                      <span className="block truncate text-[13px] leading-[18px] text-muted-foreground">
                        {lineOf(a)}
                      </span>
                    </span>
                  </Button>
                  {/* On a phone the count and the last sighting stack at the row's end; wider, each has its column. */}
                  <span className="grid justify-items-end gap-0.5 text-muted-foreground small min-[761px]:contents">
                    <span>{plural(gs.length, "secret")}</span>
                    <span className="text-right nowrap">
                      {a.lastSeen !== null
                        ? `Last seen ${ago(a.lastSeen)}`
                        : signedIn(a) || !(can("agents.view") || own(a)) // another agent's sign-ins are not theirs to see
                          ? "No calls yet"
                          : "Not signed in yet"}
                    </span>
                  </span>
                  <span className="hidden min-[761px]:block" />
                </div>
              </li>
            );
          })}
        </ul>
      )}
      <Sheet open={chosen !== undefined} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent
          className="gap-0 outline-none data-[side=right]:w-full data-[side=right]:sm:max-w-[560px]"
          // The panel is for reading: focus goes to the panel itself, not into its first search field.
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            (e.currentTarget as HTMLElement | null)?.focus();
          }}
        >
          {chosen && a !== undefined && (
            <>
              <SheetHeader icon={agentIcon(a)} iconTone="plain" className="border-b border-border">
                <SheetTitle className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                  <AgentName name={a.name} agent={a} />
                  {isLiveAgent(a.name) && <LiveDot label="Has a live session" className="shrink-0" />}
                  {a.profile && (
                    <Badge variant="secondary">
                      {a.profile.type === "person" ? AGENT_TYPE.person : AGENT_TYPE.agent_identity}
                    </Badge>
                  )}
                  {blockOf(a) && <Badge variant="destructive">Blocked</Badge>}
                </SheetTitle>
                <SheetDescription className="truncate">{lineOf(a)}</SheetDescription>
              </SheetHeader>
              <SheetBody className="px-0 pb-0">
                {(() => {
                  const b = blockOf(a);
                  return b ? (
                    <div className="px-4 pt-4">
                      <BlockedNotice block={b} onUnblock={() => db.unblock(a.name)} />
                    </div>
                  ) : null;
                })()}
                <dl className={`${FACTS} p-4`}>
                  {/* What its code signs in with, beside its access key. A user's agent signs in from its client. */}
                  {!isUserAgent(a) && agentIdOf(a.name) && (
                    <>
                      <dt>Agent ID</dt>
                      <dd className="mono">{agentIdOf(a.name)}</dd>
                    </>
                  )}
                  {a.profile ? (
                    <AgentProfileFacts p={a.profile} part="about" />
                  ) : (
                    <>
                      <dt>Enrolled</dt>
                      <dd>
                        <When at={a.enrolled} />
                        {a.machine ? ` on ${a.machine}` : ""}
                      </dd>
                    </>
                  )}
                </dl>
                <AgentGrants db={db} agent={a.name} />
                <AgentLimits
                  agent={agentTitle(a.name, a)}
                  logo={agentIcon(a)}
                  limits={a.limits}
                  onSave={async (limits) => {
                    const now = await send((r) => r.setAgentLimits(a.name, limits));
                    const next = now === undefined ? limits : now;
                    db.setAgents((as) => as.map((x) => (x.name === a.name ? { ...x, limits: next } : x)));
                    db.say(
                      next
                        ? `Limits saved for ${agentTitle(a.name, a)}`
                        : `Limits removed from ${agentTitle(a.name, a)}`,
                    );
                  }}
                />
                <AgentSessions db={db} agent={a.name} />
                <AgentMcpAccessSection agent={a.name} />
                {a.profile && (
                  <section aria-labelledby="agent-seen" className="grid gap-3 border-t border-border p-4 text-[13px]">
                    <h3 id="agent-seen" className="m-0 text-[14px] font-semibold">
                      Connection
                    </h3>
                    <dl className={FACTS}>
                      <AgentProfileFacts p={a.profile} part="activity" />
                    </dl>
                  </section>
                )}
              </SheetBody>
              <SheetFooter className="mt-auto flex-row flex-wrap items-center gap-2 border-t border-border">
                {(can("agents.stop") || own(a)) && (
                  <AgentBlockButton
                    name={agentTitle(a.name, a)}
                    block={blockOf(a)}
                    icon={agentIcon(a)}
                    onBlock={(d) => db.block(a.name, d)}
                  />
                )}
                {(enrolls || own(a)) && (
                  <>
                    <Button variant="outline" size="sm" type="button" onClick={() => setSigningOut(a.name)}>
                      <Icon name="rotate" />
                      {isUserAgent(a)
                        ? "Revoke authentication"
                        : firstKey(a)
                          ? "Create access key"
                          : "Reset access key"}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="ml-auto text-(--destructive-text)"
                      type="button"
                      onClick={() => setRemoving(a.name)}
                    >
                      Remove agent
                    </Button>
                  </>
                )}
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>
      <ConfirmDialog
        danger
        open={signingOut !== null}
        onClose={() => setSigningOut(null)}
        onConfirm={signOut}
        title={
          leaving && isUserAgent(leaving)
            ? `Revoke the authentication of ${agentTitle(leaving.name, leaving)}?`
            : firstKey(leaving)
              ? `Create an access key for ${agentTitle(leaving?.name ?? "", leaving)}?`
              : `Reset the access key of ${leaving ? agentTitle(leaving.name, leaving) : ""}?`
        }
        confirmLabel={
          leaving && isUserAgent(leaving)
            ? "Revoke authentication"
            : firstKey(leaving)
              ? "Create access key"
              : "Reset access key"
        }
      >
        {leaving && isUserAgent(leaving)
          ? "Within 10 seconds its live sessions end and its sign-in stops working. To use Locksmith again, its user signs in from the client once more. Its grants are kept."
          : firstKey(leaving)
            ? "The key is shown once, to set up on the agent's machine. A key made for it before stops working."
            : "The old key stops working right away. A new key is shown once, to set up on the agent's machine. Its grants are kept."}
      </ConfirmDialog>
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={remove}
        title={`Remove ${removing ?? ""}?`}
        confirmLabel="Remove agent"
      >
        This deletes the agent and revokes all its grants. What it did stays in Activity.
      </ConfirmDialog>
    </section>
  );
}
