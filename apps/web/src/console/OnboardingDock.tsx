// The first steps of a member and of an owner, on every page.
import type { Db } from "./state";
import * as seed from "./data";
import { Onboarding, ownWork, useMemberSteps, useOnboardingSteps } from "./Onboarding";
import { refName } from "./live";

/** A member's own first steps, on every page: a member who can only view gets the short track. */
export function MemberOnboarding({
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
export function OnboardingDock({
  workspace,
  db,
  onHeight,
}: {
  workspace: string;
  db: Db;
  onHeight: (px: number) => void;
}) {
  const steps = useOnboardingSteps({
    workspace,
    secrets: db.secrets,
    agents: db.agents,
    sessions: db.sessions.length,
    members: seed.members,
  });
  return <Onboarding workspace={workspace} steps={steps} onHeight={onHeight} />;
}
