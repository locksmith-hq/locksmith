// The workspace switcher, creating a workspace and signing in to another one.
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { plural } from "./time";
import * as seed from "./data";
import { Check, Chevrons, Selector } from "./Selector";
import { WorkspaceIcon } from "./WorkspaceIcon";
import { Button } from "@locksmith-hq/ui/button";
import { switchOrg } from "./live";
import { Head, Icon } from "./kit";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { useState } from "react";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Input } from "@locksmith-hq/ui/input";

/** "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_x" -> "cognito-idp.eu-west-1.amazonaws.com". */
export const hostOf = (url: string) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};
/** The wordmark: the product's own typeface in spaced capitals. */
export const Word = () => <Wordmark size={18} />;

/** Loading state: the small mark, its dial turning one notch at a time while the bolts draw in and out (all CSS). */
/** Picks who the console is working for: one person, or an organization with members and teams. */
/**
 * Shown on the Create a workspace page (opened by its address) once the user has created as many as one user may
 * (decision WA-3, on any plan); the workspace menu just leaves out New workspace instead.
 */
export function WorkspaceLimit({ cap }: { cap: number }) {
  return (
    <p className="text-muted-foreground">
      You have created {plural(cap, "workspace")}, the most one user can create. Workspaces you were invited to
      don&apos;t count. To create another, delete one you no longer use or hand it over to another owner.
    </p>
  );
}

export function Workspace({ at, limit, current }: { at: number; limit: number | null; current?: boolean }) {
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

/** Moving to another workspace: it is a different account, so it asks to sign in (sample: one button). */
export function SignInTo({ at, from, signIn }: { at: number; from: string; signIn: (i: number) => void }) {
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

export function Welcome({ create }: { create: (w: (typeof seed.workspaces)[number]) => void }) {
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
