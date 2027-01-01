// Agent Audit on this computer: turn it on, finish it, update it, turn it off. The recorder comes with the app; the
// system asks for an administrator's password. Someone who says no keeps the app as it is. Until it is on, Recordings
// always says so, and a banner on top of the other pages does until the user closes it.
import { useEffect, useState } from "react";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Label } from "@locksmith-hq/ui/label";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { MonitorDot, ShieldCheck, ShieldOff, TriangleAlert, X } from "lucide-react";
import { call, messageOf } from "../../lib/bridge";
import { useRead, type Read } from "../../lib/read";
import { readAfterQuit } from "./after-quit";

/** The recorder on this computer, as the `recordings` part tells it (`here.rs`). */
export interface Here {
  state: "off" | "on" | "needs_access" | "not_running";
  /** Whether the installed recorder is the one this app came with. */
  current: boolean;
  /** Whether the installed recorder is about to put the new one in place by itself, without the password. */
  renewing?: boolean;
  /** Which of the workspace's computers this is, when this app turned it on there. */
  id: string | null;
  /** Whether its recordings also go to a server, this workspace's or another. Null when the recorder is too old to say. */
  sends: boolean | null;
  /** Whether secret files are kept from agents. Null where the recorder cannot do that, as on macOS. */
  blocks: Blocks | null;
}

/** The guard on this computer (`guard.rs` of the `recordings` part). */
interface Blocks {
  state: "off" | "on" | "failed" | "not_running";
  /** Why it does not block although it is turned on. */
  problem: string | null;
  /** Whether `.env` files are blocked too. Null when that is not known. */
  env: boolean | null;
}

/** macOS starts the recorder again within 10 seconds, so what the user just allowed may show a moment later. */
const AGAIN = 12_000;
/** A new version is in place some seconds after the app's. */
const RENEWS = 5_000;

/** `data` is null when this build came without a recorder. */
export function useHere(): Read<Here | null> {
  const read = useRead(() => call<Here | null>("plugin:recordings|recorder_here"), [], "recorder");
  const { again } = read;
  const waits = read.data?.state === "needs_access";
  const { data } = read;
  useEffect(() => {
    if (!data?.renewing) return;
    // Each answer waits for the next, until it is done or the recorder says that it is not.
    const timer = setTimeout(again, RENEWS);
    return () => clearTimeout(timer);
  }, [data, again]);
  useEffect(() => {
    if (!waits) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // The user comes back from System Settings.
    const back = () => {
      clearTimeout(timer);
      timer = setTimeout(again, AGAIN);
    };
    window.addEventListener("focus", back);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("focus", back);
    };
  }, [waits, again]);
  return read;
}

/** On Free it gets no name, so it is not connected, and what it records stays here. `block` keeps secret files from agents
 * as well, with the same password. The answer says why, when only that could not be done. */
async function turnOn(free: boolean, block: boolean) {
  if (free) return call("plugin:recordings|recorder_here_on", { block });
  const name = await call<string>("plugin:settings|computer_name");
  return call("plugin:recordings|recorder_here_on", { name: name.trim().slice(0, 100) || "This computer", block });
}

const setBlocks = (on: boolean, env: boolean) => call("plugin:recordings|recorder_here_block", { on, env });

const update = () => call("plugin:recordings|recorder_here_update");

/** What is left to do. `update`: the recorder of an app from before still runs, and records. */
type Left = Exclude<Here["state"], "on"> | "update";

/** Whether another workspace or an administrator set it up, who may keep another version on purpose. */
const elsewhere = ({ id, sends }: Here) => !id && sends === true;

/** The update comes before Full Disk Access: macOS asks for that again after it. Starting it again updates it as well. */
function leftOf({ state, current, renewing }: Here): Left | undefined {
  if (renewing && state !== "off") return undefined;
  if (!current && (state === "on" || state === "needs_access")) return "update";
  return state === "on" ? undefined : state;
}

const STEPS: Record<
  Left,
  {
    banner: string;
    title: string;
    text: string;
    button: string;
    run: (free: boolean, block: boolean) => Promise<unknown>;
  }
> = {
  off: {
    banner: "Agent Audit needs your permission to record this computer.",
    title: "Allow Agent Audit to record this computer",
    text: "Agent Audit keeps what agents run, change and send here, with secrets taken out first. It needs your permission: your computer asks for an administrator's password once.",
    button: "Allow",
    run: turnOn,
  },
  needs_access: {
    banner: "Agent Audit needs Full Disk Access to record this computer.",
    title: "Agent Audit needs Full Disk Access",
    text: "Turn on Locksmith in System Settings. If it is not in the list, drag it there from the Finder window. Recording then starts by itself.",
    button: "Open System Settings",
    run: () => call("plugin:recordings|recorder_here_allow"),
  },
  not_running: {
    banner: "Agent Audit stopped recording this computer.",
    title: "Agent Audit stopped on this computer",
    text: "What agents do here is not recorded now.",
    button: "Start again",
    run: update,
  },
  update: {
    banner: "Agent Audit needs your permission to update.",
    title: "Allow Agent Audit to update",
    text: "This version of Locksmith comes with a new Agent Audit. Until you allow it, the one from before stays. Your computer asks for an administrator's password.",
    button: "Allow",
    run: update,
  },
};

/** Said where the recordings are kept, on Free. */
const STAYS = "Recordings stay on this computer.";

/** Runs one step at a time and keeps why it failed. */
function useStep(after: () => void) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const run = async (step: () => Promise<unknown>) => {
    setFailed("");
    setBusy(true);
    try {
      const said = await step();
      if (typeof said === "string") setFailed(said);
    } catch (e) {
      setFailed(messageOf(e));
    }
    setBusy(false);
    after();
  };
  return { busy, failed, run };
}

/** A soft yellow: clearly a warning, and quiet enough to work under. */
export const YELLOW =
  "border-yellow-600/30 bg-yellow-100 text-yellow-950 dark:border-yellow-200/20 dark:bg-yellow-200/15 dark:text-yellow-100";
/** A button on the yellow, in the yellow's own dark tone: the brand's green clashes with it. */
const ON_YELLOW =
  "border-current/35 bg-transparent text-current shadow-none hover:bg-yellow-950/10 dark:hover:bg-yellow-100/10";

export function StepButton({ busy, onClick, children }: { busy: boolean; onClick: () => void; children: string }) {
  return (
    <Button type="button" size="sm" variant="outline" className={ON_YELLOW} disabled={busy} onClick={onClick}>
      {busy && <Spinner />}
      {children}
    </Button>
  );
}

function Failed({ children }: { children: string }) {
  return (
    <Alert variant="destructive" className="mb-3">
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  );
}

/** The step the user closed the banner on. Kept on this computer, so it stays closed after a restart. */
const CLOSED = "agent-audit-banner-closed";

/** One line across the top of the window with the step that is left, until the user closes it. */
export function TopBanner({ here, free }: { here: Read<Here | null>; free: boolean }) {
  const [closed, setClosed] = useState(() => localStorage.getItem(CLOSED));
  const { busy, failed, run } = useStep(here.again);
  const left = here.data ? leftOf(here.data) : undefined;
  const done = here.data !== undefined && here.data !== null && !left;
  useEffect(() => {
    // Once nothing is left, a later stop or update is news again.
    if (!done) return;
    localStorage.removeItem(CLOSED);
    setClosed(null);
  }, [done]);
  if (!here.data || !left || closed === left) return null;
  if (left === "update" && elsewhere(here.data)) return null;
  const step = STEPS[left];
  return (
    <Alert
      variant="warning"
      role="status"
      className={`flex shrink-0 items-center gap-3 rounded-none border-x-0 border-t-0 px-5 py-1.5 ${YELLOW}`}
    >
      <TriangleAlert className="shrink-0" />
      <AlertTitle className="min-w-0 flex-1">{failed || step.banner}</AlertTitle>
      {/* It says nothing of secret files, so it does not block them. */}
      <StepButton busy={busy} onClick={() => void run(() => step.run(free, false))}>
        {step.button}
      </StepButton>
      <Button
        type="button"
        size="icon-sm"
        variant="ghost"
        className="text-current hover:bg-yellow-950/10 dark:hover:bg-yellow-100/10"
        aria-label="Close"
        onClick={() => {
          localStorage.setItem(CLOSED, left);
          setClosed(left);
        }}
      >
        <X />
      </Button>
    </Alert>
  );
}

/** Whether agents can read secret files here. It is told from what the guard says, never from what was asked of it. */
function SecretFiles({
  blocks,
  busy,
  set,
}: {
  blocks: Blocks;
  busy: boolean;
  set: (on: boolean, env: boolean) => void;
}) {
  const { state, problem } = blocks;
  const env = blocks.env === true;
  const text = {
    on: `Agents cannot read SSH keys${env ? ", sign-in files or .env files" : " or sign-in files"}.`,
    off: "Agents can read SSH keys and sign-in files.",
    failed: `Secret files are not blocked${problem ? `: ${problem}` : ""}.`,
    not_running: "Secret files are not blocked: blocking stopped.",
  }[state];
  const Icon = state === "on" ? ShieldCheck : ShieldOff;
  return (
    <div role="group" aria-label="Secret files" className="flex min-h-8 items-center gap-2 text-sm">
      <Icon className="size-4 flex-none text-muted-foreground" aria-hidden="true" />
      <p className={`m-0 min-w-0 flex-1 ${state === "on" || state === "off" ? "text-muted-foreground" : ""}`}>{text}</p>
      {state !== "on" && (
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => set(true, env)}>
          {busy && <Spinner />}
          {state === "off" ? "Block" : "Try again"}
        </Button>
      )}
      {state !== "off" && (
        <RowActions
          name="secret files"
          actions={[
            ...(state === "on"
              ? [{ label: env ? "Allow .env files" : "Block .env files", run: () => set(true, !env) }]
              : []),
            { label: "Stop blocking", danger: true, run: () => set(false, false) },
          ]}
        />
      )}
    </div>
  );
}

/** On Recordings: what Agent Audit still needs here, which cannot be closed. Once nothing is left: Turn off. */
export function ThisComputer({
  here,
  free,
  onChange,
}: {
  here: Read<Here | null>;
  free: boolean;
  onChange: () => void;
}) {
  const [stopping, setStopping] = useState(false);
  const [block, setBlock] = useState(true);
  // Not told what the plan is: whoever asks for that says it.
  const ends = useRead(() => readAfterQuit(), []).data?.on === false;
  const { busy, failed, run } = useStep(() => {
    here.again();
    onChange();
  });
  if (!here.data) return null;

  const { state, current, id, sends, blocks } = here.data;
  const left = leftOf(here.data);
  const step = left && STEPS[left];
  // Recorded for this computer only, in a workspace that keeps recordings.
  const apart = !free && sends === false;
  return (
    <div className="mb-5">
      {failed && <Failed>{failed}</Failed>}
      {step ? (
        <Alert variant="warning" role="status" className={`px-4 py-3 ${YELLOW}`}>
          <TriangleAlert />
          <AlertTitle>{step.title}</AlertTitle>
          <AlertDescription className="text-current/80">
            {step.text}
            {state === "off" && free && ` ${STAYS}`}
            {state === "off" && blocks && (
              <Label className="mt-2 font-normal">
                <Checkbox checked={block} disabled={busy} onCheckedChange={(on) => setBlock(on === true)} />
                Also block agents from reading SSH keys and sign-in files
              </Label>
            )}
          </AlertDescription>
          <AlertAction className="flex items-center gap-2">
            {state !== "off" && (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="text-current hover:bg-yellow-950/10 dark:hover:bg-yellow-100/10"
                disabled={busy}
                onClick={() => setStopping(true)}
              >
                Turn off
              </Button>
            )}
            <StepButton busy={busy} onClick={() => void run(() => step.run(free, blocks !== null && block))}>
              {step.button}
            </StepButton>
          </AlertAction>
        </Alert>
      ) : (
        <div role="group" aria-label="This computer" className="flex min-h-8 items-center gap-2 text-sm">
          <MonitorDot className="size-4 flex-none text-muted-foreground" aria-hidden="true" />
          <p className="m-0 min-w-0 flex-1 text-muted-foreground">
            {elsewhere(here.data)
              ? "This computer is recorded for another workspace or by an administrator."
              : apart
                ? "This computer is recorded, and the recordings stay on it. Connect it to keep a tamper-evident copy of new ones in the workspace."
                : free && sends === false
                  ? `This computer is recorded${ends ? " while Locksmith is open" : ""}. ${STAYS}`
                  : "This computer is recorded."}
          </p>
          {apart && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => void run(() => turnOn(false, false))}
            >
              {busy && <Spinner />}
              Connect
            </Button>
          )}
          <RowActions
            name="this computer"
            actions={[{ label: "Turn off", danger: true, run: () => setStopping(true) }]}
          />
        </div>
      )}
      {/* An installed recorder from before may not know how: the update comes first. */}
      {state !== "off" && current && blocks && (
        <SecretFiles blocks={blocks} busy={busy} set={(on, env) => void run(() => setBlocks(on, env))} />
      )}
      <ConfirmDialog
        open={stopping}
        onClose={() => setStopping(false)}
        onConfirm={() => run(() => call("plugin:recordings|recorder_here_off", { id }))}
        title="Turn off Agent Audit on this computer?"
        confirmLabel="Turn off"
        danger
      >
        What agents do here is no longer recorded.{" "}
        {free ? "What was recorded stays on this computer, and shows again once it is on." : "What was recorded stays."}
        {blocks && blocks.state !== "off" && " Agents can read secret files again."} Your computer asks for an
        administrator's password.
      </ConfirmDialog>
    </div>
  );
}
