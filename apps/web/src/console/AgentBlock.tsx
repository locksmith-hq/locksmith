import { useState, type ReactNode } from "react";
import { localDay, localTime, localWeekday, sameShownDay } from "./time";
import { Ban, ChevronDown } from "lucide-react";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DatePicker } from "@locksmith-hq/ui/date-picker";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";

/** When a block ends: at a time (ISO), or when someone unblocks the agent. */
export type BlockEnd = { until: string } | { duration: "indefinite" };

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
/** The usual lengths, one click each: [label, length in ms, words for the confirmation]. */
const PRESETS: [string, number, string][] = [
  ["For 15 minutes", 15 * MINUTE, "for 15 minutes"],
  ["For 1 hour", HOUR, "for an hour"],
  ["For 8 hours", 8 * HOUR, "for 8 hours"],
  ["For 1 day", 24 * HOUR, "for a day"],
  ["For 1 week", 7 * 24 * HOUR, "for a week"],
];
/** The API's limit for a timed block; longer is "until I unblock it". */
const MAX_DAYS = 365;

/** An agent's block as the API reports it: `until` is null for a block with no end. */
export type Block = { until: string | null } | null | undefined;

/** An agent's block: from its profile when connected, else the sample row's own. */
export const blockOf = (a: { block?: Block; profile?: { block: Block } | undefined } | undefined): Block =>
  a?.profile ? a.profile.block : a?.block;

/** When a block ends, as the API answers it (for sample data, which has no API). */
export const endOf = (e: BlockEnd): string | null => ("until" in e ? e.until : null);

/** "until 22:50", "until Fri 22:50", "until 12 Dec, 22:50" or "until unblocked". */
export function blockedUntil(block: NonNullable<Block>): string {
  if (!block.until) return "until unblocked";
  const d = new Date(block.until);
  const time = localTime(d);
  if (sameShownDay(d, new Date())) return `until ${time}`;
  if (d.getTime() - Date.now() < 6 * 24 * HOUR) return `until ${localWeekday(d)} ${time}`;
  return `until ${localDay(d)}, ${time}`;
}

const pad = (n: number) => String(n).padStart(2, "0");
const ymd = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;

/**
 * The parts of blocking, for any menu: `items` (the lengths, a date and time, until unblocked) go inside a
 * DropdownMenuContent or DropdownMenuSubContent, and `dialogs` (the confirmation and the date picker) go beside the
 * menu, because a menu unmounts its items when it closes.
 */
export function useAgentBlock({
  name,
  onBlock,
  icon,
  person = false,
}: {
  name: string;
  onBlock: (e: BlockEnd) => void;
  /** The agent's logo or the user's picture, 32px, for the title of the date picker. */
  icon?: ReactNode;
  /** Block every agent of the person `name`, and any they connect while it lasts, instead of one agent. */
  person?: boolean;
}) {
  const what = person ? `${name}'s agents` : name;
  const action = person ? "Block agents" : "Block agent";
  // A preset or "until unblocked" waiting for its confirmation, with its words.
  const [asking, setAsking] = useState<{ ms: number | null; words: string } | null>(null);
  const [custom, setCustom] = useState(false);
  const tomorrow = new Date(Date.now() + 24 * HOUR);
  const [day, setDay] = useState(ymd(tomorrow));
  const [time, setTime] = useState("09:00");
  const at = new Date(`${day}T${time || "00:00"}`);
  const late = new Date(Date.now() + MAX_DAYS * 24 * HOUR);
  const problem = !day
    ? "Pick a day."
    : Number.isNaN(at.getTime()) || at.getTime() <= Date.now()
      ? "Pick a time in the future."
      : at > late
        ? `At most a year away. For longer, block ${person ? "them" : "it"} until you unblock ${person ? "them" : "it"}.`
        : "";
  const openCustom = () => {
    setDay(ymd(tomorrow));
    setTime("09:00");
    setCustom(true);
  };
  const items = (
    <>
      <DropdownMenuLabel>Block {what}</DropdownMenuLabel>
      {PRESETS.map(([label, ms, words]) => (
        <DropdownMenuItem key={label} onSelect={() => setAsking({ ms, words })}>
          {label}
        </DropdownMenuItem>
      ))}
      <DropdownMenuItem onSelect={openCustom}>Until a date and time…</DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem
        onSelect={() => setAsking({ ms: null, words: `until someone unblocks ${person ? "them" : "it"}` })}
      >
        Until I unblock it
      </DropdownMenuItem>
    </>
  );
  const dialogs = (
    <>
      <ConfirmDialog
        danger
        open={asking !== null}
        onClose={() => setAsking(null)}
        onConfirm={() => {
          if (!asking) return;
          onBlock(
            asking.ms === null ? { duration: "indefinite" } : { until: new Date(Date.now() + asking.ms).toISOString() },
          );
        }}
        title={`Block ${what} ${asking?.words ?? ""}?`}
        confirmLabel={action}
      >
        {person ? (
          <>
            Within 10 seconds every agent {name} connected is refused, and connecting an app again makes no new agent
            for them while the block lasts. Their agents stay signed in and work again{" "}
            {asking?.ms === null
              ? "as soon as an owner or admin unblocks them"
              : "on their own when the block ends, or when an owner or admin unblocks them"}
            . {name} keeps their console access.
          </>
        ) : (
          <>
            Within 10 seconds its live sessions end and the gateway refuses every call it makes. It stays connected and
            signed in: each call answers that it is blocked, and it works again{" "}
            {asking?.ms === null
              ? "as soon as someone unblocks it"
              : "on its own when the block ends, or when you unblock it"}
            .
          </>
        )}
      </ConfirmDialog>
      <Dialog open={custom} onOpenChange={setCustom}>
        <DialogContent className="sm:max-w-[420px]">
          <DialogHeader icon={icon} iconTone="plain">
            <DialogTitle>Block {what} until…</DialogTitle>
            <DialogDescription>
              {person
                ? "Every agent they connected is refused, and they cannot connect a new one, until then. Their agents work again on their own at that time."
                : "Its live sessions end and every call it makes is refused until then. It stays connected and signed in, and works again on its own at that time."}
            </DialogDescription>
          </DialogHeader>
          <form
            className="grid gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              if (problem) return;
              onBlock({ until: at.toISOString() });
              setCustom(false);
            }}
          >
            <div className="grid grid-cols-[minmax(0,1fr)_120px] items-start gap-3">
              <DatePicker
                label="Day"
                value={day}
                min={ymd(new Date())}
                max={ymd(late)}
                presets={[1, 3, 7, 30]}
                onChange={setDay}
              />
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="block-time">Time</Label>
                <Input id="block-time" type="time" value={time} required onChange={(e) => setTime(e.target.value)} />
              </div>
            </div>
            <p className={`m-0 text-[13px] ${problem ? "text-(--destructive-text)" : "text-muted-foreground"}`}>
              {problem || `Blocked ${blockedUntil({ until: at.toISOString() })}.`}
            </p>
            <DialogFooter>
              <Button variant="outline" type="button" onClick={() => setCustom(false)}>
                Cancel
              </Button>
              <Button variant="destructive" type="submit" disabled={!!problem}>
                {action}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
  return { items, dialogs, action };
}

/**
 * Block one agent. Blocked, its live sessions end and the gateway refuses its every call within 10 seconds; it stays
 * connected and signed in, and works again on its own when the block ends. One click for the usual lengths, a date
 * and time of your own, or until someone unblocks it; then a confirmation. Nothing while the agent is blocked: the
 * BlockedNotice beside it carries the way out.
 */
export function AgentBlockButton({
  name,
  block,
  onBlock,
  size = "sm",
  icon,
  person = false,
}: {
  name: string;
  block: Block;
  onBlock: (e: BlockEnd) => void;
  size?: "sm" | "default";
  /** As in `useAgentBlock`. */
  icon?: ReactNode;
  /** Block every agent of the person `name`, and any they connect while it lasts, instead of one agent. */
  person?: boolean;
}) {
  const { items, dialogs, action } = useAgentBlock({ name, onBlock, icon, person });
  if (block) return null;
  return (
    <>
      <DropdownMenu modal={false}>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" size={size} type="button" className="text-(--destructive-text)">
            <Ban />
            {action}
            <ChevronDown className="opacity-70" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-56">
          {items}
        </DropdownMenuContent>
      </DropdownMenu>
      {dialogs}
    </>
  );
}

/** The notice on a blocked agent, with the way out. */
export function BlockedNotice({ block, onUnblock }: { block: NonNullable<Block>; onUnblock: () => void }) {
  return (
    <Alert variant="destructive">
      <Ban />
      <AlertTitle>Blocked {blockedUntil(block)}</AlertTitle>
      <AlertDescription>
        The gateway refuses every call this agent makes and tells it why. It stays connected and signed in.
      </AlertDescription>
      <AlertAction>
        <Button variant="outline" size="sm" type="button" onClick={onUnblock}>
          Unblock
        </Button>
      </AlertAction>
    </Alert>
  );
}
