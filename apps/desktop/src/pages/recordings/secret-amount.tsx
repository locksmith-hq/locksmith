// What came of secrets, in a column of a table: an icon with a number, and a card that lists what is behind it. The
// recordings list the secrets, and the findings the agents.
import {
  AppWindow,
  Ban,
  CircleQuestionMark,
  FileClock,
  Globe,
  KeyRound,
  Send,
  ShieldCheck,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { endOf, shortName, type SecretAmount } from "./recordings-state";
import { Tip } from "./recordings-tip";

export interface Look {
  icon: LucideIcon;
  text: string;
  /** Where the colour of the card's header starts. */
  weak: string;
}
const GREY = { text: "text-muted-foreground", weak: "from-muted" };
/** Only what left the computer is red. What was blocked is good news, in the green of a running recording. */
const LOOK: Record<SecretAmount["kind"], Look> = {
  read: { icon: KeyRound, text: "text-(--warning-text)", weak: "from-(--warning-chip)" },
  temporary: { icon: FileClock, ...GREY },
  sent: { icon: Send, text: "text-destructive", weak: "from-(--destructive-weak)" },
  blocked: { icon: ShieldCheck, text: "text-(--brand-text)", weak: "from-(--brand-weak)" },
  denied: { icon: Ban, ...GREY },
  others: { icon: AppWindow, ...GREY },
  unknown: { icon: CircleQuestionMark, ...GREY },
};

export interface AmountLine {
  name: ReactNode;
  /** Of a file. The line has the end of it, which tells one file from another. */
  folder?: string;
  /** At the end of its line. */
  aside?: ReactNode;
  note?: string;
  /** The sites a secret was sent to, each on a line that leads there. */
  to?: string[];
}

export interface AmountProps {
  kind: SecretAmount["kind"];
  /** None when nobody knows. */
  count: number | null;
  /** The header of the card, which is also read aloud. */
  title: string;
  lines: AmountLine[];
}

/** About how many characters fit on a line of the card, the name's being a little wider than the folder's. */
const ROOM = 60;
const roomBeside = (name: string) => Math.max(18, Math.floor(ROOM - name.length * 1.15));

/** The amounts of a row, beside each other. */
export const Amounts = ({ children }: { children: ReactNode }) => (
  <span className="-mx-1.5 flex items-center gap-1 whitespace-nowrap">{children}</span>
);

/** What the card of an icon says: a header in its colour, and a line for each thing behind the number. */
export const cardOf = ({ icon: Icon, text, weak }: Look, title: string, lines: AmountLine[]) => ({
  header: (
    <span
      className={`flex items-center gap-2.5 bg-linear-to-r to-transparent px-3 py-2.5 text-[13px] leading-5 font-semibold ${weak} ${lines.length ? "border-b" : ""}`}
    >
      <Icon className={`size-4.5 flex-none ${text}`} aria-hidden="true" />
      {title}
    </span>
  ),
  lines: lines.map((line, i) => ({ key: `${i}`, body: <Line line={line} tone={text} /> })),
});

export function Amount({ kind, count, title, lines }: AmountProps) {
  const { icon: Icon, text } = LOOK[kind];
  return (
    <Tip
      label={title}
      {...cardOf(LOOK[kind], title, lines)}
      className={`gap-1.5 font-medium tabular-nums transition-colors hover:bg-muted ${text}`}
    >
      <Icon className="size-4 flex-none" aria-hidden="true" />
      {count === null ? "Unknown" : count.toLocaleString()}
    </Tip>
  );
}

const Line = ({ line, tone }: { line: AmountLine; tone: string }) => {
  // Only of a file. A site is what its line is for, so it wraps and stays whole.
  const name = typeof line.name === "string" && line.folder ? shortName(line.name) : line.name;
  const beside = line.folder && typeof name === "string" ? endOf(line.folder, roomBeside(name)) : line.aside;
  return (
    <span className="block text-[13px] leading-5">
      <span className="flex items-baseline gap-2.5">
        <span className={`size-1.5 flex-none -translate-y-0.5 rounded-full bg-current ${tone}`} aria-hidden="true" />
        <span className={`font-medium ${beside ? "flex-none" : ""}`}>{name}</span>
        {beside && <span className="ml-auto pl-4 text-right text-xs leading-5 text-muted-foreground">{beside}</span>}
      </span>
      {line.note && <span className="block pl-4 text-xs leading-5 text-muted-foreground">{line.note}</span>}
      {line.to?.map((site, i) => (
        <span key={site} className={`relative flex items-center gap-1.5 pt-1 pl-5 ${tone}`}>
          <span
            className={`absolute left-[2.5px] w-3 rounded-bl-md border-b border-l border-current opacity-50 ${i ? "-top-3 h-6.5" : "-top-1.5 h-5"}`}
            aria-hidden="true"
          />
          <Globe className="size-3.5 flex-none" aria-hidden="true" />
          {site}
        </span>
      ))}
    </span>
  );
};
