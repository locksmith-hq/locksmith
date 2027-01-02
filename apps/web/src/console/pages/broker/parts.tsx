// The parts the broker's pages share.
import { dur, people, type Line, type Res } from "./sample";
import { Crumbs, Empty, Icon, type PageProps } from "../../kit";
import { Button } from "@locksmith-hq/ui/button";
import { copyText, flagOf } from "./actions";
import { Checkbox } from "@locksmith-hq/ui/checkbox";

// ---- small shared pieces ----
export const Health = ({ r }: { r: Res }) =>
  r.problem ? (
    <span className="br-health" data-ok="false">
      <Icon name="alert" />
      Cannot connect: {r.problem}
    </span>
  ) : (
    <span className="br-health" data-ok="true">
      Reachable
    </span>
  );

export const NotFound = ({ what, id, back }: { what: string; id: string; back: [string, string] }) => (
  <section>
    <Crumbs trail={[[back[0], back[1]], [id]]} />
    <Empty icon="search">
      <b>
        No {what} called “{id}”.
      </b>{" "}
      It may have been removed.{" "}
      <a
        className="ml-auto cursor-pointer rounded-sm py-0.5 text-[13px] font-semibold text-[var(--brand-text)] underline decoration-1 underline-offset-[3px] hover:decoration-2"
        href={back[1]}
      >
        Back to {back[0].toLowerCase()}
      </a>
    </Empty>
  </section>
);

export const Facts = ({ rows }: { rows: [string, React.ReactNode][] }) => (
  <dl className="br-facts">
    {rows.map(([k, v]) => (
      <div key={k}>
        <dt>{k}</dt>
        <dd>{v}</dd>
      </div>
    ))}
  </dl>
);

export const CommandBox = ({ cmd, say }: { cmd: string; say: PageProps["say"] }) => (
  <div className="br-cmd">
    <code>{cmd}</code>
    <Button variant="outline" size="sm" type="button" onClick={() => void copyText(cmd, "Command", say)}>
      Copy command
    </Button>
  </div>
);

export const Tx = ({ lines, blocked, q = "" }: { lines: Line[]; blocked: string[]; q?: string }) => {
  const shown = lines.filter((l) => l[1].toLowerCase().includes(q.trim().toLowerCase()));
  if (!shown.length)
    return (
      <p className="text-muted-foreground">{q.trim() ? `No line matches “${q}”.` : "Nothing has been run yet."}</p>
    );
  return (
    <ol className="br-tx">
      {shown.map((l) => {
        const f = flagOf(l, blocked);
        return (
          <li key={`${l[0]}-${l[1]}`} data-flag={!!f} data-blocked={f?.hard ?? false} data-end={!!l[3]}>
            <time className="mono text-muted-foreground">{dur(l[0])}</time>
            <code>{l[1]}</code>
            {f && (
              <p className="flag">
                <Icon name={f.hard ? "block" : "alert"} /> {f.text}
              </p>
            )}
          </li>
        );
      })}
    </ol>
  );
};

export const WhoEditor = ({
  label,
  draft,
  setDraft,
}: {
  label: string;
  draft: string[];
  setDraft: (f: (d: string[]) => string[]) => void;
}) => (
  <fieldset className="br-fs">
    <legend className="strong">{label}</legend>
    {/* Grouped by kind, so a long list reads at a glance. The stored value keeps its "Group: " or "Agent: " prefix. */}
    <div className="br-kinds">
      {(
        [
          ["Users", ""],
          ["Groups", "Group: "],
          ["Agents", "Agent: "],
        ] as const
      ).map(([kind, prefix]) => (
        <div key={kind} role="group" aria-label={kind} className="br-kind">
          <p className="br-kind-h">{kind}</p>
          <div className="br-edit">
            {people
              .filter((p) => (prefix ? p.startsWith(prefix) : !/^(Group|Agent): /.test(p)))
              .map((p) => (
                <label key={p}>
                  <Checkbox
                    aria-label={p}
                    checked={draft.includes(p)}
                    onCheckedChange={(on) => setDraft((d) => (on === true ? [...d, p] : d.filter((x) => x !== p)))}
                  />
                  {prefix ? p.slice(prefix.length) : p}
                </label>
              ))}
          </div>
        </div>
      ))}
    </div>
    {draft.length === 0 && <p className="hint">With nobody selected, no one can open a session with this account.</p>}
  </fieldset>
);
