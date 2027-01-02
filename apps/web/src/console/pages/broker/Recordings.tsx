// What was typed in a session.
import { Empty, Head, Icon, ago, createStore, plural, type PageProps } from "../../kit";
import { H, cl, dec, dur, sl, type Line, type Sess, useBroker } from "./sample";
import { flagOf, saveText } from "./actions";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Card } from "@locksmith-hq/ui/card";
import { Button } from "@locksmith-hq/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Tx } from "./parts";

// ---- Recordings ----
const useRecUi = createStore({ flagged: false, q: "" });

const transcriptText = (s: Sess, lines: Line[], blocked: string[]) =>
  [
    `Recording ${s.id}: ${s.who} as ${s.acct} on ${s.res}`,
    `Reason: ${s.reason || "none given"}`,
    `Ended: ${s.how}`,
    "",
    ...lines.flatMap((l) => {
      const f = flagOf(l, blocked);
      return [`${dur(l[0]).padEnd(8)}${l[1]}`, ...(f ? [`        ! ${f.text}`] : [])];
    }),
  ].join("\n");

export function Recordings({ sub, say }: PageProps) {
  const [w] = useBroker();
  const [ui, setUi] = useRecUi();
  const setUiState = (p: Partial<typeof ui>) => setUi({ ...ui, ...p });
  const { blocked } = w.cfg;
  const all = w.sess.filter((s) => s.ended !== null && w.recs[s.id]).sort((a, b) => b.ended! - a.ended!);
  const flagged = (s: Sess) => (w.recs[s.id] ?? []).some((l) => flagOf(l, blocked));
  const list = all.filter((s) => !ui.flagged || flagged(s));
  const sel = sub ? all.find((s) => s.id === dec(sub)) : undefined;
  const lines = sel ? (w.recs[sel.id] ?? []) : [];
  const flags = lines.filter((l) => flagOf(l, blocked)).length;
  const shown = lines.filter((l) => l[1].toLowerCase().includes(ui.q.trim().toLowerCase())).length;
  return (
    <section>
      <Head title="Recordings" />
      {all.length === 0 ? (
        <Empty icon="s_window">
          <b>No recordings yet.</b> They appear here after the first session ends.
        </Empty>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
            <ToggleGroup type="single" value={ui.flagged ? "flagged" : "all"} aria-label="Show">
              <ToggleGroupItem size="sm" value="all" onClick={() => setUiState({ flagged: false })}>
                All<span className="n">{all.length}</span>
              </ToggleGroupItem>
              <ToggleGroupItem size="sm" value="flagged" onClick={() => setUiState({ flagged: true })}>
                Flagged<span className="n">{all.filter(flagged).length}</span>
              </ToggleGroupItem>
            </ToggleGroup>
          </div>
          <div className="br-split">
            {list.length === 0 ? (
              <Card variant="panel" className="panel block br-pane">
                <Empty icon="search">
                  <b>No flagged recording.</b> Choose “All” to see every recording.
                </Empty>
              </Card>
            ) : (
              <ul
                className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs br-list"
                aria-label="Recordings"
              >
                {list.map((s) => (
                  <li key={s.id}>
                    <a
                      className="row grid items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
                      href={cl(s.id)}
                      aria-current={sel?.id === s.id ? "true" : undefined}
                    >
                      <div>
                        <span className="br-rec-top">
                          <b>{s.who}</b>
                          <span className="text-muted-foreground small">{ago(s.ended)}</span>
                        </span>
                        <p>
                          <span className="mono small">
                            {s.acct}@{s.res}
                          </span>
                        </p>
                        <p className="text-muted-foreground small">
                          {dur(s.ended! - s.started)} · {plural((w.recs[s.id] ?? []).length - 1, "command")}
                          {flagged(s) && (
                            <>
                              {" "}
                              ·{" "}
                              <span className="br-flagged">
                                <Icon name="alert" />
                                Flagged
                              </span>
                            </>
                          )}
                        </p>
                      </div>
                    </a>
                  </li>
                ))}
              </ul>
            )}
            {sel ? (
              <Card variant="panel" className="panel block" aria-label="Transcript">
                <div className="br-rec-head">
                  <div>
                    <h2>
                      {sel.who} on {sel.res}
                    </h2>
                    <p className="text-muted-foreground small">
                      <span className="mono">
                        {sel.acct}@{sel.res}
                      </span>{" "}
                      · {ago(sel.started)} · {dur(sel.ended! - sel.started)} ·{" "}
                      <span className={flags ? "br-flagged" : undefined}>{plural(flags, "flagged line")}</span>
                    </p>
                  </div>
                  <Button asChild variant="outline" size="sm">
                    <a href={sl(sel.id)}>View session</a>
                  </Button>
                </div>
                <div className="br-txhead">
                  <InputGroup className="h-8 w-full sm:w-64">
                    <InputGroupAddon>
                      <Icon name="search" />
                    </InputGroupAddon>
                    <InputGroupInput
                      type="search"
                      aria-label="Search this transcript"
                      value={ui.q}
                      onChange={(e) => setUiState({ q: e.target.value })}
                      placeholder="DROP, invoices…"
                    />
                  </InputGroup>
                  <span className="text-muted-foreground small" aria-live="polite">
                    {shown} of {plural(lines.length, "line")}
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    type="button"
                    className="ml-auto"
                    onClick={() => saveText(`${sel.id}-${sel.res}.txt`, transcriptText(sel, lines, blocked), say)}
                  >
                    Download transcript
                  </Button>
                </div>
                <Tx lines={lines} blocked={blocked} q={ui.q} />
                <p className="hint br-note br-redact">
                  <Icon name="lock" />
                  <span>Sensitive values are replaced with [redacted] before the recording is stored.</span>
                </p>
              </Card>
            ) : sub ? (
              <Card variant="panel" className="panel block br-pane">
                <Empty icon="search">
                  <b>No recording called “{dec(sub)}”.</b> It may still be live, or the id is wrong.{" "}
                  <a
                    className="ml-auto cursor-pointer rounded-sm py-0.5 text-[13px] font-semibold text-[var(--brand-text)] underline decoration-1 underline-offset-[3px] hover:decoration-2"
                    href={`${H}/recordings`}
                  >
                    Back to recordings
                  </a>
                </Empty>
              </Card>
            ) : (
              <Card variant="panel" className="panel block br-pane">
                <Empty icon="s_window">
                  <b>Pick a recording.</b> Its commands appear here, with risky lines marked.
                </Empty>
              </Card>
            )}
          </div>
        </>
      )}
    </section>
  );
}
