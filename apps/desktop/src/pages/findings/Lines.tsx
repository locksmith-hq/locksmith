// The lines of a file around a key. The window gets them with every secret masked (`src-tauri/src/findings/around.rs`).
import { Fragment, useEffect, useState } from "react";
import { KeyRound } from "lucide-react";
import { Loader } from "@locksmith-hq/ui/loader";
import { messageOf } from "../../lib/bridge";
import { linesAround, refresh, type Finding, type Line } from "./store";

const DOTS = "\u2022".repeat(8);

export const Part = ({ part }: { part: Line["parts"][number] }) => {
  if (part === "key")
    return (
      <mark className="inline-flex items-center gap-1.5 rounded-sm bg-(--destructive-text) px-1.5 align-middle leading-5 font-medium text-(--card)">
        <KeyRound className="size-3" aria-hidden="true" />
        <span aria-hidden="true">{DOTS}</span>
        <span className="sr-only">the key, hidden</span>
      </mark>
    );
  if (part === "hidden")
    return (
      <span className="text-muted-foreground">
        <span aria-hidden="true">{DOTS}</span>
        <span className="sr-only">hidden</span>
      </span>
    );
  return part.text;
};

export function Lines({ finding: { id, modified, lines, change } }: { finding: Finding }) {
  const [is, setIs] = useState<{ lines?: Line[]; error?: string }>({});
  const at = lines.join();
  useEffect(() => {
    let left = false;
    linesAround(id).then(
      (read) => !left && setIs({ lines: read }),
      (e: unknown) => {
        if (left) return;
        setIs({ error: messageOf(e) });
        // The file changed, so the finding may have too.
        void refresh();
      },
    );
    return () => {
      left = true;
    };
  }, [id, modified, at]);

  if (is.error)
    return (
      <div className="px-4 py-3 text-sm">
        <p className="text-muted-foreground">{is.error}</p>
        {change && (
          <pre className="mt-2 font-mono text-xs leading-6 whitespace-pre-wrap wrap-anywhere">
            {change.edits.map((e) => e.before).join("\n")}
          </pre>
        )}
      </div>
    );
  if (!is.lines) return <Loader label="Reading the file" />;
  return (
    <ol
      aria-label="Lines around the key"
      className="m-0 grid list-none grid-cols-[auto_minmax(0,1fr)] p-0 py-2 font-mono text-[0.8125rem] leading-7"
    >
      {is.lines.map((l, i) => {
        const lit = l.parts.includes("key");
        const before = is.lines![i - 1];
        return (
          <Fragment key={l.number}>
            {before && before.number + 1 < l.number && (
              <li className="col-span-2 grid grid-cols-subgrid text-muted-foreground" aria-hidden="true">
                <span className="pr-4 pl-4 text-right">{"\u22ee"}</span>
              </li>
            )}
            <li className={`col-span-2 grid grid-cols-subgrid ${lit ? "bg-(--destructive-weak)" : ""}`}>
              <span
                className={`pr-4 pl-4 text-right tabular-nums select-none ${lit ? "font-medium text-(--destructive-text)" : "text-muted-foreground"}`}
              >
                {l.number}
              </span>
              <code className="min-w-0 pr-4 font-mono wrap-anywhere whitespace-pre-wrap">
                {l.parts.map((p, k) => (
                  <Part key={k} part={p} />
                ))}
              </code>
            </li>
          </Fragment>
        );
      })}
    </ol>
  );
}
