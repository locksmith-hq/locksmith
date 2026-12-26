import { Facts } from "@locksmith-hq/ui/facts";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import type { Finding } from "./store";

const Mono = ({ children }: { children: string }) => <span className="font-mono text-xs">{children}</span>;

/** What is known about a finding, and what to do about it. The key itself never reaches the window. */
export function Details({ finding: f }: { finding: Finding }) {
  const facts = [
    f.change && { label: "Name", value: <Mono>{f.change.name}</Mono> },
    f.change && { label: "In the file", value: <Mono>{f.change.before}</Mono> },
    f.repository && { label: "Repository", value: f.repository },
    f.modified !== null && { label: "File changed", value: <TimeStamp at={f.modified} /> },
    {
      label: "Confidence",
      value: f.sure
        ? "High: only this type of key has this format"
        : "Medium: it looks like a secret, and so does its name",
    },
    { label: "Rule", value: <Mono>{f.rule}</Mono> },
  ].filter((x) => !!x);
  return (
    <div className="grid gap-3">
      <Facts className="[&>dd]:min-w-0 [&>dd]:wrap-anywhere" items={facts} />
      <p>
        {f.change
          ? "Any program that can read this file can read the key. Move it to the workspace, then replace it with a new one."
          : f.removes !== null
            ? "Any program that can read this file can read the key. It cannot be moved from here, because that could break the file. Remove it, then replace it with a new one."
            : "Any program that can read this file can read the key. Taking it out could break the file, so remove it yourself, then replace it with a new one."}
      </p>
      {f.ignore && (
        <div className="grid gap-1.5 text-muted-foreground">
          <p>
            Not a key? Add this line to <Mono>{f.ignore.file}</Mono> and scan again.
          </p>
          <pre className="rounded-md bg-muted px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap text-foreground">
            {f.ignore.line}
          </pre>
        </div>
      )}
    </div>
  );
}
