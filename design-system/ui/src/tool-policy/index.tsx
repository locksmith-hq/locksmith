import { cn } from "cn";
import { Ban, Check, Hand } from "lucide-react";
import type { ComponentProps } from "react";
import { mono, plate, quiet } from "../classes/classes.js";
import { ToggleGroup, ToggleGroupItem } from "../toggle-group";

/** What happens when an agent calls the tool: it runs, a person is asked, or it is refused. */
export type Rule = "allow" | "ask" | "deny";

export interface ToolPolicyProps extends Omit<ComponentProps<"div">, "onChange"> {
  /** The tools with their rules now, in groups that share a risk: "Read", "Write". */
  groups: { name: string; note: string; tools: { name: string; rule: Rule }[] }[];
  /** Called with the tools to change, one or a whole group, and their new rule. */
  onChange: (tools: string[], rule: Rule) => void;
}

const RULES: [Rule, string, typeof Check][] = [
  ["allow", "Allow", Check],
  ["ask", "Ask", Hand],
  ["deny", "Deny", Ban],
];

function RulePick({ value, label, onPick }: { value: Rule | ""; label: string; onPick: (r: Rule) => void }) {
  return (
    <ToggleGroup type="single" value={value} onValueChange={(v) => v && onPick(v as Rule)} aria-label={label}>
      {RULES.map(([r, text, Icon]) => (
        <ToggleGroupItem
          key={r}
          value={r}
          className={cn(
            "gap-1.5 px-2.5",
            r === "allow" && "data-[state=on]:text-(--live-text)",
            r === "ask" && "data-[state=on]:text-(--warning-text)",
            r === "deny" && "data-[state=on]:text-(--destructive-text)",
          )}
        >
          <Icon aria-hidden className="size-3.5" />
          {text}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  );
}

export function ToolPolicy({ groups, onChange, className, ...props }: ToolPolicyProps) {
  return (
    <div data-slot="tool-policy" className={cn(plate, "divide-y", className)} {...props}>
      {groups.map((g) => {
        const first = g.tools[0]?.rule;
        const shared = first && g.tools.every((t) => t.rule === first) ? first : "";
        return (
          <section key={g.name} aria-label={g.name} className="px-4 py-3">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <div className="mr-auto">
                <h3 className="text-sm font-semibold">{g.name}</h3>
                <p className={quiet}>{shared || !g.tools.length ? g.note : "Mixed: each tool has its own rule"}</p>
              </div>
              <RulePick
                value={shared}
                label={`Every tool in ${g.name}`}
                onPick={(r) =>
                  onChange(
                    g.tools.map((t) => t.name),
                    r,
                  )
                }
              />
            </div>
            <ul className="mt-2 ml-1 border-l pl-4">
              {g.tools.map(({ name: n, rule }) => (
                <li key={n} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-1.5">
                  <code className={mono}>{n}</code>
                  <RulePick value={rule} label={n} onPick={(r) => onChange([n], r)} />
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}
