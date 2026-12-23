import { Check, Minus } from "lucide-react";
import { cn } from "cn";
import { useId } from "react";
import type { ComponentProps } from "react";
import { plate, plural, quiet, small } from "../classes/classes.js";

export interface RoleCompareProps extends Omit<ComponentProps<"fieldset">, "children"> {
  /** The roles, from the least to the most allowed. */
  roles: { name: string; people: number }[];
  /** What each role may do: one answer per role, in the order of `roles`. */
  can: { what: string; roles: boolean[] }[];
  /** The role this person has now. */
  current: string;
  /** The role picked. */
  value: string;
  /** Called with the role picked. */
  onValueChange: (role: string) => void;
}

export function RoleCompare({
  roles,
  can,
  current,
  value: pick,
  onValueChange,
  className,
  ...props
}: RoleCompareProps) {
  const name = useId();
  const now = roles.findIndex((r) => r.name === current);
  const at = roles.findIndex((r) => r.name === pick);
  const gains = can.filter((c) => c.roles[at] && !c.roles[now]).map((c) => c.what.toLowerCase());
  const loses = can.filter((c) => !c.roles[at] && c.roles[now]).map((c) => c.what.toLowerCase());
  return (
    <fieldset data-slot="role-compare" className={cn(plate, "min-w-0 overflow-hidden", className)} {...props}>
      <legend className="sr-only">Role</legend>
      <div className="relative overflow-x-auto">
        <table className={cn("w-full min-w-[480px] border-collapse", small)}>
          <thead>
            <tr className="border-b border-input">
              <td className="w-2/5" />
              {roles.map((r) => (
                <th
                  key={r.name}
                  scope="col"
                  className={cn("p-0 text-left align-top font-normal", pick === r.name && "bg-(--brand-weak)")}
                >
                  <label className="flex cursor-pointer items-start gap-2 px-3 py-2.5 has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-brand">
                    <input
                      type="radio"
                      name={name}
                      value={r.name}
                      checked={pick === r.name}
                      onChange={() => onValueChange(r.name)}
                      className="mt-0.5 size-4 accent-brand outline-none"
                    />
                    <span>
                      <b className="block font-semibold">{r.name}</b>
                      <span className={cn(quiet, pick === r.name && "text-foreground")}>
                        {r.name === current ? "Now" : plural(r.people, "person", "people")}
                      </span>
                    </span>
                  </label>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {can.map((c) => (
              <tr key={c.what} className="border-b last:border-0">
                <th scope="row" className="px-4 py-2 text-left font-normal">
                  {c.what}
                </th>
                {c.roles.map((yes, i) => (
                  <td key={roles[i].name} className={cn("px-3 py-2", pick === roles[i].name && "bg-(--brand-weak)")}>
                    {yes ? (
                      <Check aria-hidden className="size-4 text-(--brand-text)" />
                    ) : (
                      <Minus aria-hidden className="size-4 text-muted-foreground" />
                    )}
                    <span className="sr-only">{yes ? "Yes" : "No"}</span>
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p role="status" className={cn("min-h-10 border-t bg-secondary px-4 py-2.5", small)}>
        {pick === current
          ? `Stays ${current}. Nothing changes.`
          : [gains.length && `Gains: ${gains.join(", ")}.`, loses.length && `Loses: ${loses.join(", ")}.`]
              .filter(Boolean)
              .join(" ")}
      </p>
    </fieldset>
  );
}
