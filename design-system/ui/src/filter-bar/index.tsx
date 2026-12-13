import { useState } from "react";
import type { ComponentProps } from "react";
import { cn } from "cn";
import { ChevronDown, ListFilter } from "lucide-react";
import { Button } from "../button";
import { Checkbox } from "../checkbox";
import { Chip } from "../chip";
import { Popover, PopoverContent, PopoverTrigger } from "../popover";
import { RadioGroup, RadioGroupItem } from "../radio-group";
import { useLabels } from "../labels";

export type Filter = {
  key: string;
  label: string;
  options: string[];
  /** One pick at most, from radio buttons: a time window, a sort. The button shows the pick instead of a count. */
  single?: boolean;
};
export type FilterValue = Record<string, string[]>;

export interface FilterBarProps extends Omit<ComponentProps<"div">, "onChange" | "defaultValue"> {
  /** The filters. Each opens a list of `options` to tick; `key` names it in the value. */
  filters: Filter[];
  /** Starting picks, by filter `key`. The bar keeps its own state after that. */
  defaultValue?: FilterValue;
  /** Called with every filter's picks each time one changes. A filter with no picks is left out. */
  onChange?: (value: FilterValue) => void;
  /**
   * One Filter button that opens every filter in a single popover, instead of a button per filter, and each pick shown
   * as a chip that removes it. For lists with many filters, which would otherwise fill a phone's first screen. On by
   * default when there are more than two filters, so every list with many filters looks the same; pass `false` to keep
   * a button per filter.
   */
  collapsed?: boolean;
}

const withoutKey = (value: FilterValue, key: string): FilterValue => {
  const { [key]: _, ...rest } = value;
  return rest;
};

// One row above a list: a search (the children), a button per filter with a count of its picks, and a way to clear them
// all. With `collapsed`, one button holds every filter and the picks show as removable chips.
export function FilterBar({
  filters,
  defaultValue,
  onChange,
  collapsed: collapsedProp,
  className,
  children,
  ...props
}: FilterBarProps) {
  const collapsed = collapsedProp ?? (filters?.length ?? 0) > 2;
  const t = useLabels();
  const [value, setValue] = useState<FilterValue>(defaultValue ?? {});
  const put = (next: FilterValue) => {
    setValue(next);
    onChange?.(next);
  };
  function choose(key: string, option: string) {
    put({ ...value, [key]: [option] });
  }
  function toggle(key: string, option: string) {
    const had = value[key] ?? [];
    const picks = had.includes(option) ? had.filter((o) => o !== option) : [...had, option];
    const rest = withoutKey(value, key);
    put(picks.length ? { ...rest, [key]: picks } : rest);
  }
  const options = (f: Filter) => {
    const picks = value[f.key] ?? [];
    return f.single ? (
      <RadioGroup
        className="ls-filter-opts"
        value={picks[0] ?? ""}
        onValueChange={(o) => choose(f.key, o)}
        aria-label={f.label}
      >
        {f.options.map((o) => (
          <label key={o} className="flex cursor-pointer items-center gap-2">
            <RadioGroupItem value={o} />
            {o}
          </label>
        ))}
      </RadioGroup>
    ) : (
      <div className="ls-filter-opts" role="group" aria-label={f.label}>
        {f.options.map((o) => (
          <label key={o} className="flex cursor-pointer items-center gap-2">
            <Checkbox checked={picks.includes(o)} onCheckedChange={() => toggle(f.key, o)} />
            {o}
          </label>
        ))}
      </div>
    );
  };
  const list = filters || [];
  const count = list.reduce((n, f) => n + (value[f.key]?.length ?? 0), 0);
  return (
    <div
      data-slot="filter-bar"
      className={cn("ls-filter-bar", className)}
      role="group"
      aria-label={t.filters}
      {...props}
    >
      {children}
      {collapsed ? (
        <>
          <Popover>
            <PopoverTrigger asChild>
              <Button variant="outline" size="sm">
                <ListFilter />
                {t.filter}
                {count ? <span className="ls-filter-n">{count}</span> : null}
              </Button>
            </PopoverTrigger>
            <PopoverContent align="start" className="ls-filter-all" aria-label={t.filters}>
              {list.map((f) => (
                <section key={f.key} className="ls-filter-group">
                  <h3 className="ls-filter-head">{f.label}</h3>
                  {options(f)}
                </section>
              ))}
            </PopoverContent>
          </Popover>
          {list.flatMap((f) =>
            (value[f.key] ?? []).map((o) => (
              <Chip
                key={`${f.key}:${o}`}
                onRemove={() => (f.single ? put(withoutKey(value, f.key)) : toggle(f.key, o))}
              >{`${f.label}: ${o}`}</Chip>
            )),
          )}
        </>
      ) : (
        list.map((f) => {
          const picks = value[f.key] ?? [];
          return (
            <Popover key={f.key}>
              <PopoverTrigger asChild>
                <Button variant="outline" size="sm">
                  {f.single && picks.length ? `${f.label}: ${picks[0]}` : f.label}
                  {!f.single && picks.length ? <span className="ls-filter-n">{picks.length}</span> : null}
                  <ChevronDown />
                </Button>
              </PopoverTrigger>
              <PopoverContent align="start" className="w-auto min-w-44" aria-label={t.filterBy(f.label)}>
                {options(f)}
              </PopoverContent>
            </Popover>
          );
        })
      )}
      {Object.keys(value).length ? (
        <Button variant="ghost" size="sm" onClick={() => put({})}>
          Clear filters
        </Button>
      ) : null}
    </div>
  );
}
