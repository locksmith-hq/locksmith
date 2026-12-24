// Picking one secret: a search over the secrets the viewer can see, each shown with where it lives. Bindings and MCP
// servers use it to say which secret the gateway signs in with; neither ever reads the value.
import { Button } from "@locksmith-hq/ui/button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@locksmith-hq/ui/command";
import { Item, ItemActions } from "@locksmith-hq/ui/item";
import { KeyRound } from "lucide-react";
import type { Secret } from "./gateway-data";

/** The secret as one row: icon, name and where it lives. */
function SecretRow({ s }: { s: Secret }) {
  return (
    <>
      <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
        <KeyRound className="size-4" />
      </span>
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className="mono truncate text-sm font-medium" title={s.name}>
          {s.name}
        </span>
        <span className="truncate text-xs text-muted-foreground">
          {s.project} · {s.env}
          {s.cloudRole
            ? " · Cloud role"
            : s.version === 0 && <span className="text-(--warning-text)"> · No value yet</span>}
        </span>
      </span>
    </>
  );
}

/** The chosen secret with a Change button, or a search over `offered` until one is chosen. */
export function SecretPicker({
  chosen,
  offered,
  onPick,
  onClear,
  autoFocus,
  short,
}: {
  chosen: Secret | undefined;
  offered: readonly Secret[];
  onPick: (s: Secret) => void;
  onClear: () => void;
  autoFocus?: boolean;
  /** A shorter list, for a form with other fields beside it. */
  short?: boolean;
}) {
  if (chosen)
    return (
      <Item variant="outline" className="flex-nowrap gap-3 px-3 py-2.5">
        <SecretRow s={chosen} />
        <ItemActions>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={onClear}
            aria-label={`Change secret: ${chosen.name}`}
          >
            Change
          </Button>
        </ItemActions>
      </Item>
    );
  return (
    <Command label="Search secrets" className="h-auto border shadow-none">
      <CommandInput aria-required autoFocus={autoFocus} placeholder="Search secrets" />
      <CommandList className={short ? "max-h-22" : "max-h-52"}>
        <CommandEmpty>No secret matches.</CommandEmpty>
        <CommandGroup>
          {offered.map((s) => (
            <CommandItem
              key={s.id}
              value={s.id}
              keywords={[s.name, s.project, s.env]}
              onSelect={() => onPick(s)}
              className="gap-3"
            >
              <SecretRow s={s} />
            </CommandItem>
          ))}
        </CommandGroup>
      </CommandList>
    </Command>
  );
}
