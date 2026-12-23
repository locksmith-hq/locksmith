import { Check, ChevronsUpDown, TriangleAlert } from "lucide-react";
import { cn } from "cn";
import type { ComponentProps } from "react";
import { mono, plate, plural, small } from "../classes/classes.js";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "../dropdown-menu";
import { Button } from "../button";

export interface EnvironmentSwitcherProps extends Omit<ComponentProps<"div">, "children"> {
  /** The project the environments belong to. */
  project: string;
  /** Its environments. One marked `production` turns the bar amber while it is open. */
  environments: { name: string; secrets: number; production?: boolean }[];
  /** The environment that is open. */
  value: string;
  /** Called with the environment to open. */
  onValueChange: (name: string) => void;
}

export function EnvironmentSwitcher({
  project,
  environments,
  value: on,
  onValueChange,
  className,
  ...props
}: EnvironmentSwitcherProps) {
  const env = environments.find((e) => e.name === on);
  return (
    <div
      data-slot="environment-switcher"
      data-production={env?.production || undefined}
      className={cn(
        plate,
        "flex min-h-12 flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 transition-colors duration-180",
        env?.production && "border-(--warning-border) bg-(--warning-weak)",
        className,
      )}
      {...props}
    >
      <span className={cn("pl-1 text-muted-foreground", small)}>{project}</span>
      <span aria-hidden className="text-muted-foreground">
        /
      </span>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button type="button" size="sm" variant="outline" aria-label={`Environment: ${on}. Switch`}>
            {on} <ChevronsUpDown aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-64">
          {environments.map((e) => (
            <DropdownMenuItem key={e.name} onSelect={() => onValueChange(e.name)}>
              <Check aria-hidden className={cn(e.name !== on && "invisible")} />
              <span className="flex-1">
                {e.name}
                {e.name === on && <span className="sr-only">, open now</span>}
              </span>
              {e.production && <TriangleAlert aria-label="Production" className="text-(--warning-text)" />}
              <span className={cn(mono, "text-muted-foreground")}>{e.secrets}</span>
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <p
        role="status"
        className={cn("ml-auto pr-1", small, env?.production ? "text-(--warning-text)" : "text-muted-foreground")}
      >
        {env?.production ? "Changes here reach live systems" : plural(env?.secrets ?? 0, "secret")}
      </p>
    </div>
  );
}
