import { Badge } from "@locksmith-hq/ui/badge";
import { Field, FieldContent, FieldDescription, FieldLabel, FieldTitle } from "@locksmith-hq/ui/field";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import type { ComponentType } from "react";

export interface Choice<T extends string> {
  id: T;
  title: string;
  about: string;
  icon?: ComponentType<{ className?: string }>;
  /** Shown, but it cannot be picked yet. */
  soon?: boolean;
}

/** Choice cards: a radio per option, with a title and one line each. */
export function ChoiceCards<T extends string>({
  id,
  label,
  value,
  onChange,
  options,
  className,
}: {
  /** Starts each radio's id: `<id>-<option>`. */
  id: string;
  label: string;
  value: T;
  onChange: (v: T) => void;
  options: readonly Choice<T>[];
  className?: string;
}) {
  return (
    <RadioGroup value={value} onValueChange={(v) => onChange(v as T)} aria-label={label} className={className}>
      {options.map(({ id: option, title, about, icon: Icon, soon }) => (
        <FieldLabel key={option} htmlFor={`${id}-${option}`}>
          <Field orientation="horizontal" data-disabled={soon || undefined}>
            <FieldContent>
              <FieldTitle>
                {Icon && <Icon className="size-4 text-muted-foreground" />}
                {title}
                {soon && (
                  <Badge variant="outline" className="ml-auto">
                    Soon
                  </Badge>
                )}
              </FieldTitle>
              <FieldDescription>{about}</FieldDescription>
            </FieldContent>
            <RadioGroupItem value={option} id={`${id}-${option}`} disabled={soon} />
          </Field>
        </FieldLabel>
      ))}
    </RadioGroup>
  );
}
