import { CircleCheck, CircleX } from "lucide-react";
import { cn } from "cn";
import { useId, useState } from "react";
import type { ComponentProps } from "react";
import { Button } from "../button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "../select";
import { mono, plate, small } from "../classes/classes.js";
import { AgentLogo } from "../agent-logo";

export interface AccessRequestProps extends Omit<ComponentProps<"section">, "children"> {
  /** The agent that asks. */
  agent: string;
  /** The agent's brand, as `AgentLogo` takes it. */
  logo?: string;
  /** Who the agent acts for. */
  person?: string;
  /** The secret it wants to use, by name. */
  secret: string;
  /** Where the secret lives: "billing / production". */
  scope: string;
  /** What it wants to do with it: "POST api.stripe.com/v1/refunds". */
  call: string;
  /** The agent's own words. Shown as a quote and marked as not verified, since nothing checks them. */
  reason?: string;
  /**
   * How long it can be allowed for, the first one chosen at the start.
   * @default This call only, 1 hour, 8 hours
   */
  lengths?: { value: string; label: string }[];
  /** What was decided. Without it the card asks. */
  decision?: "allowed" | "denied";
  /** The decision is being saved: both buttons wait. */
  busy?: boolean;
  /** Called with the decision and the chosen length. Pass the outcome back as `decision`. */
  onDecide: (decision: "allowed" | "denied", length: string) => void;
}
const LENGTHS = [
  { value: "once", label: "This call only" },
  { value: "1h", label: "For 1 hour" },
  { value: "8h", label: "For 8 hours" },
];

export function AccessRequest(p: AccessRequestProps) {
  const {
    agent,
    logo,
    person,
    secret,
    scope,
    call,
    reason,
    lengths = LENGTHS,
    decision,
    busy,
    onDecide,
    className,
    ...props
  } = p;
  const [length, setLength] = useState(lengths[0]?.value ?? "");
  const id = useId();
  return (
    <section
      data-slot="access-request"
      aria-labelledby={id}
      className={cn(plate, "max-w-lg overflow-hidden", className)}
      {...props}
    >
      <div className="flex gap-3 p-4">
        <AgentLogo logo={logo} size={32} />
        <div className="min-w-0 flex-1">
          <h3 id={id} className="text-sm leading-5 font-semibold">
            {agent} asks to use <span className="font-mono text-[13px] [overflow-wrap:anywhere]">{secret}</span>
          </h3>
          <p className={cn("text-muted-foreground", small)}>
            {person ? `${person}, ` : ""}
            {scope}
          </p>
          <p className={cn(mono, "mt-3 rounded-lg border bg-(--well) px-2.5 py-1.5 [overflow-wrap:anywhere]")}>
            {call}
          </p>
          {reason && (
            <blockquote className={cn("mt-3 text-muted-foreground", small)}>
              <span className="text-foreground">“{reason}”</span> The agent wrote this. It is not verified.
            </blockquote>
          )}
        </div>
      </div>
      <div className="flex min-h-14 flex-wrap items-center gap-2 border-t bg-secondary px-4 py-2" aria-live="polite">
        {!decision ? (
          <>
            <Select value={length} onValueChange={setLength}>
              <SelectTrigger size="sm" aria-label="How long to allow it" className="mr-auto">
                <SelectValue />
              </SelectTrigger>
              <SelectContent position="popper">
                {lengths.map(({ value: v, label: l }) => (
                  <SelectItem key={v} value={v}>
                    {l}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              type="button"
              size="sm"
              variant="destructive"
              disabled={busy}
              onClick={() => onDecide("denied", length)}
            >
              Deny
            </Button>
            <Button type="button" size="sm" disabled={busy} onClick={() => onDecide("allowed", length)}>
              Allow
            </Button>
          </>
        ) : (
          <p className={cn("mr-auto inline-flex items-center gap-2 font-medium", small)}>
            {decision === "allowed" ? (
              <CircleCheck aria-hidden className="size-4 text-(--live-text)" />
            ) : (
              <CircleX aria-hidden className="size-4 text-(--destructive-text)" />
            )}
            {decision === "allowed" ? "Allowed" : "Denied. The agent was told no."}
          </p>
        )}
      </div>
    </section>
  );
}
