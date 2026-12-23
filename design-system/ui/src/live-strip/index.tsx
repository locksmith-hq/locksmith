import { CirclePause, Pause, Play } from "lucide-react";
import { cn } from "cn";
import type { ComponentProps } from "react";
import { Button } from "../button";
import { AgentLogo } from "../agent-logo";
import { plural, small } from "../classes/classes.js";
import { LiveDot } from "../live-dot";

export interface LiveStripProps extends Omit<ComponentProps<"div">, "children"> {
  /** The agents working now. The first four show their logos. */
  agents: { name: string; logo?: string }[];
  /** The last thing one of them did: "codex-billing called api.stripe.com, 6 seconds ago". */
  last?: string;
  /** Whether every agent is paused. */
  paused: boolean;
  /** Pauses or resumes every agent. Without it the strip has no button. */
  onPausedChange?: (paused: boolean) => void;
}

export function LiveStrip({ agents, last, paused, onPausedChange, className, ...props }: LiveStripProps) {
  return (
    <div
      data-slot="live-strip"
      data-paused={paused || undefined}
      className={cn(
        "flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl border px-3 py-1.5",
        paused ? "border-(--destructive-border) bg-(--destructive-weak)" : "bg-card",
        small,
        className,
      )}
      {...props}
    >
      <p role="status" className="inline-flex items-center gap-2 font-semibold">
        {paused ? (
          <>
            <CirclePause aria-hidden className="size-4 text-(--destructive-text)" />
            <span className="text-(--destructive-text)">Every agent is paused</span>
          </>
        ) : (
          <>
            {agents.length > 0 && <LiveDot pulse />}
            {plural(agents.length, "agent")} working
          </>
        )}
      </p>
      <span aria-hidden className={cn("flex -space-x-1.5", paused && "opacity-50 grayscale")}>
        {agents.slice(0, 4).map((a) => (
          <AgentLogo
            key={a.name}
            logo={a.logo}
            type={a.logo ? "person" : "agent_identity"}
            size={22}
            className="ring-2 ring-card"
          />
        ))}
      </span>
      <span className="min-w-0 flex-1 basis-40 truncate text-muted-foreground">
        {paused ? "New calls are refused. Secrets can still be read and exported." : last}
      </span>
      {onPausedChange && (
        <Button
          type="button"
          size="xs"
          variant={paused ? "outline" : "destructive"}
          onClick={() => onPausedChange(!paused)}
        >
          {paused ? <Play aria-hidden /> : <Pause aria-hidden />}
          {paused ? "Resume agents" : "Pause agents"}
        </Button>
      )}
    </div>
  );
}
