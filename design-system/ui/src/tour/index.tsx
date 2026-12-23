import type { ReactNode } from "react";
import { EVENTS, Joyride, STATUS } from "react-joyride";
import type { EventData, Step, TooltipRenderProps } from "react-joyride";
import { X } from "lucide-react";
import { Button } from "../button";
import { cn } from "cn";

export interface TourStep {
  /** The element to spotlight: a CSS selector such as `[data-tour="new-secret"]`. */
  target: string;
  /** A few words: what this part is. */
  title: string;
  /** One or two short sentences: what to do here. */
  body: ReactNode;
  /** Where the card sits next to the element. @default "auto" */
  placement?: Step["placement"];
}

export interface TourProps {
  /** The steps, in order. */
  steps: TourStep[];
  /** Whether the tour runs. The component is controlled: the parent holds this state. */
  open: boolean;
  /** Called when the tour ends: `finished` is true after Done on the last step, false when it was closed early. */
  onClose: (finished: boolean) => void;
  /**
   * How long to wait for a step's element to appear, in ms, such as after the tour opened a page.
   * @default 4000
   */
  wait?: number;
  /** Extra classes for the card. */
  className?: string;
}

/**
 * A guided tour: dims the page, spotlights one element at a time and explains it in a small card with Back and Next.
 * Built on react-joyride (MIT), with the card drawn by the kit.
 */
export function Tour({ steps, open, onClose, wait = 4000, className }: TourProps) {
  const onEvent = (e: EventData) => {
    if (e.type !== EVENTS.TOUR_END && e.status !== STATUS.FINISHED && e.status !== STATUS.SKIPPED) return;
    onClose(e.status === STATUS.FINISHED);
  };
  return (
    <Joyride
      run={open}
      continuous
      steps={steps.map((s) => ({
        target: s.target,
        title: s.title,
        content: s.body,
        placement: s.placement ?? "auto",
      }))}
      onEvent={onEvent}
      tooltipComponent={(p: TooltipRenderProps) => <TourCard {...p} className={className} />}
      options={{
        skipBeacon: true,
        overlayColor: "var(--scrim)",
        spotlightRadius: 10,
        spotlightPadding: 6,
        offset: 12,
        zIndex: 80,
        targetWaitTimeout: wait,
        closeButtonAction: "skip",
        overlayClickAction: false,
      }}
    />
  );
}

function TourCard({
  index,
  size,
  isLastStep,
  step,
  backProps,
  primaryProps,
  closeProps,
  tooltipProps,
  className,
}: TooltipRenderProps & { className?: string }) {
  return (
    <div {...tooltipProps} data-slot="tour" className={cn("ls-tour", className)}>
      <header className="ls-tour-head">
        <span className="ls-tour-count">
          {String(index + 1).padStart(2, "0")} / {String(size).padStart(2, "0")}
        </span>
        <Button {...closeProps} variant="ghost" size="icon-xs" aria-label="Close the tour">
          <X />
        </Button>
      </header>
      {step.title && <h3 className="ls-tour-title">{step.title}</h3>}
      <div className="ls-tour-body">{step.content}</div>
      <div className="ls-tour-bar" aria-hidden="true">
        {Array.from({ length: size }, (_, i) => (
          <span key={i} data-on={i <= index || undefined} />
        ))}
      </div>
      <footer className="ls-tour-foot">
        {index > 0 && (
          <Button {...backProps} variant="ghost" size="xs">
            Back
          </Button>
        )}
        {/* Its own words name it: joyride's label says "Last" where the button reads Done. */}
        <Button {...primaryProps} aria-label={undefined} title={undefined} size="xs">
          {isLastStep ? "Done" : "Next"}
        </Button>
      </footer>
    </div>
  );
}
