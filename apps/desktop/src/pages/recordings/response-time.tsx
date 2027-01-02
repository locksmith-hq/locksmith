// How long a response took, from the prompt to the agent's last words. It counts on while the agent still works on it.
import { useEffect, useState } from "react";
import type { Exchange } from "./exchanges";
import { span } from "./moment-item";

/** None under a second. */
export function ResponseTime({
  of: { t, until },
  answering,
  label,
}: {
  of: Exchange;
  answering: boolean;
  label?: string;
}) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!answering) return;
    const tick = () => setNow(Date.now() / 1000);
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [answering]);
  const took = (answering ? Math.max(until, now) : until) - t;
  if (took < 1) return null;
  return (
    <span className="tabular-nums">
      {label && `${label} `}
      <span className={label && "font-semibold text-foreground"}>{span(took)}</span>
    </span>
  );
}
