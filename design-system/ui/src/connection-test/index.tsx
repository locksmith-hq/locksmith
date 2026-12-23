import { CircleAlert, CircleCheck, CircleDashed } from "lucide-react";
import { cn } from "cn";
import { useEffect, useRef, useState } from "react";
import type { ComponentProps } from "react";
import { Spinner } from "../spinner";
import { Button } from "../button";
import { mono, plate, small } from "../classes/classes.js";

export interface TestStep {
  /** What is checked: "Address", "Sign-in". */
  name: string;
  /** Resolves with what it found, or throws an Error whose message says how to fix it. */
  run: () => Promise<string>;
}

export interface ConnectionTestProps extends Omit<ComponentProps<"section">, "children"> {
  /** What is tested: a host or a connection's name. */
  target: string;
  /** The checks in order. The test stops at the first one that fails. */
  steps: TestStep[];
}

export function ConnectionTest({ target, steps, className, ...props }: ConnectionTestProps) {
  const [found, setFound] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => void (live.current = false);
  }, []);
  const run = async () => {
    setFound([]);
    setError("");
    setBusy(true);
    try {
      for (const s of steps) {
        const said = await s.run();
        if (!live.current) return;
        setFound((f) => [...f, said]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "It did not work.");
    }
    setBusy(false);
  };
  const passed = steps.length > 0 && found.length === steps.length;
  return (
    <section data-slot="connection-test" aria-label={`Test ${target}`} className={cn(plate, className)} {...props}>
      <header className="flex min-h-13 flex-wrap items-center gap-3 border-b px-4 py-2">
        <h3 className={cn(mono, "text-[13px] font-medium")}>{target}</h3>
        <span
          role="status"
          className={cn(
            "mr-auto",
            small,
            error ? "text-(--destructive-text)" : passed ? "text-(--live-text)" : "text-muted-foreground",
          )}
        >
          {busy
            ? `Checking ${steps[found.length]?.name.toLowerCase()}`
            : error
              ? `Stopped at ${steps[found.length]?.name.toLowerCase()}`
              : passed
                ? "Connected"
                : "Not tested yet"}
        </span>
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void run()}>
          {error || passed ? "Test again" : "Test connection"}
        </Button>
      </header>
      <ol className="px-4 py-2">
        {steps.map((s, i) => {
          const ok = i < found.length;
          const now = i === found.length;
          const bad = now && !!error;
          return (
            <li key={s.name} className={cn("flex gap-3 py-1.5", small)}>
              <span className="grid h-[18px] place-items-center">
                {ok ? (
                  <CircleCheck aria-hidden className="size-4 text-(--live-text)" />
                ) : bad ? (
                  <CircleAlert aria-hidden className="size-4 text-(--destructive-text)" />
                ) : now && busy ? (
                  <Spinner className="size-4" />
                ) : (
                  <CircleDashed aria-hidden className="size-4 text-muted-foreground" />
                )}
              </span>
              <span className="min-w-0 flex-1">
                <span className={cn(ok || bad ? "font-medium" : "text-muted-foreground")}>{s.name}</span>
                {ok && <span className="text-muted-foreground"> {found[i]}</span>}
                {bad && <span className="mt-0.5 block text-(--destructive-text)">{error}</span>}
              </span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
