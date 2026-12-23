import { CircleAlert, CircleCheck, CircleDashed, RotateCw } from "lucide-react";
import { cn } from "cn";
import { useState } from "react";
import type { ComponentProps } from "react";
import { Button } from "../button";
import { mono, plate, plural, small } from "../classes/classes.js";
import { Spinner } from "../spinner";

export interface SyncTarget {
  /** Tells it from the others: two targets may share a name. */
  id: string;
  /** The kind of place: "GitHub Actions". */
  name: string;
  /** Which one of its kind: a repository, a cluster, a region. */
  detail: string;
  /** The version the target holds, or null before its first sync. */
  version: number | null;
  /** Why the last sync failed, and what to do. */
  error?: string;
}

export interface SyncTargetsProps extends Omit<ComponentProps<"section">, "children"> {
  /** The secret, by name. */
  secret: string;
  /** Its current version, which every target should hold. */
  version: number;
  /** Where it is synced to. */
  targets: SyncTarget[];
  /** Syncs one target, by its `id`. Put the result, or the reason it failed, in `targets` before it settles. Without it there are no buttons. */
  onSync?: (id: string) => Promise<void>;
}

export function SyncTargets({ secret, version, targets, onSync, className, ...props }: SyncTargetsProps) {
  const [busy, setBusy] = useState<string[]>([]);
  const good = targets.filter((t) => t.version === version && !t.error).length;
  const sync = async (id: string) => {
    setBusy((b) => [...b, id]);
    try {
      await onSync?.(id);
    } catch {
      // The caller says why in the target's `error`; here only the wait ends.
    } finally {
      setBusy((b) => b.filter((x) => x !== id));
    }
  };
  return (
    <section
      data-slot="sync-targets"
      aria-label={`Where ${secret} is synced`}
      className={cn(plate, className)}
      {...props}
    >
      <header className="flex flex-wrap items-baseline gap-x-3 border-b px-4 py-3">
        <h3 className={cn(mono, "text-[13px] font-medium")}>{secret}</h3>
        <span className={cn(mono, "text-muted-foreground")}>v{version}</span>
        <p
          role="status"
          className={cn("ml-auto", small, good === targets.length ? "text-(--live-text)" : "text-(--warning-text)")}
        >
          {good} of {targets.length} up to date
        </p>
      </header>
      <ul className="divide-y">
        {targets.map((t) => {
          const working = busy.includes(t.id);
          const ok = t.version === version && !t.error;
          const Icon = ok ? CircleCheck : t.error ? CircleAlert : CircleDashed;
          return (
            <li key={t.id} className={cn("flex min-h-14 flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2", small)}>
              {working ? (
                <Spinner className="size-4" />
              ) : (
                <Icon
                  aria-hidden
                  className={cn(
                    "size-4",
                    ok ? "text-(--live-text)" : t.error ? "text-(--destructive-text)" : "text-(--warning-text)",
                  )}
                />
              )}
              <span className="min-w-0 flex-1 basis-48">
                <b className="font-semibold">{t.name}</b> <span className="text-muted-foreground">{t.detail}</span>
                <span className={cn("block", t.error ? "text-(--destructive-text)" : "text-muted-foreground")}>
                  {working
                    ? "Sending the sealed value"
                    : t.error
                      ? t.error
                      : ok
                        ? `Has v${version}`
                        : t.version === null
                          ? "Not synced yet"
                          : `Still on v${t.version}, ${plural(version - t.version, "version")} behind`}
                </span>
              </span>
              {!ok && onSync && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={working}
                  onClick={() => void sync(t.id)}
                  aria-label={`${t.error ? "Try again" : "Sync now"}: ${t.name}, ${t.detail}`}
                >
                  <RotateCw aria-hidden /> {t.error ? "Try again" : "Sync now"}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
