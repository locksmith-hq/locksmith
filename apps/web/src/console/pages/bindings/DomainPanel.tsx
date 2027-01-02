// One host, and the secrets bound to it.
import { label, type Secret } from "../gateway-data";
import { Badge } from "@locksmith-hq/ui/badge";
import { KeyRound } from "lucide-react";
import {
  domainMark,
  domainUsage,
  faviconUrl,
  kindLabel,
  secretsOf,
  signInOf,
  sourceLabel,
  type Binding,
  type BindingKind,
  type Domain,
} from "../bindings-data";
import { useState } from "react";
import { CATALOG_LOGOS } from "../mcp-logo";
import { providerIcon } from "@locksmith/integrations";
import { BrandIcon } from "@locksmith-hq/ui/brand-icon";
import { setting } from "../../runtimeSettings";
import { BindingIcon } from "./BindingPanel";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import { Icon, ago } from "../../kit";
import { Item, ItemActions } from "@locksmith-hq/ui/item";
import { TestDatabase } from "../../DatabaseTest";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Button } from "@locksmith-hq/ui/button";

/** A secret as a chip: its name, and where it lives on hover and for screen readers. */
export function SecretChip({ s, fallback }: { s: Secret | undefined; fallback: string }) {
  return (
    <Badge variant="outline" className="mono max-w-full whitespace-nowrap" title={s ? label(s) : fallback}>
      <KeyRound />
      {s ? s.name : fallback}
      {s && (
        <span className="min-w-0 overflow-hidden font-sans font-normal text-ellipsis opacity-75">
          {s.project}/{s.env}
        </span>
      )}
    </Badge>
  );
}

/**
 * The service's own mark when the console carries it, else the binding kind's icon. Only an install that turned favicons
 * on (`faviconUrl`) asks Google for the rest.
 */
export function DomainIcon({ domain }: { domain: Domain }) {
  const [failed, setFailed] = useState(false);
  const id = domainMark(domain);
  const mark = id ? (CATALOG_LOGOS[id] ?? providerIcon(id)) : undefined;
  if (mark) return <BrandIcon svg={mark.svg} mono={mark.mono} size={16} className="shrink-0" />;
  const src = faviconUrl(domain, setting("VITE_FAVICONS") === "1");
  if (failed || !src)
    return <BindingIcon kind={domain.kinds[0] ?? "http"} className="size-4 shrink-0 text-muted-foreground" />;
  return (
    <img
      src={src}
      alt=""
      width={16}
      height={16}
      loading="lazy"
      referrerPolicy="no-referrer"
      className="size-4 shrink-0 rounded-sm"
      onError={() => setFailed(true)}
    />
  );
}

/** The domain's kinds as icons with names. */
export function Kinds({ kinds }: { kinds: BindingKind[] }) {
  return (
    <span className="flex flex-wrap gap-x-2 text-xs text-muted-foreground">
      {kinds.map((k) => (
        <span key={k} className="inline-flex items-center gap-1">
          <BindingIcon kind={k} className="size-3" />
          {kindLabel(k)}
        </span>
      ))}
    </span>
  );
}

/** One domain: every secret it sends, with each one's sign-in, who set it and its actions. */
export function DomainPanel({
  d,
  secretOf,
  usage,
  onAdd,
  onEdit,
  onRemove,
  onClose,
  canEdit,
}: {
  d: Domain;
  secretOf: (id: string) => Secret | undefined;
  usage: ReturnType<typeof domainUsage>;
  /** Only an owner or admin may change bindings; a member sees them read-only. */
  canEdit: boolean;
  onAdd: () => void;
  onEdit: (b: Binding) => void;
  onRemove: (b: Binding) => void;
  onClose: () => void;
}) {
  const n = d.bindings.length;
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
        <SheetHeader icon={<BindingIcon kind={d.kinds[0] ?? "http"} />}>
          <SheetTitle className="mono truncate">{d.label}</SheetTitle>
          <SheetDescription>
            {n} {n === 1 ? "secret" : "secrets"}
            {usage ? ` · ${usage.week.toLocaleString("en-US")} calls in 7 days` : ""}
            {usage?.last ? ` · last ${ago(usage.last)}` : ""}
          </SheetDescription>
        </SheetHeader>
        <SheetBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-3">
          <h3 className="text-sm font-medium">Secrets</h3>
          <ul className="grid gap-2" aria-label={`Secrets sent to ${d.label}`}>
            {d.bindings.map((b) => {
              const ids = secretsOf(b);
              const key = secretOf(ids[0] ?? "");
              const parts = ids.slice(1).map((id) => secretOf(id)?.name ?? "Unknown secret");
              return (
                <li key={b.id}>
                  <Item variant="outline" className="flex-nowrap items-start gap-3 px-3 py-2.5">
                    <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
                      <KeyRound className="size-4" />
                    </span>
                    <span className="grid min-w-0 flex-1 gap-1">
                      <span className="mono truncate text-sm font-medium">
                        {key?.name ?? "Unknown secret"}
                        {parts.length > 0 && <span className="text-muted-foreground"> + {parts.join(" + ")}</span>}
                      </span>
                      <span className="truncate text-xs text-muted-foreground">
                        {key ? `${key.project} · ${key.env}` : "—"} · {signInOf(b)}
                      </span>
                      <span className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                        <Badge variant={b.source === "first_use" ? "outline" : "secondary"}>
                          {sourceLabel(b.source)}
                        </Badge>
                        <span className="mono truncate text-xs">{b.name}</span>
                      </span>
                      {canEdit && b.kind === "pg" && <TestDatabase b={b} />}
                    </span>
                    {canEdit && (
                      <ItemActions>
                        <RowActions
                          name={b.name}
                          actions={[
                            { label: "Edit", run: () => onEdit(b) },
                            { label: "Remove from this domain", danger: true, run: () => onRemove(b) },
                          ]}
                        />
                      </ItemActions>
                    )}
                  </Item>
                </li>
              );
            })}
          </ul>
          {usage && usage.agents.length > 0 && (
            <>
              <h3 className="mt-3 text-sm font-medium">Used by in the last 7 days</h3>
              <p className="flex flex-wrap gap-1.5">
                {usage.agents.map((a) => (
                  <Badge key={a} variant="secondary" className="mono">
                    {a}
                  </Badge>
                ))}
              </p>
            </>
          )}
        </SheetBody>
        <SheetFooter className="flex-row border-t">
          {canEdit && (
            <Button type="button" onClick={onAdd}>
              <Icon name="plus" />
              Add a secret
            </Button>
          )}
          <Button variant="outline" type="button" onClick={onClose}>
            Close
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
