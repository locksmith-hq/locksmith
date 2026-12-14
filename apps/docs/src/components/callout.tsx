import type { ReactNode } from "react";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import {
  Cloud,
  Info,
  Lightbulb,
  MessageSquareWarning,
  OctagonAlert,
  Server,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";

export type CalloutKind = "NOTE" | "TIP" | "IMPORTANT" | "WARNING" | "CAUTION" | "CLOUD" | "SELF-HOSTED";

const KINDS: Record<CalloutKind, { title: string; icon: LucideIcon; variant?: "warning" | "destructive" }> = {
  NOTE: { title: "Note", icon: Info },
  TIP: { title: "Tip", icon: Lightbulb },
  IMPORTANT: { title: "Important", icon: MessageSquareWarning },
  WARNING: { title: "Warning", icon: TriangleAlert, variant: "warning" },
  CAUTION: { title: "Caution", icon: OctagonAlert, variant: "destructive" },
  CLOUD: { title: "Locksmith Cloud", icon: Cloud },
  "SELF-HOSTED": { title: "Self-hosted", icon: Server },
};

/** A callout, written in Markdown as a GitHub alert: `> [!WARNING]`. The kit's Alert, as a note (not a live alert). */
export function Callout({ kind, children }: { kind: CalloutKind; children: ReactNode }) {
  const { title, icon: Icon, variant } = KINDS[kind];
  return (
    <Alert role="note" variant={variant} data-callout={kind.toLowerCase()} className="doc-callout">
      <Icon aria-hidden />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription className="doc-prose">{children}</AlertDescription>
    </Alert>
  );
}
