// Reading the whole audit log.
import type { AuditEvent } from "@locksmith/control-plane-client";
import { api } from "./ids";

/** Every audit event of the organization, newest first, read page by page. */
export async function allAuditEvents(): Promise<AuditEvent[]> {
  const out: AuditEvent[] = [];
  let cursor: string | null = null;
  do {
    const page = await api!.listAuditEvents({ cursor, limit: 1000 });
    out.push(...page.items);
    cursor = page.next ?? null;
  } while (cursor);
  return out;
}
