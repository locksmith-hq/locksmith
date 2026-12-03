import { Inject, Injectable } from "@nestjs/common";
import { sql } from "kysely";
import { AUDIT_SINK, type AdminAuditEvent, type AuditSink, DEV_AUTH_ACTOR } from "../audit/audit-sink.js";
import { ProblemException } from "../platform/problem.js";
import { TenantService } from "../tenant/tenant.service.js";
import {
  type BindingKind,
  type GatewayBinding,
  GatewayBindingUpdate,
  NewGatewayBinding,
  type OrgBindingsDocument,
  parseSpec,
} from "./gateway-bindings.schemas.js";

/** Most bindings an org may have: the gateway reads them all on every refresh (at most 256 KB). */
const MAX_BINDINGS = 200;

type Row = { id: string; kind: string; name: string; spec: unknown; created_at: unknown; updated_at: unknown };

const toBinding = (r: Row): GatewayBinding => ({
  id: r.id,
  kind: r.kind as BindingKind,
  name: r.name,
  spec: r.spec as Record<string, unknown>,
  created_at: new Date(r.created_at as string).toISOString(),
  updated_at: new Date(r.updated_at as string).toISOString(),
});

/**
 * The org's gateway bindings (GW-1): the shared cloud gateway reads them through
 * `GET /internal/v1/gateway/org-bindings` within 10 seconds of a change. Writes run in the request's tenant
 * transaction and append their ledger event before it commits. Only an owner or admin may change a binding, since
 * it decides where a secret may be sent; any member may read them (no binding holds a secret value).
 */
@Injectable()
export class GatewayBindingsService {
  constructor(
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(AUDIT_SINK) private readonly audit: AuditSink,
  ) {}

  private ctx() {
    const me = this.tenant.userId();
    const actor: AdminAuditEvent["actor"] = me ? { type: "user", id: me } : DEV_AUTH_ACTOR;
    return { orgId: this.tenant.orgId()!, tx: this.tenant.tx(), actor, me };
  }

  /** Owner or admin, as for every write that changes who can reach what (dev-auth writes have no role). */
  private writer() {
    const c = this.ctx();
    const role = this.tenant.role();
    if (c.me && role !== "owner" && role !== "admin") throw new ProblemException("forbidden");
    return c;
  }

  /** The secret must be one of the org's (RLS scopes the read). */
  private async requireSecret(secretId: string): Promise<void> {
    const found = await this.tenant
      .tx()
      .selectFrom("secrets")
      .select("id")
      .where("id", "=", secretId)
      .executeTakeFirst();
    if (!found) throw new ProblemException("validation", "spec.secret_id is not a secret of this org");
  }

  /** `GET /v1/gateway-bindings`: by name. */
  async list(): Promise<GatewayBinding[]> {
    const rows = await this.ctx()
      .tx.selectFrom("gateway_binding_defs")
      .select(["id", "kind", "name", "spec", "created_at", "updated_at"])
      .orderBy("name")
      .limit(MAX_BINDINGS)
      .execute();
    return rows.map(toBinding);
  }

  /** `POST /v1/gateway-bindings`. A name or secret already bound in that kind is a `409`. */
  async create(body: unknown): Promise<GatewayBinding> {
    const input = NewGatewayBinding.parse(body);
    const { orgId, tx, actor, me } = this.writer();
    await this.requireSecret(String(input.spec.secret_id));
    const count = await tx
      .selectFrom("gateway_binding_defs")
      .select(sql<number>`count(*)::int`.as("n"))
      .executeTakeFirstOrThrow();
    if (count.n >= MAX_BINDINGS) throw new ProblemException("conflict", `an org has at most ${MAX_BINDINGS} bindings`);
    const row = await tx
      .insertInto("gateway_binding_defs")
      .values({
        org_id: orgId,
        kind: input.kind,
        name: input.name,
        spec: JSON.stringify(input.spec),
        created_by: me ?? null,
      })
      .returning(["id", "kind", "name", "spec", "created_at", "updated_at"])
      .executeTakeFirstOrThrow();
    await this.record("binding.created", orgId, actor, row.id, input.kind, String(input.spec.secret_id));
    return toBinding(row);
  }

  /** `PUT /v1/gateway-bindings/{binding_id}`: replaces the name and spec; the kind stays. */
  async replace(id: string, body: unknown): Promise<GatewayBinding> {
    const input = GatewayBindingUpdate.parse(body);
    const { orgId, tx, actor } = this.writer();
    const current = await tx.selectFrom("gateway_binding_defs").select("kind").where("id", "=", id).executeTakeFirst();
    if (!current) throw new ProblemException("not-found");
    const kind = current.kind as BindingKind;
    const spec = parseSpec(kind, input.spec);
    await this.requireSecret(String(spec.secret_id));
    const row = await tx
      .updateTable("gateway_binding_defs")
      .set({ name: input.name, spec: JSON.stringify(spec), updated_at: sql<Date>`now()` })
      .where("id", "=", id)
      .returning(["id", "kind", "name", "spec", "created_at", "updated_at"])
      .executeTakeFirstOrThrow();
    await this.record("binding.updated", orgId, actor, id, kind, String(spec.secret_id));
    return toBinding(row);
  }

  /** `DELETE /v1/gateway-bindings/{binding_id}`: the row is kept in `deleted_rows` until the purge. */
  async remove(id: string): Promise<void> {
    const { orgId, tx, actor } = this.writer();
    const row = await tx
      .deleteFrom("gateway_binding_defs")
      .where("id", "=", id)
      .returning(["kind", "spec"])
      .executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
    const spec = row.spec as { secret_id?: unknown };
    await this.record("binding.deleted", orgId, actor, id, row.kind, String(spec.secret_id ?? ""));
  }

  private async record(
    kind: "binding.created" | "binding.updated" | "binding.deleted",
    orgId: string,
    actor: AdminAuditEvent["actor"],
    bindingId: string,
    bindingKind: string,
    secretId: string,
  ): Promise<void> {
    await this.audit.appendAdmin({
      kind,
      orgId,
      actor,
      target: { type: "org", id: orgId },
      attrs: { binding_id: bindingId, binding_kind: bindingKind, ...(secretId ? { secret_id: secretId } : {}) },
    });
  }

  /**
   * `GET /internal/v1/gateway/org-bindings` (gateway only): the org's bindings as the gateway's bindings document.
   * Each row's spec was validated when written; an `mcp` row's name is the upstream's name.
   */
  async document(): Promise<OrgBindingsDocument> {
    const { orgId, tx } = this.ctx();
    const rows = await tx
      .selectFrom("gateway_binding_defs")
      .select(["kind", "name", "spec"])
      .orderBy("id")
      .limit(MAX_BINDINGS)
      .execute();
    const doc: OrgBindingsDocument = { org_id: orgId, binding: [], git_binding: [], aws_binding: [], mcp_upstream: [] };
    for (const r of rows) {
      const spec = r.spec as Record<string, unknown>;
      if (r.kind === "http") doc.binding.push(spec);
      else if (r.kind === "git") doc.git_binding.push(spec);
      else if (r.kind === "aws") doc.aws_binding.push(spec);
      else if (r.kind === "mcp") doc.mcp_upstream.push({ name: r.name, ...spec });
    }
    return doc;
  }
}
