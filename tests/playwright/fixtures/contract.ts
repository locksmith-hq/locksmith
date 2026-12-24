// The API's own description of itself (services/control-plane/openapi.json), as calls to make: every operation with its
// path filled in and a body that has the right shape. A check over the whole API ("no route answers someone of another
// workspace") starts here, so a new route is in it without anyone remembering to add it.
import { readFileSync } from "node:fs";

type Schema = {
  $ref?: string;
  type?: string | string[];
  format?: string;
  enum?: unknown[];
  const?: unknown;
  oneOf?: Schema[];
  anyOf?: Schema[];
  allOf?: Schema[];
  properties?: Record<string, Schema>;
  required?: string[];
  items?: Schema;
  minimum?: number;
  minItems?: number;
  example?: unknown;
};
type Parameter = { name: string; in: string; required?: boolean; schema?: Schema };
type Raw = {
  operationId: string;
  parameters?: Parameter[];
  requestBody?: { content: Record<string, { schema: Schema }> };
};

/** Ids by the name the API gives them in a path or a body (`project_id`, `secret_id` …). */
export type Ids = Record<string, string>;

export type Operation = {
  id: string;
  method: string;
  /** The path as the document writes it. */
  path: string;
  /** The names in braces in the path. */
  params: string[];
  /** The request for these ids: a name with no id gets a well-formed one of nothing. */
  request(ids: Ids): { path: string; body: unknown };
};

const METHODS = ["get", "post", "put", "patch", "delete"];

/** Every operation of an API document; the public API's when none is named. */
export function operations(
  file = new URL("../../../services/control-plane/openapi.json", import.meta.url).pathname,
): Operation[] {
  const doc = JSON.parse(readFileSync(file, "utf8")) as {
    paths: Record<string, Record<string, Raw> & { parameters?: Parameter[] }>;
    components: { schemas: Record<string, Schema> };
  };
  const sample = sampler(doc.components.schemas);
  return Object.entries(doc.paths).flatMap(([path, item]) =>
    METHODS.filter((m) => item[m]).map((m) => {
      const op = item[m]!;
      const parameters = [...(item.parameters ?? []), ...(op.parameters ?? [])];
      const params = parameters.filter((p) => p.in === "path").map((p) => p.name);
      const query = parameters.filter((p) => p.in === "query" && p.required);
      const schema = op.requestBody?.content["application/json"]?.schema;
      return {
        id: op.operationId,
        method: m.toUpperCase(),
        path,
        params,
        request: (ids: Ids) => {
          const filled = path.replace(/\{(\w+)\}/g, (_, name: string) => encodeURIComponent(ids[name] ?? NOTHING));
          const search = new URLSearchParams(query.map((q) => [q.name, String(sample(q.schema ?? {}, q.name, ids))]));
          const body = schema && (sample(schema, "", ids) as { name?: string });
          // The one name with a spelling of its own.
          if (body?.name && path.endsWith("/secrets")) body.name = body.name.replace("-", "_").toUpperCase();
          return { path: search.size ? `${filled}?${search}` : filled, body };
        },
      };
    }),
  );
}

/** A well-formed id that names nothing. */
const NOTHING = "00000000-0000-4000-8000-000000000000";

const PIXEL =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

/** A value of a schema's shape: what is required, and every field that takes one of the ids. */
function sampler(schemas: Record<string, Schema>) {
  const sample = (s: Schema, name: string, ids: Ids, depth = 0): unknown => {
    if (s.$ref) return sample(schemas[s.$ref.split("/").at(-1)!] ?? {}, name, ids, depth);
    if (s.const !== undefined) return s.const;
    if (s.enum) return s.enum[0];
    const one = (s.oneOf ?? s.anyOf ?? s.allOf)?.find((o) => o.type !== "null");
    if (one) return sample(one, name, ids, depth);
    const type = Array.isArray(s.type) ? s.type.find((t) => t !== "null") : s.type;
    if (type === "object" || s.properties) {
      if (depth > 6) return {};
      const takes = ([key, p]: [string, Schema]) =>
        s.required?.includes(key) ||
        key === "description" ||
        (key in ids && !("$ref" in p)) ||
        key.replace(/s$/, "") in ids;
      return Object.fromEntries(
        Object.entries(s.properties ?? {})
          .filter(takes)
          .map(([key, p]) => [key, sample(p, key, ids, depth + 1)]),
      );
    }
    if (type === "array") return s.items ? [sample(s.items, name.replace(/s$/, ""), ids, depth + 1)] : [];
    if (type === "integer" || type === "number") return Math.max(s.minimum ?? 1, 1);
    if (type === "boolean") return true;
    return ids[name] ?? text(name, s);
  };
  return sample;
}

function text(name: string, s: Schema): string {
  if (typeof s.example === "string") return s.example;
  if (/_at$|until/.test(name) || s.format === "date-time") return new Date(Date.now() + 86_400_000).toISOString();
  if (/email/.test(name)) return "nobody@locksmith.test";
  if (/url|uri|issuer$/.test(name)) return "https://example.com/";
  if (name.endsWith("_id") || s.format === "uuid") return NOTHING;
  if (name === "slug") return `sample-${Math.random().toString(36).slice(2, 8)}`;
  if (/name|label/.test(name)) return `sample-${Math.random().toString(36).slice(2, 8)}`;
  if (/avatar|icon/.test(name)) return PIXEL;
  return Buffer.alloc(32, 7).toString("base64");
}
