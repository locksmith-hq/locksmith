import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { PROVIDER_ICONS, SYNC_CATALOG, providerIcon } from "./index";

// The built-in secrets-sync providers: the ids in `BUILTIN` in crates/ls-providers/src/registry.rs.
// A new provider there needs its mark here (and in provider-icons.ts), or a place in NO_MARK.
const BUILTIN_PROVIDERS = [
  "aws-parameter-store",
  "aws-secrets-manager",
  "azure-key-vault",
  "bitbucket",
  "circleci",
  "cloudflare-workers",
  "databricks",
  "gcp-secret-manager",
  "github",
  "gitlab",
  "netlify",
  "render",
  "supabase",
  "terraform-cloud",
  "vercel",
];

// Built-in providers whose brand Simple Icons does not carry: the console shows their initials.
const NO_MARK = new Set(["aws-parameter-store", "aws-secrets-manager", "azure-key-vault"]);

const ELEMENTS = new Set(["svg", "path"]);
const ATTRIBUTES = new Set(["d", "fill", "fill-rule", "clip-rule", "height", "width", "viewBox", "xmlns"]);

/** Every tag in the markup, with its attributes. Throws on markup that is not plain elements and attributes. */
function tags(svg: string) {
  const out: { name: string; closing: boolean; attrs: Record<string, string> }[] = [];
  const re = /<(\/?)([A-Za-z][\w:-]*)((?:\s+[\w:-]+="[^"<>]*")*)\s*(\/?)>/g;
  let rest = svg;
  let m: RegExpExecArray | null;
  while ((m = re.exec(svg))) {
    const attrs: Record<string, string> = {};
    for (const a of (m[3] ?? "").matchAll(/([\w:-]+)="([^"]*)"/g)) attrs[a[1]!] = a[2]!;
    out.push({ name: m[2]!, closing: m[1] === "/", attrs });
    rest = rest.replace(m[0], "");
  }
  // Nothing but tags: no text, comments, CDATA or processing instructions.
  expect(rest.trim()).toBe("");
  return out;
}

describe("provider icons", () => {
  it("covers every built-in provider in registry.rs", () => {
    const registry = readFileSync(new URL("../../../crates/ls-providers/src/registry.rs", import.meta.url), "utf8");
    const ids = [...registry.matchAll(/\(\s*"([a-z0-9-]+)",\s*include_str!/g)].map((m) => m[1]);
    expect(ids).toEqual(BUILTIN_PROVIDERS);
    for (const id of BUILTIN_PROVIDERS) if (!NO_MARK.has(id)) expect(PROVIDER_ICONS[id], id).toBeDefined();
  });

  it("lists every built-in provider in the sync catalog, and marks only catalog entries", () => {
    const ids = SYNC_CATALOG.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of BUILTIN_PROVIDERS) expect(ids, id).toContain(id);
    for (const id of Object.keys(PROVIDER_ICONS)) expect(ids, id).toContain(id);
  });

  it.each(Object.entries(PROVIDER_ICONS))("%s is a single safe <svg>", (_id, icon) => {
    const { svg, mono } = icon;
    expect(svg.startsWith("<svg ")).toBe(true);
    expect(svg.endsWith("</svg>")).toBe(true);
    expect(svg).not.toMatch(/script|foreignObject|href|javascript:|url\(|<!|<\?|&/i);
    const all = tags(svg);
    expect(all.filter((t) => t.name === "svg" && !t.closing)).toHaveLength(1);
    expect(all[0]?.name).toBe("svg");
    for (const t of all) {
      expect(ELEMENTS.has(t.name), t.name).toBe(true);
      for (const [k, v] of Object.entries(t.attrs)) {
        expect(ATTRIBUTES.has(k), k).toBe(true);
        expect(k.toLowerCase().startsWith("on")).toBe(false);
        if (k === "xmlns") expect(v).toBe("http://www.w3.org/2000/svg");
        if (k === "fill") expect(v).toMatch(/^(currentColor|#[0-9A-Fa-f]{6})$/);
      }
    }
    const root = all[0]!.attrs;
    expect(root["viewBox"]).toBe("0 0 24 24");
    expect(root["fill"]).toEqual(mono ? "currentColor" : expect.stringMatching(/^#[0-9A-Fa-f]{6}$/));
  });

  it("finds a mark by id or display name", () => {
    expect(providerIcon("cloudflare-workers")).toBe(PROVIDER_ICONS["cloudflare-workers"]);
    expect(providerIcon("Cloudflare Workers")).toBe(PROVIDER_ICONS["cloudflare-workers"]);
    expect(providerIcon("GitLab")).toBe(PROVIDER_ICONS["gitlab"]);
    expect(providerIcon("Bitbucket Pipelines")).toBe(PROVIDER_ICONS["bitbucket"]);
    expect(providerIcon("HCP Terraform")).toBe(PROVIDER_ICONS["terraform-cloud"]);
    expect(providerIcon("Postgres")).toBeUndefined();
    expect(providerIcon("toString")).toBeUndefined();
    expect(providerIcon("")).toBeUndefined();
  });
});
