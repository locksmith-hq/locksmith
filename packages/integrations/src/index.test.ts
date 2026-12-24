import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { parse as parseToml } from "smol-toml";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ICONS, INTEGRATIONS, render, type Server } from "./index";

const URL_ = "https://gateway.example.test/mcp";
const ENV = "LOCKSMITH_MCP_TOKEN";
const ISSUER = "https://gateway.example.test/v1/oauth";
const SERVERS: Record<string, Server> = {
  agent: { transport: "http", name: "locksmith", url: URL_, auth: "agent", issuer: ISSUER },
  oauth: { transport: "http", name: "locksmith", url: URL_, auth: "oauth" },
  token: { transport: "http", name: "locksmith", url: URL_, auth: "token", tokenEnv: ENV },
  stdio: { transport: "stdio", name: "locksmith", command: "smith", args: ["mcp"] },
};

const python = (() => {
  try {
    execFileSync("python3", ["--version"]);
    return true;
  } catch {
    return false;
  }
})();

describe("catalog", () => {
  it("has one file per entry and unique ids", () => {
    const files = readdirSync(new URL("./catalog", import.meta.url))
      .filter((f) => f.endsWith(".ts"))
      .map((f) => f.slice(0, -3))
      .sort();
    const ids = INTEGRATIONS.map((i) => i.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect([...ids].sort()).toEqual(files);
  });

  for (const i of INTEGRATIONS) {
    describe(i.id, () => {
      it("connects in at least one way, and IDEs and apps sign in through the browser", () => {
        const any = Object.values(SERVERS).some((s) => render(i, s).length > 0);
        expect(any).toBe(true);
        if (i.kind === "framework") expect(render(i, SERVERS.agent!).length).toBeGreaterThan(0);
        else {
          expect(render(i, SERVERS.oauth!).length).toBeGreaterThan(0);
          // A tool with a user in front of it never signs in as an agent of its own.
          expect(render(i, SERVERS.agent!)).toEqual([]);
        }
        expect(i.docs).toMatch(/^https:\/\//);
        // Every entry has a logo; a one-colour logo must take the text colour so it shows in both themes.
        const icon = ICONS[i.id];
        expect(icon?.svg).toMatch(/^<svg[^>]*viewBox=/);
        expect(icon?.svg).not.toMatch(/<script|on[a-z]+=|href=/i);
        if (icon?.mono) expect(icon.svg).toContain("currentColor");
        expect(Object.keys(ICONS).sort()).toEqual(INTEGRATIONS.map((x) => x.id).sort());
      });

      for (const [shape, server] of Object.entries(SERVERS)) {
        it(`renders valid output for ${shape}`, () => {
          for (const r of render(i, server)) {
            const all = `${r.text ?? ""}${r.href ?? ""}`;
            // A browser sign-in never asks for a token; a token is only ever named by its variable.
            if (shape === "oauth") expect(all).not.toMatch(/Bearer|LOCKSMITH_MCP_TOKEN|locksmith-token/);
            // Agent code signs in with its id and enrollment secret, sent only to the issuer, and never a fixed token.
            if (shape === "agent" && i.kind === "framework") {
              expect(all).toContain("LOCKSMITH_AGENT_ID");
              expect(all).toContain("LOCKSMITH_ENROLLMENT_SECRET");
              expect(all).toContain(ISSUER);
              expect(all).not.toMatch(/Bearer|LOCKSMITH_MCP_TOKEN/);
            }
            if (shape === "token" && r.kind !== "steps" && r.kind !== "deeplink")
              expect(all).toMatch(/LOCKSMITH_MCP_TOKEN|input:locksmith-token/);
            if (server.transport === "http" && r.kind !== "cli" && r.kind !== "deeplink")
              expect(decodeURIComponent(all)).toContain(URL_);
            if (r.kind === "config") {
              const v = r.language === "json" ? JSON.parse(r.text!) : parseToml(r.text!);
              expect(JSON.stringify(v)).toContain('"locksmith"');
            }
            if (r.kind === "deeplink") expect(r.href).toMatch(/^[a-z]+:/);
            if (r.kind === "code" && r.language === "typescript") {
              const out = ts.transpileModule(r.text!, {
                reportDiagnostics: true,
                compilerOptions: { module: 99, target: 99 },
              });
              expect(out.diagnostics ?? []).toEqual([]);
            }
            if (r.kind === "code" && r.language === "python" && python) {
              execFileSync("python3", ["-c", "import ast,sys; ast.parse(sys.stdin.read())"], { input: r.text! });
            }
          }
        });
      }
    });
  }
});

describe("deeplinks", () => {
  it("Cursor's carries the same server its config file does", () => {
    const cursor = INTEGRATIONS.find((i) => i.id === "cursor")!;
    for (const s of [SERVERS.oauth!, SERVERS.token!, SERVERS.stdio!]) {
      const [link, file] = render(cursor, s);
      const config = new URL(link!.href!).searchParams.get("config")!;
      const fromLink = JSON.parse(Buffer.from(config, "base64").toString("utf8"));
      expect(fromLink).toEqual(JSON.parse(file!.text!).mcpServers.locksmith);
    }
  });

  it("VS Code's decodes to the server, and is not offered with a token", () => {
    const vscode = INTEGRATIONS.find((i) => i.id === "vscode")!;
    const [link] = render(vscode, SERVERS.oauth!);
    expect(JSON.parse(decodeURIComponent(link!.href!.slice("vscode:mcp/install?".length)))).toEqual({
      name: "locksmith",
      type: "http",
      url: URL_,
    });
    expect(render(vscode, SERVERS.token!).some((r) => r.kind === "deeplink")).toBe(false);
  });
});

describe("signing in through the browser", () => {
  const first = (id: string, s: Server) =>
    render(
      INTEGRATIONS.find((i) => i.id === id)!,
      s,
    )[0]!;

  it("Claude Code is added for every project and signs in from the same paste", () => {
    const r = first("claude-code", SERVERS.oauth!);
    expect(r.text).toBe(`claude mcp add --transport http --scope user locksmith ${URL_}\nclaude mcp login locksmith`);
  });

  it("Codex signs in while it is added, so it is not asked to sign in twice", () => {
    expect(first("codex", SERVERS.oauth!).text).toBe(`codex mcp add locksmith --url ${URL_}`);
  });

  it("Gemini CLI's sign-in names the server as it was added", () => {
    const s = { ...SERVERS.oauth!, name: "locksmith-gateway" } as Server;
    expect(first("gemini-cli", s).note).toContain("/mcp auth locksmith-gateway");
    expect(first("gemini-cli", SERVERS.token!).note).toBeUndefined();
  });

  it("the Claude app opens with the address filled in", () => {
    const u = new URL(first("claude-app", SERVERS.oauth!).href!);
    expect(u.origin).toBe("https://claude.ai");
    expect(u.searchParams.get("modal")).toBe("add-custom-connector");
    expect(u.searchParams.get("connectorUrl")).toBe(URL_);
  });
});

describe("Claude plugin", () => {
  const claudeCode = INTEGRATIONS.find((i) => i.id === "claude-code")!;
  it("is offered only where the deployment publishes one, so nobody is asked for an address", () => {
    expect(render(claudeCode, SERVERS.oauth!).some((r) => r.label === "Locksmith plugin")).toBe(false);
    const withPlugin: Server = {
      ...SERVERS.oauth!,
      claudePlugin: { marketplace: "acme/plugins", plugin: "locksmith-gateway@acme" },
    } as Server;
    const [first] = render(claudeCode, withPlugin);
    expect(first?.label).toBe("Locksmith plugin");
    expect(first?.text).toBe("/plugin marketplace add acme/plugins\n/plugin install locksmith-gateway@acme");
  });

  it("never asks for an address: each channel builds its gateway into .mcp.json", () => {
    const dir = new URL("../../../integrations/claude-gateway/", import.meta.url);
    const manifest = JSON.parse(readFileSync(new URL(".claude-plugin/plugin.json", dir), "utf8"));
    expect(manifest.userConfig).toBeUndefined();
    const mcp = new URL(".mcp.json", dir);
    if (existsSync(mcp)) expect(readFileSync(mcp, "utf8")).not.toContain("user_config");
  });
});
