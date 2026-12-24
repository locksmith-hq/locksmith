// An agent built with a real framework: the code the console shows for it, unchanged, and a few lines that call the
// framework's tools when the test asks, where an agent would have its model do it. The packages are the ones the code's
// own first line installs, in their newest versions.
import { spawn, execFile } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { promisify } from "node:util";
import { INTEGRATIONS, render } from "@locksmith/integrations";
import { ISSUER } from "./front";

const PYTHON = `
import asyncio, json, sys


async def serve(names, call):
    def say(what):
        print("@@" + json.dumps(what), flush=True)

    say(names)
    while line := await asyncio.to_thread(sys.stdin.readline):
        ask = json.loads(line)
        try:
            say(str(await call(ask["tool"], ask["args"])))
        except Exception as e:
            say(f"{type(e).__name__}: {e}")


def pick(tools, name):
    return next(t for t in tools if t.name.endswith(name))

`;

const TYPESCRIPT = (tools: string, call: string) => `
import { createInterface } from "node:readline";
const tools: Record<string, any> = ${tools};
const say = (what: unknown) => console.log("@@" + JSON.stringify(what));
say(Object.keys(tools));
for await (const line of createInterface({ input: process.stdin })) {
  const { tool, args } = JSON.parse(line);
  const t = tools[Object.keys(tools).find((n) => n.endsWith(tool))!];
  try {
    say(JSON.stringify(await ${call}));
  } catch (e) {
    say(String(e));
  }
}
process.exit(0);
`;

/** How each framework lists its tools and calls one, after the code the console shows. */
const DRIVERS: Record<string, string> = {
  langchain: `${PYTHON}
async def main():
    tools = await client.get_tools()
    await serve([t.name for t in tools], lambda name, args: pick(tools, name).ainvoke(args))

asyncio.run(main())
`,
  "openai-agents": `${PYTHON}
async def main():
    async with locksmith:
        await serve([t.name for t in await locksmith.list_tools()], locksmith.call_tool)

asyncio.run(main())
`,
  "google-adk": `${PYTHON}
class Context:
    state = {}
    function_call_id = "e2e"

async def main():
    tools = await locksmith.get_tools()
    await serve(
        [t.name for t in tools], lambda name, args: pick(tools, name).run_async(args=args, tool_context=Context())
    )
    await locksmith.close()

asyncio.run(main())
`,
  crewai: `${PYTHON}
async def main():
    agent = Agent(role="job", goal="job", backstory="job", llm="openai/gpt-4o", mcps=[locksmith])
    tools = await asyncio.to_thread(agent.get_mcp_tools, agent.mcps)
    await serve(
        [t.name for t in tools], lambda name, args: asyncio.to_thread(lambda: pick(tools, name).run(**args))
    )

asyncio.run(main())
`,
  "pydantic-ai": `${PYTHON}
async def main():
    async with locksmith:
        await serve([t.name for t in await locksmith.list_tools()], locksmith.direct_call_tool)

asyncio.run(main())
`,
  mastra: TYPESCRIPT("await mcp.listTools()", "t.execute(args, {})"),
  "vercel-ai": TYPESCRIPT("await mcp.tools()", 't.execute(args, { toolCallId: "e2e", messages: [] })'),
};

export const FRAMEWORKS = INTEGRATIONS.filter((i) => i.kind === "framework" && i.id !== "other");

export type Program = {
  tools: string[];
  /** Calls a tool, by the name the gateway gives it, and returns what the framework hands its model. */
  call: (tool: string, args: Record<string, unknown>) => Promise<string>;
  stop: () => Promise<void>;
};

/** Installs what the framework's code says to install, and starts it as `agent`. */
export async function start(id: string, url: string, agent: { id: string; key: string }): Promise<Program> {
  const entry = FRAMEWORKS.find((f) => f.id === id)!;
  const driver = DRIVERS[id];
  if (!driver) throw new Error(`${entry.name} is in the catalog: say in program.ts how it lists and calls tools`);
  const [shown] = render(entry, { transport: "http", name: "locksmith-gateway", url, auth: "agent", issuer: ISSUER });
  const code = shown!.text!;
  const packages = [
    ...(/^(?:#|\/\/) (?:pip|npm) install (.+)$/m.exec(code)?.[1] ?? "").matchAll(/"([^"]+)"|(\S+)/g),
  ].map((m) => m[1] ?? m[2]!);
  if (!packages.length) throw new Error(`${entry.name}'s code does not start with what to install`);

  const dir = new URL(`../../../../target/e2e-frameworks/${id}/`, import.meta.url).pathname;
  mkdirSync(dir, { recursive: true });
  let command: [string, string[]];
  if (shown!.language === "python") {
    writeFileSync(`${dir}agent.py`, `${code}\n${driver}`);
    const args = ["run", "--no-project", "--python", "3.12", "--upgrade", ...packages.flatMap((p) => ["--with", p])];
    command = ["uv", [...args, "python", "agent.py"]];
  } else {
    writeFileSync(`${dir}package.json`, '{ "private": true, "type": "module" }');
    await promisify(execFile)("npm", ["install", "--no-audit", "--no-fund", ...packages.map((p) => `${p}@latest`)], {
      cwd: dir,
    });
    writeFileSync(`${dir}agent.mts`, `${code}\n${driver}`);
    command = [process.execPath, ["agent.mts"]];
  }

  const child = spawn(command[0], command[1], {
    cwd: dir,
    env: {
      ...process.env,
      LOCKSMITH_AGENT_ID: agent.id,
      LOCKSMITH_ENROLLMENT_SECRET: agent.key,
      // The frameworks' own usage reports, and a key CrewAI wants before it makes an agent.
      OTEL_SDK_DISABLED: "true",
      CREWAI_DISABLE_TELEMETRY: "true",
      CREWAI_TRACING_ENABLED: "false",
      OPENAI_API_KEY: "none",
    },
  });
  let log = "";
  const keep = (chunk: Buffer) => (log = (log + chunk.toString()).slice(-4000));
  child.stderr.on("data", keep);
  const answers: string[] = [];
  let wake = () => {};
  createInterface({ input: child.stdout }).on("line", (line) => {
    if (line.startsWith("@@")) answers.push(line.slice(2));
    else keep(Buffer.from(`${line}\n`));
    wake();
  });
  const exited = new Promise<void>((ok) => child.once("exit", () => ok()));
  let over = false;
  void exited.then(() => {
    over = true;
    wake();
  });
  const answer = async () => {
    while (!answers.length) {
      // The key is the one secret the program holds.
      if (over) throw new Error(`${entry.name} stopped:\n${log.replaceAll(agent.key, "<key>")}`);
      await new Promise<void>((ok) => (wake = ok));
    }
    return JSON.parse(answers.shift()!);
  };
  const stop = async () => {
    child.stdin.end();
    const late = setTimeout(() => child.kill("SIGKILL"), 10_000);
    await exited;
    clearTimeout(late);
  };
  try {
    return {
      tools: await answer(),
      call: (tool, args) => {
        child.stdin.write(`${JSON.stringify({ tool, args })}\n`);
        return answer();
      },
      stop,
    };
  } catch (e) {
    await stop();
    throw e;
  }
}
