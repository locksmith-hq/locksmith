// The docs MCP server's protocol: JSON-RPC requests in, JSON responses out, no state between requests. It speaks the
// stateless revision (2026-07-28: version and capabilities in each request's `_meta`, `server/discover`) and the
// earlier ones (`initialize`, answered without a session), so every MCP client can use it. Read-only: three tools over
// docs-index.json and each page's Markdown copy as a resource. worker/index.mjs adds HTTP, limits and caching.
import { buildSearch, search } from "./search.mjs";

export const MODERN = "2026-07-28";
/** Earlier revisions, answered through `initialize`; the first is offered when a client asks for one we lack. */
export const LEGACY = ["2025-11-25", "2025-06-18", "2025-03-26"];
const SERVER_INFO = { name: "locksmith-docs", title: "Locksmith docs", version: "1.0.0" };

/** Limits on what one call may ask for (the abuse limits in worker/index.mjs come on top). */
const LIMITS = { query: 200, results: 10, tokens: 8000, defaultTokens: 4000 };

const META = {
  version: "io.modelcontextprotocol/protocolVersion",
  capabilities: "io.modelcontextprotocol/clientCapabilities",
  serverInfo: "io.modelcontextprotocol/serverInfo",
};

const PLAN = { type: "string", enum: ["free", "team", "enterprise"] };
const RUNS = { type: "string", enum: ["cloud", "self-hosted"] };
const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

const PAGE_FACTS = {
  title: { type: "string" },
  url: { type: "string" },
  section: { type: "string" },
  plans: { type: "array", items: PLAN },
  runs: { type: "array", items: RUNS },
  coming_in: { type: "string", description: "The release the feature waits for; absent when it is out." },
};

const TOOLS = [
  {
    name: "docs_outline",
    title: "List the Locksmith docs",
    description:
      "List the sections and pages of the Locksmith docs, each with a one-line description, the plans it is on and " +
      "where it runs. Use it to see what the docs cover before searching, or to find the page for a topic.",
    inputSchema: {
      type: "object",
      properties: {
        section: { type: "string", description: "Only this section, by title or id (e.g. Self-hosting)." },
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        version: { type: "string" },
        pages: {
          type: "array",
          items: { type: "object", properties: { ...PAGE_FACTS, description: { type: "string" } } },
        },
      },
      required: ["version", "pages"],
    },
    annotations: READ_ONLY,
  },
  {
    name: "search_docs",
    title: "Search the Locksmith docs",
    description:
      "Search the Locksmith documentation (secrets, the agent gateway, Smith MCP, self-hosting, sign-in, the smith " +
      "CLI and the HTTP API). Returns the best matching sections and code examples, each with its URL, the plans it " +
      "is on and where it runs. Search first, then call fetch_doc with a result's URL to read the whole section before " +
      "answering, and cite that URL.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", maxLength: LIMITS.query, description: "Words or a question, in English." },
        plan: { ...PLAN, description: "Only pages on this plan." },
        runs: { ...RUNS, description: "Only pages for this way of running Locksmith." },
        section: { type: "string", description: "Only this section, by title or id (e.g. Agent gateway)." },
        limit: { type: "integer", minimum: 1, maximum: LIMITS.results, default: 5 },
      },
      required: ["query"],
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        results: {
          type: "array",
          items: {
            type: "object",
            properties: {
              ...PAGE_FACTS,
              heading: { type: "string" },
              kind: { type: "string", enum: ["section", "code"] },
              language: { type: "string" },
              snippet: { type: "string" },
            },
          },
        },
      },
      required: ["results"],
    },
    annotations: READ_ONLY,
  },
  {
    name: "fetch_doc",
    title: "Read a Locksmith docs page",
    description:
      "Read a page of the Locksmith docs as Markdown, or one section of it: pass a URL from search_docs or " +
      "docs_outline (with its #anchor for one section), or a path such as /agent-gateway/sessions/. Long pages are " +
      "cut at max_tokens; the answer then lists the sections left, to read next.",
    inputSchema: {
      type: "object",
      properties: {
        page: { type: "string", maxLength: 300, description: "A docs URL or path, optionally with #anchor." },
        max_tokens: { type: "integer", minimum: 500, maximum: LIMITS.tokens, default: LIMITS.defaultTokens },
      },
      required: ["page"],
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        ...PAGE_FACTS,
        markdown: { type: "string" },
        truncated: { type: "boolean" },
        more_sections: { type: "array", items: { type: "string" } },
      },
      required: ["title", "url", "markdown", "truncated"],
    },
    annotations: READ_ONLY,
  },
];

/** The server's instructions: how to use the tools, and the rules for agents that work with Locksmith. */
function instructions(index) {
  return [
    `The Locksmith documentation, version ${index.version}. Call search_docs first, then fetch_doc to read the section ` +
      "you need; answer from what you read and cite its URL. Check a page's plans and runs before saying a feature " +
      "is available to someone.",
    "Rules for agents that work with Locksmith:",
    ...index.rules.map((r) => `- ${r}`),
  ].join("\n");
}

/** An error the caller made, answered as a JSON-RPC error with this code and HTTP status. */
class RpcError extends Error {
  constructor(code, message, status = 200, data = undefined) {
    super(message);
    this.code = code;
    this.status = status;
    this.data = data;
  }
}

const invalid = (message, status = 200) => new RpcError(-32602, message, status);

/** A tool result: text for every client, the same facts as structured content for those that read it. */
const toolResult = (text, structured) => ({
  content: [{ type: "text", text }],
  structuredContent: structured,
  isError: false,
});
const toolError = (text) => ({ content: [{ type: "text", text }], isError: true });

const facts = (page) => ({
  title: page.title,
  url: page.url,
  section: page.section,
  plans: page.plans,
  runs: page.runs,
  ...(page.coming_in ? { coming_in: page.coming_in } : {}),
});

/** For a page about something that is not in a release yet: the release it waits for, as words after its facts. */
const comingIn = (page) => (page.coming_in ? ` Coming in ${page.coming_in}, not released yet.` : "");

/** The page and section a URL or path names, or null. Accepts the page URL, its .md copy, a path, with #anchor. */
export function locatePage(index, ref) {
  let s = String(ref).trim();
  let anchor = "";
  const hash = s.indexOf("#");
  if (hash >= 0) {
    try {
      anchor = decodeURIComponent(s.slice(hash + 1));
    } catch {
      return null;
    }
    s = s.slice(0, hash);
  }
  try {
    if (/^https?:\/\//i.test(s)) s = new URL(s).pathname;
  } catch {
    return null;
  }
  s = s.replace(/\/index\.md$/, "/").replace(/\.md$/, "/");
  if (!s.startsWith("/")) s = `/${s}`;
  if (!s.endsWith("/")) s = `${s}/`;
  const page = index.pages.find((p) => p.path === s);
  return page ? { page, anchor } : null;
}

const approxTokens = (s) => Math.ceil(s.length / 4);

/**
 * A page, or the section at `anchor` with the sections under it, as Markdown cut at `maxTokens` on a section boundary.
 * Returns null when the anchor names no section of the page.
 */
export function readPage(page, anchor, maxTokens) {
  let parts = page.parts;
  if (anchor) {
    const i = parts.findIndex((p) => p.anchor === anchor);
    if (i < 0) return null;
    const depth = parts[i].depth;
    let j = i + 1;
    while (j < parts.length && parts[j].depth > depth) j++;
    parts = parts.slice(i, j);
  }
  const head =
    `# ${page.title}${anchor ? ` › ${parts[0].heading}` : ""}\n\n` +
    `Source: ${anchor ? `${page.url}#${anchor}` : page.url}\n` +
    `Plans: ${page.plans.join(", ")}. Runs: ${page.runs.join(", ")}.${page.status ? ` Status: ${page.status}.` : ""}${comingIn(page)}\n\n` +
    (anchor ? "" : `${page.description}\n\n`);
  let markdown = head;
  let used = approxTokens(head);
  let k = 0;
  for (; k < parts.length; k++) {
    const t = approxTokens(parts[k].markdown);
    if (k > 0 && used + t > maxTokens) break;
    markdown += `${parts[k].markdown}\n\n`;
    used += t;
  }
  const rest = parts.slice(k).filter((p) => p.anchor);
  return {
    markdown: markdown.trim(),
    truncated: rest.length > 0,
    more_sections: rest.map((p) => `${page.url}#${p.anchor}`),
  };
}

function intArg(v, min, max, dflt) {
  if (v === undefined || v === null) return dflt;
  if (!Number.isInteger(v) || v < min || v > max) throw invalid(`expected a whole number from ${min} to ${max}`);
  return v;
}

function strArg(args, name, { required = false, max = 200 } = {}) {
  const v = args[name];
  if (v === undefined || v === null) {
    if (required) throw invalid(`${name} is required`);
    return undefined;
  }
  if (typeof v !== "string") throw invalid(`${name} must be a string`);
  if (v.length > max) throw invalid(`${name} is longer than ${max} characters`);
  return v;
}

function enumArg(args, name, values) {
  const v = strArg(args, name, { max: 40 });
  if (v !== undefined && !values.includes(v)) throw invalid(`${name} must be one of ${values.join(", ")}`);
  return v;
}

/** Runs one tool. Bad arguments throw an RpcError; a page that is not found is a tool error the agent can read. */
function callTool(ctx, name, args = {}) {
  if (typeof args !== "object" || args === null || Array.isArray(args)) throw invalid("arguments must be an object");
  const { index } = ctx;
  if (name === "docs_outline") {
    const section = strArg(args, "section", { max: 60 });
    const s = section?.toLowerCase();
    const pages = index.pages.filter(
      (p) => !s || p.section.toLowerCase() === s || p.path.startsWith(`/${s}/`) || p.path === `/${s}/`,
    );
    const lines = [`Locksmith docs ${index.version}`];
    let current = "";
    for (const p of pages) {
      if (p.section !== current) lines.push("", `## ${(current = p.section)}`, "");
      lines.push(
        `- [${p.title}](${p.url}): ${p.description} (plans: ${p.plans.join(", ")}; runs: ${p.runs.join(", ")})${comingIn(p)}`,
      );
    }
    if (!pages.length) lines.push("", `No section named "${section}".`);
    return toolResult(lines.join("\n"), {
      version: index.version,
      pages: pages.map((p) => ({ ...facts(p), description: p.description })),
    });
  }
  if (name === "search_docs") {
    const query = strArg(args, "query", { required: true, max: LIMITS.query });
    const filters = {
      plan: enumArg(args, "plan", ["free", "team", "enterprise"]),
      runs: enumArg(args, "runs", ["cloud", "self-hosted"]),
      section: strArg(args, "section", { max: 60 }),
      limit: intArg(args.limit, 1, LIMITS.results, 5),
    };
    const results = search(ctx.engine(), query, filters).map((r) => ({
      ...facts(r.page),
      url: r.url,
      heading: r.heading,
      kind: r.kind,
      ...(r.lang ? { language: r.lang } : {}),
      snippet: r.snippet,
    }));
    const text = results.length
      ? results
          .map(
            (r, i) =>
              `${i + 1}. ${r.title} › ${r.heading}\n   ${r.url}\n   Plans: ${r.plans.join(", ")}. Runs: ${r.runs.join(", ")}.${comingIn(r)}\n` +
              (r.kind === "code" ? `   \`\`\`${r.language ?? ""}\n${r.snippet}\n   \`\`\`` : `   ${r.snippet}`),
          )
          .join("\n\n")
      : "No page of the Locksmith docs matches. Try other words, or call docs_outline to see what the docs cover.";
    return toolResult(text, { results });
  }
  if (name === "fetch_doc") {
    const ref = strArg(args, "page", { required: true, max: 300 });
    const maxTokens = intArg(args.max_tokens, 500, LIMITS.tokens, LIMITS.defaultTokens);
    const found = locatePage(index, ref);
    if (!found) return toolError(`No Locksmith docs page at ${ref}. Use search_docs or docs_outline to find one.`);
    const read = readPage(found.page, found.anchor, maxTokens);
    if (!read) return toolError(`The page ${found.page.url} has no section #${found.anchor}.`);
    const more = read.truncated ? `\n\n(Cut to fit. Sections left: ${read.more_sections.join(", ")})` : "";
    return toolResult(read.markdown + more, { ...facts(found.page), ...read });
  }
  throw invalid(`Unknown tool: ${name}`);
}

/** Each page's Markdown copy, as a resource. */
function resources(index) {
  return index.pages.map((p) => ({
    uri: p.markdown_url,
    name: p.path,
    title: p.title,
    description: p.description,
    mimeType: "text/markdown",
  }));
}

function legacyVersion(asked) {
  return LEGACY.includes(asked) ? asked : LEGACY[0];
}

/** Decodes an `Mcp-Name` header in its base64 form (`=?base64?...?=`). */
function headerValue(v) {
  const m = /^=\?base64\?(.*)\?=$/.exec(v ?? "");
  if (!m) return v;
  try {
    return new TextDecoder().decode(Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0)));
  } catch {
    return null;
  }
}

/**
 * Checks a modern request: the version it names, the required `_meta` fields, and that the HTTP headers repeat the
 * body. Throws the error the spec asks for.
 */
function checkModern(msg, headers) {
  const meta = msg.params?._meta ?? {};
  const version = meta[META.version];
  if (version !== MODERN) {
    throw new RpcError(-32022, "Unsupported protocol version", 400, {
      supported: [MODERN, ...LEGACY],
      requested: version,
    });
  }
  if (typeof meta[META.capabilities] !== "object" || meta[META.capabilities] === null) {
    throw invalid(`_meta is missing ${META.capabilities}`, 400);
  }
  const mismatch = (what) => new RpcError(-32020, `Header mismatch: ${what}`, 400);
  if (headers.get("mcp-protocol-version") !== version) throw mismatch("MCP-Protocol-Version");
  if (headers.get("mcp-method") !== msg.method) throw mismatch("Mcp-Method");
  if (msg.method === "tools/call" || msg.method === "resources/read") {
    const name = msg.method === "tools/call" ? msg.params?.name : msg.params?.uri;
    if (headerValue(headers.get("mcp-name")) !== name) throw mismatch("Mcp-Name");
  }
}

/**
 * Answers one JSON-RPC message. Returns { status, body } where body is the JSON-RPC response, or null for a
 * notification (HTTP 202). `ctx` = { index, engine(), readResource(page), cachedTool?(name, args, run) };
 * `headers` = the request's Headers. `cachedTool` may answer a tool call from a cache instead of running it.
 */
export async function handle(ctx, msg, headers) {
  const id = msg && typeof msg === "object" ? msg.id : undefined;
  const reply = (result, modern) => ({
    status: 200,
    body: {
      jsonrpc: "2.0",
      id,
      result: modern ? { resultType: "complete", ...result, _meta: { [META.serverInfo]: SERVER_INFO } } : result,
    },
  });
  try {
    if (
      !msg ||
      typeof msg !== "object" ||
      Array.isArray(msg) ||
      msg.jsonrpc !== "2.0" ||
      typeof msg.method !== "string"
    ) {
      throw new RpcError(-32600, "Invalid request: send one JSON-RPC 2.0 message per POST", 400);
    }
    if (id === undefined) return { status: 202, body: null };
    if (id === null || (typeof id !== "string" && typeof id !== "number")) {
      throw new RpcError(-32600, "Invalid request: id must be a string or a number", 400);
    }
    const modern = msg.params?._meta?.[META.version] !== undefined || headers.get("mcp-protocol-version") === MODERN;
    if (modern) checkModern(msg, headers);
    const caps = { tools: {}, resources: {} };
    switch (msg.method) {
      case "initialize":
        if (modern) break;
        return reply(
          {
            protocolVersion: legacyVersion(msg.params?.protocolVersion),
            capabilities: caps,
            serverInfo: SERVER_INFO,
            instructions: instructions(ctx.index),
          },
          false,
        );
      case "server/discover":
        return reply(
          {
            supportedVersions: [MODERN],
            capabilities: caps,
            instructions: instructions(ctx.index),
            ttlMs: 3_600_000,
            cacheScope: "public",
          },
          true,
        );
      case "ping":
        return reply({}, modern);
      case "tools/list":
        return reply({ tools: TOOLS, ...(modern ? { ttlMs: 3_600_000, cacheScope: "public" } : {}) }, modern);
      case "tools/call": {
        const name = msg.params?.name;
        if (!TOOLS.some((t) => t.name === name))
          throw new RpcError(-32602, `Unknown tool: ${name}`, modern ? 400 : 200);
        const args = msg.params?.arguments ?? {};
        let result;
        try {
          const run = () => callTool(ctx, name, args);
          result = ctx.cachedTool ? await ctx.cachedTool(name, args, run) : run();
        } catch (e) {
          // Bad arguments are the model's to fix: answer them as a tool error it can read, not a protocol error.
          if (!(e instanceof RpcError)) throw e;
          result = toolError(`Invalid arguments for ${name}: ${e.message}`);
        }
        return reply(result, modern);
      }
      case "resources/list":
        return reply({ resources: resources(ctx.index) }, modern);
      case "resources/templates/list":
        return reply({ resourceTemplates: [] }, modern);
      case "resources/read": {
        const uri = msg.params?.uri;
        const page = ctx.index.pages.find((p) => p.markdown_url === uri);
        if (!page) throw new RpcError(modern ? -32602 : -32002, `Resource not found: ${uri}`, modern ? 400 : 200);
        const text = await ctx.readResource(page);
        // A copy that could not be read is an error, never an empty page the agent would take as the content.
        if (text === null) throw new RpcError(-32603, `Could not read ${uri}; try again later`, modern ? 500 : 200);
        return reply({ contents: [{ uri, mimeType: "text/markdown", text }] }, modern);
      }
      default:
        break;
    }
    throw new RpcError(-32601, `Method not found: ${msg.method}`, modern ? 404 : 200);
  } catch (e) {
    if (!(e instanceof RpcError)) throw e;
    return {
      status: e.status,
      body: {
        jsonrpc: "2.0",
        id: id ?? null,
        error: { code: e.code, message: e.message, ...(e.data ? { data: e.data } : {}) },
      },
    };
  }
}

/** The search engine for an index, built once per index and kept. */
export function engineFor(index) {
  let engine = null;
  return () => (engine ??= buildSearch(index));
}
