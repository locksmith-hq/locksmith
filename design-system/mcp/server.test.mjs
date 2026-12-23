// The server as an agent's client starts it: a process that speaks MCP over stdio.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const client = new Client({ name: "test", version: "0" });
const call = async (name, args = {}) => {
  const result = await client.callTool({ name, arguments: args });
  return { failed: Boolean(result.isError), text: result.content[0].text };
};

before(() =>
  client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [fileURLToPath(new URL("./server.mjs", import.meta.url))],
      env: process.env, // the coverage of the run reaches the server through it
    }),
  ),
);
after(() => client.close());

test("a client sees the four tools, each with a description to choose it by", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ["get_component", "get_guide", "get_tokens", "list_components"]);
  assert.ok(tools.every((t) => t.description));
});

test("a component found in the list can be read by its name", async () => {
  const listed = JSON.parse((await call("list_components")).text);
  const { name } = listed.find((c) => c.name === "data-table");
  const one = await call("get_component", { name });
  assert.equal(one.failed, false);
  assert.equal(JSON.parse(one.text).package, "@locksmith-hq/ui/data-table");
});

test("a name the kit does not have is an error that says what to call next", async () => {
  const answer = await call("get_component", { name: "carousel-3000" });
  assert.equal(answer.failed, true);
  assert.match(answer.text, /No component named "carousel-3000"\. Call list_components/);
});

test("tokens are narrowed by the filter, and the guide is text", async () => {
  const names = Object.keys(JSON.parse((await call("get_tokens", { filter: "chart" })).text));
  assert.ok(names.length && names.every((n) => n.includes("chart")));
  assert.match((await call("get_guide")).text, /@locksmith-hq:registry/);
});
