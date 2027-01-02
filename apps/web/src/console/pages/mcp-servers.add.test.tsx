// Adding an MCP server: from the directory, the registry, a pasted address or by hand.
import { expect, test, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { McpServers, fake, server } from "./mcp-servers.fixture";
import type { McpServer } from "@locksmith/control-plane-client";

test("Add server opens the directory: search, a server's details, then its connect form", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  expect(within(panel).getByRole("region", { name: "Payments" })).toBeTruthy();
  expect(within(panel).getByRole("button", { name: /Notion/ })).toBeTruthy();
  fireEvent.change(within(panel).getByRole("textbox", { name: "Search servers" }), { target: { value: "invoice" } });
  expect(within(panel).queryByRole("button", { name: /Notion/ })).toBeNull();
  fireEvent.click(within(panel).getByRole("button", { name: /Stripe/ }));
  const detail = await screen.findByRole("dialog", { name: "Stripe" });
  expect(
    within(detail).getByText(/own Stripe account \(OAuth\).*one key for everyone: a Stripe agent API key/),
  ).toBeTruthy();
  expect(
    within(detail)
      .getByRole("link", { name: /Website/ })
      .getAttribute("href"),
  ).toBe("https://docs.stripe.com/mcp");
  fireEvent.click(within(detail).getByRole("button", { name: "Connect" }));
  expect(await screen.findByRole("form", { name: "Connect Stripe" })).toBeTruthy();
  // A directory server's logo comes with the directory: no upload.
  expect(screen.queryByRole("button", { name: /Upload picture/ })).toBeNull();
});

test("a directory server that also works without a key connects without an auth header, or with a key", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  fireEvent.click(
    within(await screen.findByRole("dialog", { name: "Add an MCP server" })).getAllByRole("button", {
      name: /Context7/,
    })[0]!,
  );
  const detail = await screen.findByRole("dialog", { name: "Context7" });
  expect(
    within(detail).getByText(/one key for everyone: a Context7 API key.*also works without an auth header/i),
  ).toBeTruthy();
  fireEvent.click(within(detail).getByRole("button", { name: "Connect" }));
  const form = await screen.findByRole("form", { name: "Connect Context7" });
  fireEvent.click(within(form).getByRole("button", { name: "Next" }));
  expect(within(form).getByRole("radio", { name: "OAuth" })).toBeChecked();
  fireEvent.click(within(form).getByRole("radio", { name: "Header" }));
  expect(within(form).getByText(/A Context7 API key\. Agents never see it/)).toBeTruthy();
  fireEvent.click(within(form).getByRole("checkbox", { name: "Connect without an auth header" }));
  fake.createMcpServer.mockClear();
  fireEvent.click(within(form).getByRole("button", { name: "Next" }));
  fireEvent.submit(form);
  await waitFor(() =>
    expect(fake.createMcpServer).toHaveBeenCalledWith(
      expect.objectContaining({ catalog_key: "context7", credential: { auth: "none" } }),
    ),
  );
});

test("a directory server's settings offer no auth header only when it works without a key", async () => {
  fake.getMcpServer.mockResolvedValueOnce({
    ...server,
    slug: "context7",
    display_name: "Context7",
    catalog_key: "context7",
  });
  const { unmount } = render(<McpServers sub="s1/settings" say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("checkbox", { name: "Connect without an auth header" }));
  fake.updateMcpServer.mockClear();
  fireEvent.submit(screen.getByRole("form", { name: "Server settings" }));
  await waitFor(() => expect(fake.updateMcpServer).toHaveBeenCalledWith("s1", { credential: { auth: "none" } }));
  unmount();
  render(<McpServers sub="s1/settings" say={vi.fn()} />);
  await screen.findByText("GitHub's own logo, set by the catalog.");
  expect(screen.queryByRole("checkbox", { name: "Connect without an auth header" })).toBeNull();
});

test("Custom server opens the form with a logo upload", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  fireEvent.click(
    within(await screen.findByRole("dialog", { name: "Add an MCP server" })).getByRole("button", {
      name: /Custom server/,
    }),
  );
  expect(await screen.findByRole("form", { name: "Add a custom server" })).toBeTruthy();
});

test("Connect waits for the gateway's check and says why it failed", async () => {
  let refuse: (e: Error) => void = () => undefined;
  fake.createMcpServer.mockImplementationOnce(
    () =>
      new Promise<McpServer>((_, reject) => {
        refuse = reject;
      }),
  );
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  fireEvent.click(
    within(await screen.findByRole("dialog", { name: "Add an MCP server" })).getByRole("button", {
      name: /Custom server/,
    }),
  );
  const form = await screen.findByRole("form", { name: "Add a custom server" });
  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Notes" } });
  fireEvent.change(within(form).getByLabelText("Address", { exact: true }), {
    target: { value: "https://mcp.example.com/mcp" },
  });
  fireEvent.change(within(form).getByLabelText("Address for agents"), { target: { value: "notes" } });
  fireEvent.click(within(form).getByRole("button", { name: "Next" }));
  fireEvent.click(within(form).getByRole("radio", { name: "Header" }));
  fireEvent.click(within(form).getByRole("checkbox", { name: "Connect without an auth header" }));
  fireEvent.click(within(form).getByRole("button", { name: "Next" }));
  fireEvent.click(within(form).getByRole("button", { name: "Add server" }));
  const checking = await within(form).findByRole("button", { name: /Checking/ });
  expect(checking).toBeDisabled();
  refuse(new Error("Locksmith could not reach the server at that address: check the URL"));
  expect(await within(form).findByRole("alert")).toHaveTextContent(
    "Couldn't connect. Locksmith could not reach the server at that address: check the URL.",
  );
  expect(within(form).getByRole("button", { name: "Add server" })).not.toBeDisabled();
});

test("the directory lists MCP Registry servers, marked, and connects one as a filled-in custom server", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  // All of the registry is there before anyone searches.
  const section = await within(panel).findByRole("region", { name: "From the MCP Registry" });
  expect(within(section).getByText(/Not reviewed by Locksmith/)).toBeTruthy();
  fireEvent.click(await within(section).findByRole("button", { name: /Team Notes/ }));
  const detail = await screen.findByRole("dialog", { name: "Team Notes" });
  expect(within(detail).getByText("From the MCP Registry")).toBeTruthy();
  expect(within(detail).getByText(/Locksmith has not reviewed this server/)).toBeTruthy();
  expect(within(detail).getByText(/The registry says: Your notes key/)).toBeTruthy();
  fake.probeMcpServer.mockResolvedValueOnce({
    url: "https://notes.example.com/mcp",
    sign_in: "oauth",
    tools: [],
    catalog_key: null,
    registry: null,
    display_name: "Notes",
    slug: "team-notes",
  });
  fireEvent.click(within(detail).getByRole("button", { name: "Connect" }));
  const form = await screen.findByRole("form", { name: "Connect Team Notes" });
  expect(within(form).getByText("It signs users in with OAuth.")).toBeTruthy();
  expect((within(form).getByLabelText("Address", { exact: true }) as HTMLInputElement).value).toBe(
    "https://notes.example.com/mcp",
  );
  expect((within(form).getByLabelText("Address for agents") as HTMLInputElement).value).toBe("team-notes");
});

test("a registry server shows who published it, its last update, a deprecation and its tools before connecting", async () => {
  const [one] = (await fake.listMcpRegistry()).items;
  fake.listMcpRegistry.mockResolvedValueOnce({
    next_cursor: null,
    mirrored_at: null,
    items: [{ ...one!, deprecated: true, deprecation_note: "Renamed to com.example/new" }],
  });
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  fireEvent.click(await screen.findByRole("button", { name: /Team Notes/ }));
  const detail = await screen.findByRole("dialog", { name: "Team Notes" });
  expect(within(detail).getByText("Domain verified")).toBeTruthy();
  expect(within(detail).getByText("Last updated")).toBeTruthy();
  expect(within(detail).getByText(/deprecated. They say: Renamed to com.example\/new/)).toBeTruthy();

  // Nothing is asked of the server until the admin says so; one that fails can be asked again.
  fake.probeMcpServer.mockClear();
  fake.probeMcpServer.mockRejectedValueOnce(new Error("It did not answer."));
  fireEvent.click(within(detail).getByRole("button", { name: "Show tools" }));
  expect(await within(detail).findByText("It did not answer.")).toBeTruthy();
  fireEvent.click(within(detail).getByRole("button", { name: "Show tools" }));
  expect(within(await within(detail).findByRole("list", { name: "Tools" })).getByText("list_notes")).toBeTruthy();
  // The registry lists a key, and the server says it needs none: the server's word counts.
  expect(within(detail).getByText("None: it answers without one.")).toBeTruthy();
  expect(within(detail).queryByText(/The registry says: Your notes key/)).toBeNull();
  // Connect uses that answer, and does not ask again.
  fireEvent.click(within(detail).getByRole("button", { name: "Connect" }));
  expect(await screen.findByRole("form", { name: "Connect Team Notes" })).toBeTruthy();
  expect(fake.probeMcpServer).toHaveBeenCalledTimes(2);
});

test("a registry server whose address cannot be tried still opens its form", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const section = await screen.findByRole("region", { name: "From the MCP Registry" });
  fireEvent.click(await within(section).findByRole("button", { name: /Team Notes/ }));
  fake.probeMcpServer.mockRejectedValueOnce(new Error("Locksmith could not reach the server at that address"));
  fireEvent.click(
    within(await screen.findByRole("dialog", { name: "Team Notes" })).getByRole("button", { name: "Connect" }),
  );
  expect(await screen.findByRole("form", { name: "Connect Team Notes" })).toBeTruthy();
});

test("a pasted address is tried first, and opens a filled-in form with what the server offers", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  fireEvent.change(within(panel).getByRole("textbox", { name: "Search servers" }), {
    target: { value: "https://mcp.notes.example.com/mcp" },
  });
  fireEvent.click(within(panel).getByRole("button", { name: "Try this address" }));
  await waitFor(() => expect(fake.probeMcpServer).toHaveBeenCalledWith("https://mcp.notes.example.com/mcp"));
  const form = await screen.findByRole("form", { name: "Connect Notes" });
  expect(within(form).getByText(/answered with no sign-in and offers 1 tool: List notes/)).toBeTruthy();
  expect((within(form).getByLabelText("Address for agents") as HTMLInputElement).value).toBe("notes");
});

test("a pasted address that signs in with OAuth opens its form on that sign-in", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  const box = within(panel).getByRole("textbox", { name: "Search servers" });
  fireEvent.change(box, { target: { value: "https://mcp.docs.example.com/mcp" } });
  fake.probeMcpServer.mockResolvedValueOnce({
    url: "https://mcp.docs.example.com/mcp",
    sign_in: "oauth",
    tools: [],
    catalog_key: null,
    registry: null,
    display_name: "Docs",
    slug: "docs",
  });
  fireEvent.click(within(panel).getByRole("button", { name: "Try this address" }));
  const form = await screen.findByRole("form", { name: "Connect Docs" });
  expect(within(form).getByText("It signs users in with OAuth.")).toBeTruthy();
  fireEvent.click(within(form).getByRole("button", { name: "Next" }));
  expect(within(form).getByRole("radio", { name: "OAuth" })).toBeChecked();
  expect(within(form).getByRole("button", { name: "Sign in with Docs" })).toBeTruthy();
});

test("a pasted address that cannot be reached says why", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  const box = within(panel).getByRole("textbox", { name: "Search servers" });
  fireEvent.change(box, { target: { value: "https://mcp.docs.example.com/mcp" } });
  fake.probeMcpServer.mockRejectedValueOnce(new Error("Locksmith could not reach the server at that address"));
  fireEvent.click(within(panel).getByRole("button", { name: "Try this address" }));
  expect(await within(panel).findByText(/Locksmith could not reach the server/)).toBeTruthy();
});

test("a search with no curated match still finds MCP Registry servers on the API", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  fireEvent.change(within(panel).getByRole("textbox", { name: "Search servers" }), { target: { value: "team notes" } });
  await waitFor(() => expect(fake.listMcpRegistry).toHaveBeenLastCalledWith("team notes", undefined));
  expect(await within(panel).findByRole("button", { name: /Team Notes/ })).toBeTruthy();
  expect(within(panel).queryByText("No server matches")).toBeNull();
});

test("the panel opens on the popular servers, and a search leaves them out", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  const popular = await within(panel).findByRole("region", { name: "Popular" });
  expect(
    within(popular)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual([expect.stringContaining("Stripe"), expect.stringContaining("Context7")]);
  fireEvent.change(within(panel).getByRole("textbox", { name: "Search servers" }), { target: { value: "stripe" } });
  expect(within(panel).queryByRole("region", { name: "Popular" })).toBeNull();
  expect(within(panel).getByRole("button", { name: /Stripe/ })).toBeTruthy();
});

test("a search too short for the registry says so and does not ask it", async () => {
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  await within(panel).findByRole("button", { name: /Team Notes/ });
  fake.listMcpRegistry.mockClear();
  const box = within(panel).getByRole("textbox", { name: "Search servers" });
  fireEvent.change(box, { target: { value: "te" } });
  expect(within(panel).getByText("Type at least 3 characters to search the MCP Registry.")).toBeTruthy();
  expect(within(panel).queryByRole("button", { name: /Team Notes/ })).toBeNull();
  fireEvent.change(box, { target: { value: "team" } });
  expect(await within(panel).findByRole("button", { name: /Team Notes/ })).toBeTruthy();
  expect(fake.listMcpRegistry.mock.calls).toEqual([["team", undefined]]);
});

test("Show more adds the registry's next page, and a page that fails can be tried again", async () => {
  const [one] = (await fake.listMcpRegistry()).items;
  const page = (title: string, next: string | null) => ({
    items: [{ ...one!, listing_id: title, title }],
    next_cursor: next,
    mirrored_at: null,
  });
  fake.listMcpRegistry
    .mockResolvedValueOnce(page("Alpha", "r:a"))
    .mockRejectedValueOnce(new Error("down"))
    .mockResolvedValueOnce(page("Beta", null));
  render(<McpServers say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add server/ }));
  const section = await screen.findByRole("region", { name: "From the MCP Registry" });
  fireEvent.click(await within(section).findByRole("button", { name: "Show more" }));
  expect(await within(section).findByText("The MCP Registry could not be read.")).toBeTruthy();
  expect(within(section).getByRole("button", { name: /Alpha/ })).toBeTruthy();
  fireEvent.click(within(section).getByRole("button", { name: "Try again" }));
  expect(await within(section).findByRole("button", { name: /Beta/ })).toBeTruthy();
  expect(fake.listMcpRegistry).toHaveBeenLastCalledWith("", "r:a");
  expect(within(section).getByRole("button", { name: /Alpha/ })).toBeTruthy();
  expect(within(section).queryByRole("button", { name: "Show more" })).toBeNull();
});
