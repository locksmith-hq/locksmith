import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { pages } from "./security";
import { useWorld } from "./securityStore";

const open = (page: string, sub?: string) => {
  const Page = pages[`scan/${page}`]!;
  const say = vi.fn();
  const view = render(<Page sub={sub} say={say} />);
  return { ...view, say, user: userEvent.setup({ pointerEventsCheck: 0 }) };
};
const finding = (id: string) => useWorld.get().findings.find((f) => f.id === id);
const rows = () => screen.getAllByRole("row").slice(1);

const start = useWorld.get();
beforeEach(() => useWorld.set(start));

test("open findings come first, the worst ones on top", () => {
  open("findings");
  expect(screen.getByRole("status")).toHaveTextContent("6 open findings, 2 critical.");
  const text = rows().map((r) => r.textContent!);
  expect(text[0]).toContain("Critical: still valid");
  expect(text[1]).toContain("Critical: still valid");
  expect(text.at(-1)).not.toContain("Open");
});

test("findings are found by secret, file or source, and by status", async () => {
  const { user } = open("findings");
  const search = screen.getByRole("searchbox", { name: "Search findings" });
  await user.type(search, "BOOTSTRAP.sh");
  expect(rows()).toHaveLength(1);
  expect(rows()[0]).toHaveTextContent("Private key");
  await user.click(screen.getByRole("radio", { name: /Resolved/ }));
  expect(screen.getByText("No findings match.")).toBeInTheDocument();
  await user.clear(search);
  expect(rows()).toHaveLength(2);
});

test("a finding shows the line without its value and leads to the secret's rotation", () => {
  const { container } = open("findings", "f1");
  const code = screen.getByLabelText("Code around the finding, with the value hidden");
  expect(code).toHaveTextContent("sk_live_••••••••");
  expect(container.textContent).not.toMatch(/sk_live_[A-Za-z0-9]/);
  expect(screen.getByRole("link", { name: "Open rotation for billing" })).toHaveAttribute(
    "href",
    "#/secrets/billing/rotation",
  );
});

test("a finding is resolved and reopened", async () => {
  const { user, say } = open("findings", "f2");
  expect(screen.getByText(/No Locksmith secret matches this value/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Mark resolved" }));
  expect(say).toHaveBeenLastCalledWith("Marked resolved");
  expect(finding("f2")!.status).toBe("Resolved");
  await user.click(screen.getByRole("button", { name: "Reopen finding" }));
  expect(finding("f2")!.status).toBe("Open");
});

test("a finding is dismissed only with a reason, which stays on it", async () => {
  const { user } = open("findings", "f9");
  await user.click(screen.getByRole("button", { name: "Not a secret" }));
  const form = await screen.findByRole("form", { name: "Mark as not a secret" });
  expect(within(form).getByLabelText("Reason")).toBeRequired();
  await user.type(within(form).getByLabelText("Reason"), " A namespace id ");
  await user.click(within(form).getByRole("button", { name: "Mark as not a secret" }));
  expect(finding("f9")).toMatchObject({ status: "Not a secret", reason: "A namespace id" });
  expect(screen.getByText("(A namespace id)")).toBeInTheDocument();
});

test("an address of no finding says so", () => {
  open("findings", "f404");
  expect(screen.getByText("No such finding.")).toBeInTheDocument();
});

test("the first scan of a source reports what it found, the next one finds nothing new", async () => {
  const { user, say } = open("sources");
  const scan = screen.getByRole("button", { name: "Scan acme/acme-api now" });
  await user.click(scan);
  expect(say).toHaveBeenLastCalledWith("acme/acme-api: Scanned 1 source. 1 new finding.");
  await user.click(scan);
  expect(say).toHaveBeenLastCalledWith("acme/acme-api: Scanned 1 source. No new findings.");
  expect(finding("f11")!.sev).toBe("Critical");
});

test("a source that is switched off is left out of a scan", async () => {
  const { user, say } = open("sources");
  await user.click(screen.getByRole("switch", { name: "Scan acme/acme-api" }));
  expect(screen.getByRole("button", { name: "Scan acme/acme-api now" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Scan all sources" }));
  // Off: acme-api now, and the two that start off.
  expect(say).toHaveBeenLastCalledWith(
    expect.stringMatching(new RegExp(`^Scanned ${useWorld.get().sources.length - 3} sources\\.`)),
  );
  expect(finding("f11")).toBeUndefined();
});

test("a repository's build logs are added as a source, and a source is removed after a question", async () => {
  const { user, say } = open("sources");
  await user.click(screen.getByRole("button", { name: "Add a source" }));
  const form = await screen.findByRole("form", { name: "Add a source" });
  await user.click(within(form).getAllByRole("combobox")[1]!);
  await user.click(await screen.findByRole("option", { name: "Its build logs" }));
  await user.click(within(form).getByRole("button", { name: "Add source" }));
  expect(say).toHaveBeenLastCalledWith("Added acme/docs. Press Scan now to run the first scan.");
  expect(useWorld.get().sources.at(-1)).toMatchObject({ name: "GitHub Actions: docs", group: "CI logs", last: null });

  await user.click(screen.getByRole("button", { name: /acme\/infra$/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }));
  const ask = await screen.findByRole("alertdialog", { name: "Remove acme/infra?" });
  await user.click(within(ask).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("Removed acme/infra"));
  expect(useWorld.get().sources.some((s) => s.name === "acme/infra")).toBe(false);
});

test("ignoring a path sets its open findings aside, and no longer ignoring it brings them back", async () => {
  const { user, say } = open("rules");
  await user.type(screen.getByLabelText("Path to ignore"), "scripts/**");
  await user.click(screen.getByRole("button", { name: "Ignore path" }));
  expect(say).toHaveBeenLastCalledWith("Ignoring scripts/**. Moved 1 finding to Not a secret.");
  expect(finding("f5")).toMatchObject({ status: "Not a secret", reason: "Ignored path" });
  await user.click(screen.getByRole("button", { name: /scripts\/\*\*$/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Stop ignoring" }));
  expect(say).toHaveBeenLastCalledWith("Stopped ignoring scripts/**. Reopened 1 finding.");
  expect(finding("f5")!.status).toBe("Open");
});

test("a detector is switched on", async () => {
  const { user, say } = open("rules");
  await user.click(screen.getByRole("switch", { name: "Detect High-entropy string" }));
  expect(say).toHaveBeenLastCalledWith("High-entropy string is on");
  expect(useWorld.get().det.find((d) => d.id === "ent")!.on).toBe(true);
});

test("settings are kept only once saved, and turning transcripts off stops their sources", async () => {
  const { user, say, unmount } = open("settings");
  await user.click(screen.getByRole("switch", { name: "Scan on every push" }));
  await user.click(screen.getByRole("button", { name: "Discard" }));
  expect(screen.queryByRole("button", { name: "Save changes" })).toBeNull();
  if (useWorld.get().settings.transcripts)
    await user.click(screen.getByRole("switch", { name: "Scan agent transcripts" }));
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  expect(say).toHaveBeenLastCalledWith("Security settings saved");
  unmount();
  open("sources");
  expect(screen.getByRole("switch", { name: "Scan claude-laptop" })).toBeDisabled();
  expect(screen.getAllByText("Off because Scan agent transcripts is off in Settings.").length).toBeGreaterThan(1);
});
