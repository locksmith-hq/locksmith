// The console components that hold logic of their own: what a person does, and what the parent hears.
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { AccessRequest } from "@locksmith-hq/ui/access-request";
import { ConnectionTest } from "@locksmith-hq/ui/connection-test";
import { InlineEdit } from "@locksmith-hq/ui/inline-edit";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { KeyValueEditor, pairsFrom, type Pair } from "@locksmith-hq/ui/key-value-editor";
import { LiveStrip } from "@locksmith-hq/ui/live-strip";
import { LiveTail } from "@locksmith-hq/ui/live-tail";
import { PagerBar } from "@locksmith-hq/ui/pager-bar";
import { RecoveryCodes } from "@locksmith-hq/ui/recovery-codes";
import { ReferenceField } from "@locksmith-hq/ui/reference-field";
import { RoleCompare } from "@locksmith-hq/ui/role-compare";
import { SaveBar } from "@locksmith-hq/ui/save-bar";
import { SyncTargets } from "@locksmith-hq/ui/sync-targets";
import { TimeStamp, ago } from "@locksmith-hq/ui/time-stamp";
import { ToolPolicy } from "@locksmith-hq/ui/tool-policy";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const button = (name: string | RegExp) => screen.getByRole<HTMLButtonElement>("button", { name });
const press = (name: string | RegExp) => act(async () => void fireEvent.click(button(name)));
const status = () => screen.getByRole("status").textContent;

test("an access request reports the decision and the length, and shows only what the parent decided", async () => {
  const onDecide = vi.fn();
  const ask = { agent: "a", secret: "S", scope: "p / dev", call: "GET x", onDecide };
  const { rerender } = render(<AccessRequest {...ask} />);
  await press("Allow");
  expect(onDecide).toHaveBeenLastCalledWith("allowed", "once");
  // Not saved yet, so it still asks.
  expect(button("Deny")).toBeTruthy();
  rerender(<AccessRequest {...ask} busy />);
  expect([button("Allow").disabled, button("Deny").disabled]).toEqual([true, true]);
  rerender(<AccessRequest {...ask} decision="denied" />);
  expect(screen.getByText("Denied. The agent was told no.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Allow" })).toBeNull();
});

test("a tool policy changes one tool, or its whole group in one call", async () => {
  const onChange = vi.fn();
  const tools = [
    { name: "read_a", rule: "allow" as const },
    { name: "read_b", rule: "ask" as const },
  ];
  render(<ToolPolicy groups={[{ name: "Read", note: "Safe", tools }]} onChange={onChange} />);
  expect(screen.getByText("Mixed: each tool has its own rule")).toBeTruthy();
  const deny = screen.getAllByRole("radio", { name: "Deny" });
  fireEvent.click(deny[0]);
  expect(onChange).toHaveBeenLastCalledWith(["read_a", "read_b"], "deny");
  fireEvent.click(deny[2]);
  expect(onChange).toHaveBeenLastCalledWith(["read_b"], "deny");
});

test("the live strip asks to pause, and says so only once the parent has", async () => {
  const onPausedChange = vi.fn();
  const { rerender } = render(<LiveStrip agents={[{ name: "a" }]} paused={false} onPausedChange={onPausedChange} />);
  await press("Pause agents");
  expect(onPausedChange).toHaveBeenCalledWith(true);
  expect(status()).toBe("1 agent working");
  rerender(<LiveStrip agents={[{ name: "a" }]} paused />);
  expect(status()).toBe("Every agent is paused");
  expect(screen.queryByRole("button")).toBeNull();
});

test("a sync that fails ends its wait and leaves the reason to the parent", async () => {
  const targets = [
    { id: "1", name: "CI", detail: "acme/api", version: 2 },
    { id: "2", name: "CI", detail: "acme/web", version: 1 },
    { id: "3", name: "CI", detail: "acme/docs", version: 1 },
  ];
  const onSync = vi.fn((_: string): Promise<void> => Promise.resolve());
  render(<SyncTargets secret="S" version={2} targets={targets} onSync={onSync} />);
  expect(status()).toBe("1 of 3 up to date");
  let fail = (_: Error) => {};
  onSync.mockImplementationOnce(() => new Promise<never>((_, no) => void (fail = no)));
  await press("Sync now: CI, acme/web");
  expect(onSync).toHaveBeenCalledWith("2");
  // Only the one that was pressed waits, though both have the same name.
  expect(button("Sync now: CI, acme/web").disabled).toBe(true);
  expect(button("Sync now: CI, acme/docs").disabled).toBe(false);
  await act(async () => fail(new Error("no")));
  expect(button("Sync now: CI, acme/web").disabled).toBe(false);
});

test("a connection test stops at the step that fails, and none is not a pass", async () => {
  const last = vi.fn(async () => "ok");
  const steps = [
    { name: "Address", run: async () => "found" },
    { name: "Sign-in", run: () => Promise.reject(new Error("Add the new version.")) },
    { name: "Permission", run: last },
  ];
  render(<ConnectionTest target="host" steps={steps} />);
  await press("Test connection");
  expect(status()).toBe("Stopped at sign-in");
  expect(screen.getByText("Add the new version.")).toBeTruthy();
  expect(last).not.toHaveBeenCalled();
  cleanup();
  render(<ConnectionTest target="host" steps={[]} />);
  expect(status()).toBe("Not tested yet");
});

test("a role comparison says what is gained and lost", () => {
  const roles = [
    { name: "Viewer", people: 1 },
    { name: "Admin", people: 2 },
  ];
  const can = [{ what: "Invite people", roles: [false, true] }];
  const props = { roles, can, onValueChange: vi.fn() };
  const { rerender } = render(<RoleCompare {...props} current="Viewer" value="Viewer" />);
  rerender(<RoleCompare {...props} current="Admin" value="Admin" />);
  expect(screen.getByText("1 user")).toBeTruthy();
  rerender(<RoleCompare {...props} current="Viewer" value="Viewer" />);
  expect(screen.getByText("2 users")).toBeTruthy();
  fireEvent.click(screen.getByRole("radio", { name: /Admin/ }));
  expect(props.onValueChange).toHaveBeenCalledWith("Admin");
  rerender(<RoleCompare {...props} current="Viewer" value="Admin" />);
  expect(status()).toBe("Gains: invite people.");
  rerender(<RoleCompare {...props} current="Admin" value="Viewer" />);
  expect(status()).toBe("Loses: invite people.");
});

test("recovery codes: Done waits for the box", async () => {
  const onDone = vi.fn();
  render(<RecoveryCodes codes={["demo-1"]} onDone={onDone} />);
  expect(button("Done").disabled).toBe(true);
  fireEvent.click(screen.getByRole("checkbox"));
  await press("Done");
  expect(onDone).toHaveBeenCalledTimes(1);
});

test("a key name is converted, and a taken one offers a new version", async () => {
  expect(keyName("Stripe secret-key")).toBe("STRIPE_SECRET_KEY");
  expect(keyName("openaiApiKey")).toBe("OPENAI_API_KEY");
  // The name to save is the name that was checked, before the field is left too.
  expect(keyName("api key ")).toBe("API_KEY");
  // Some frameworks read meaning from doubled and leading underscores.
  expect(keyName("Mail__Host")).toBe("MAIL__HOST");
  expect(keyName("_internal")).toBe("_INTERNAL");
  expect(keyName("s3Bucket")).toBe("S3_BUCKET");
  // A name that is already right is never rewritten.
  for (const name of ["S3BUCKET", "AUTH0TOKEN", "API_KEY_2B"]) expect(keyName(name)).toBe(name);
  const onNewVersion = vi.fn();
  const onValueChange = vi.fn();
  render(
    <KeyNameField
      environment="staging"
      taken={["API_KEY"]}
      value="api key "
      onValueChange={onValueChange}
      onNewVersion={onNewVersion}
    />,
  );
  await press("Add a new version");
  expect(onNewVersion).toHaveBeenCalledWith("API_KEY");
  fireEvent.blur(screen.getByRole("textbox"));
  expect(onValueChange).toHaveBeenLastCalledWith("API_KEY");
});

test("a reference is picked with the keyboard, and an unknown one is an error", () => {
  function Demo() {
    const [text, setText] = useState("");
    return <ReferenceField label="URL" names={["DB_HOST", "DB_USER"]} value={text} onValueChange={setText} />;
  }
  render(<Demo />);
  const box = screen.getByRole<HTMLInputElement>("combobox");
  fireEvent.change(box, { target: { value: "x{{db" } });
  fireEvent.keyDown(box, { key: "ArrowDown" });
  fireEvent.keyDown(box, { key: "Enter" });
  expect(box.value).toBe("x{{DB_USER}}");
  // Inside a finished reference: a click leaves the list closed, and picking replaces the whole name.
  box.setSelectionRange(6, 6);
  fireEvent.click(box);
  expect(box.getAttribute("aria-expanded")).toBe("false");
  fireEvent.change(box, { target: { value: "x{{DBUSER}}", selectionStart: 5, selectionEnd: 5 } });
  expect(box.getAttribute("aria-expanded")).toBe("true");
  fireEvent.keyDown(box, { key: "Enter" });
  expect(box.value).toBe("x{{DB_HOST}}");
  fireEvent.change(box, { target: { value: "{{NOPE}}" } });
  expect(screen.getByText("No secret here is called NOPE.")).toBeTruthy();
});

test("a pasted block fills the rows, and a name that is there twice is pointed out", () => {
  expect(pairsFrom("Accept: text/html\n# note\n\nA=b=c\nword")).toEqual([
    { key: "Accept", value: "text/html" },
    { key: "A", value: "b=c" },
  ]);
  function Demo() {
    const [rows, setRows] = useState<Pair[]>([{ key: "", value: "" }]);
    return <KeyValueEditor label="Headers" value={rows} onValueChange={setRows} />;
  }
  render(<Demo />);
  fireEvent.paste(screen.getByLabelText("Name 1"), { clipboardData: { getData: () => "A: 1\na: 2" } });
  expect(screen.getAllByPlaceholderText("Name")).toHaveLength(2);
  expect(status()).toBe("a is here twice. The last one wins.");
  fireEvent.click(button("Remove A"));
  expect(screen.getByLabelText<HTMLInputElement>("Value 1").value).toBe("2");
});

test("an inline edit keeps the text when saving is refused, and Escape puts it back", async () => {
  const onSave = vi.fn(() => Promise.reject(new Error("Taken.")));
  render(<InlineEdit label="Name" value="a" onSave={onSave} />);
  fireEvent.click(button("a. Edit name"));
  const box = screen.getByRole<HTMLInputElement>("textbox", { name: "Name" });
  fireEvent.change(box, { target: { value: "b" } });
  await press("Save");
  expect(screen.getByRole("alert").textContent).toBe("Taken.");
  expect(box.value).toBe("b");
  // While a save runs, Escape does not pretend to call it back.
  let fail = (_: Error) => {};
  onSave.mockImplementationOnce(() => new Promise<never>((_, no) => void (fail = no)));
  await press("Save");
  fireEvent.keyDown(box, { key: "Escape" });
  expect(box.isConnected).toBe(true);
  await act(async () => fail(new Error("Taken.")));
  expect(screen.getByRole("alert").textContent).toBe("Taken.");
  fireEvent.keyDown(box, { key: "Escape" });
  await waitFor(() => expect(document.activeElement).toBe(button("a. Edit name")));
});

test("a failed save says so until the changes are discarded", async () => {
  const props = { onSave: () => Promise.reject(new Error("offline")), onDiscard: vi.fn() };
  const { rerender } = render(<SaveBar changed={["Retention"]} {...props} />);
  await press("Save changes");
  expect(status()).toContain("Not saved");
  // Put back by hand, then changed again: nobody tried to save this one.
  rerender(<SaveBar changed={[]} {...props} />);
  rerender(<SaveBar changed={["Name"]} {...props} />);
  expect(status()).toBe("1 unsaved change: Name");
  await press("Save changes");
  await press("Discard");
  expect(props.onDiscard).toHaveBeenCalled();
  rerender(<SaveBar changed={[]} {...props} />);
  expect(status()).toBe("All changes saved");
});

test("the pager stops at both ends, and comes back when a filter leaves fewer pages", async () => {
  const onPageChange = vi.fn();
  const props = { noun: "secrets", size: 10, onPageChange };
  const { rerender } = render(<PagerBar total={21} page={1} {...props} />);
  expect(button("Previous page").disabled).toBe(true);
  await press("Next page");
  expect(onPageChange).toHaveBeenLastCalledWith(2, 10);
  rerender(<PagerBar total={21} page={3} {...props} />);
  expect(status()).toBe("21 to 21 of 21 secrets");
  expect(button("Next page").disabled).toBe(true);
  rerender(<PagerBar total={4} page={3} {...props} />);
  expect(status()).toBe("1 to 4 of 4 secrets");
  rerender(<PagerBar total={0} page={1} {...props} />);
  expect(status()).toBe("0 to 0 of 0 secrets");
});

test("a paused tail holds still and counts what came in", async () => {
  const event = (id: number) => ({ id, when: "14:00", who: "a", what: `call ${id}` });
  const { rerender } = render(<LiveTail events={[event(1)]} />);
  await press("Pause");
  // The parent keeps one event only: the paused list still has the one being read.
  rerender(<LiveTail events={[event(2)]} />);
  expect(screen.getByText("call 1")).toBeTruthy();
  expect(screen.queryByText("call 2")).toBeNull();
  await press("1 new");
  expect(screen.getByText("call 2")).toBeTruthy();
  // A capped list stays as long, and is still followed.
  const box = screen.getByRole("log");
  Object.defineProperty(box, "scrollHeight", { value: 500 });
  rerender(<LiveTail events={[event(3)]} />);
  expect(box.scrollTop).toBe(500);
});

test("a time stamp ages by itself", () => {
  expect([ago(0, 30_000), ago(0, 180_000), ago(0, 3_599_000), ago(7_200_000, 0)]).toEqual([
    "just now",
    "3m ago",
    "59m ago",
    "in 2h",
  ]);
  const day = 86_400_000;
  expect([ago(0, 59 * day), ago(0, 243 * day), ago(0, 730 * day), ago(120 * day, 0)]).toEqual([
    "59d ago",
    "8 months ago",
    "2 years ago",
    "in 4 months",
  ]);
  vi.useFakeTimers();
  render(<TimeStamp at={Date.now()} />);
  act(() => void vi.advanceTimersByTime(120_000));
  expect(screen.getByRole("button").textContent).toBe("2m ago");
});
