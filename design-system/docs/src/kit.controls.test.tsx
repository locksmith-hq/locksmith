// The controls that hold logic of their own: what a click, a key, a drop or a paste does, and what the parent hears.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { agentLabel, agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { AppearanceToggle, useAppearance } from "@locksmith-hq/ui/appearance";
import { AvatarUpload } from "@locksmith-hq/ui/avatar-upload";
import { ChartContainer, ChartLegendContent, ChartTooltipContent } from "@locksmith-hq/ui/chart";
import { CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "@locksmith-hq/ui/combobox";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DataTable } from "@locksmith-hq/ui/data-table";
import { DatePicker } from "@locksmith-hq/ui/date-picker";
import { DateRangePicker } from "@locksmith-hq/ui/date-range-picker";
import { FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { FileUpload } from "@locksmith-hq/ui/file-upload";
import { FilterBar } from "@locksmith-hq/ui/filter-bar";
import { HoldToConfirm } from "@locksmith-hq/ui/hold-to-confirm";
import { LabelsProvider } from "@locksmith-hq/ui/labels";
import { NumberField } from "@locksmith-hq/ui/number-field";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import {
  Sidebar,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuFlyout,
  SidebarMenuFlyoutButton,
  SidebarMenuFlyoutContent,
  SidebarMenuFlyoutItem,
  SidebarMenuFlyoutTrigger,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
} from "@locksmith-hq/ui/sidebar";
import { SlideToUnlock } from "@locksmith-hq/ui/slide-to-unlock";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { Tour } from "@locksmith-hq/ui/tour";

beforeEach(() => localStorage.clear());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const press = (name: string | RegExp, role = "button") => fireEvent.click(screen.getByRole(role, { name }));
const button = (name: string | RegExp) => screen.getByRole<HTMLButtonElement>("button", { name });

test("the appearance is kept on the device, and System follows the computer as it changes", () => {
  let dark = false;
  const heard = new Set<() => void>();
  vi.stubGlobal("matchMedia", () => ({
    get matches() {
      return dark;
    },
    addEventListener: (_: string, f: () => void) => heard.add(f),
    removeEventListener: (_: string, f: () => void) => heard.delete(f),
  }));
  function Toggle() {
    const [value, set] = useAppearance();
    return <AppearanceToggle value={value} onValueChange={set} labels />;
  }
  const { unmount } = render(<Toggle />);
  const theme = () => document.documentElement.dataset.theme;
  expect(theme()).toBe("light");
  dark = true;
  heard.forEach((f) => f());
  expect(theme()).toBe("dark");
  press("Light", "radio");
  expect([theme(), localStorage.getItem("locksmith-appearance")]).toEqual(["light", "light"]);
  // Pressing the chosen one again keeps it: one is always chosen.
  press("Light", "radio");
  expect(theme()).toBe("light");
  unmount();
  render(<Toggle />);
  expect(screen.getByRole("radio", { name: "Light" }).getAttribute("aria-checked")).toBe("true");
  press("System", "radio");
  expect([theme(), localStorage.getItem("locksmith-appearance")]).toEqual(["dark", null]);
});

test("ConfirmDialog waits for the phrase, stays open while the work runs, and stays after a failure", async () => {
  const onClose = vi.fn();
  let settle: { done: () => void; fail: () => void };
  const onConfirm = vi.fn(
    () => new Promise<void>((done, fail) => (settle = { done, fail: () => fail(new Error("no")) })),
  );
  render(
    <ConfirmDialog
      open
      danger
      title="Delete payments?"
      confirmLabel="Delete"
      confirmText="payments"
      {...{ onClose, onConfirm }}
    />,
  );
  const phrase = screen.getByLabelText("Type payments to confirm");
  // One sentence that wraps: laid out as a row, a long email would push the words into columns.
  expect(document.querySelector("[data-slot=label]")!.classList).not.toContain("flex");
  expect(document.activeElement).toBe(phrase);
  expect(button("Delete").disabled).toBe(true);
  fireEvent.change(phrase, { target: { value: "Payments" } });
  expect(button("Delete").disabled).toBe(true);
  fireEvent.change(phrase, { target: { value: "payments" } });
  press("Delete");
  expect(button("Cancel").disabled).toBe(true);
  fireEvent.keyDown(document.activeElement!, { key: "Escape" });
  await act(async () => settle.fail());
  expect(onClose).not.toHaveBeenCalled();
  expect(button("Delete").disabled).toBe(false);
  press("Delete");
  await act(async () => settle.done());
  expect(onClose).toHaveBeenCalledOnce();
  expect(onConfirm).toHaveBeenCalledTimes(2);
});

test("TagsInput splits what is pasted, refuses a bad value without losing it, and removes with Backspace", () => {
  const onChange = vi.fn();
  render(
    <TagsInput
      label="Hosts"
      name="host"
      validate={(v) => (v.includes(".") ? undefined : `${v} is not a host`)}
      onChange={onChange}
    />,
  );
  const input = screen.getByLabelText<HTMLInputElement>("Hosts");
  fireEvent.paste(input, { clipboardData: { getData: () => "a.com, b.com a.com localhost c.com" } });
  expect(onChange).toHaveBeenLastCalledWith(["a.com", "b.com"]);
  expect(input.value).toBe("localhost c.com");
  expect(screen.getByText("localhost is not a host")).toBeTruthy();
  fireEvent.change(input, { target: { value: "c.com" } });
  expect(screen.queryByText("localhost is not a host")).toBeNull();
  fireEvent.keyDown(input, { key: "," });
  expect(onChange).toHaveBeenLastCalledWith(["a.com", "b.com", "c.com"]);
  fireEvent.keyDown(input, { key: "Backspace" });
  press(/Remove a\.com/);
  expect(onChange).toHaveBeenLastCalledWith(["b.com"]);
  // A value typed and left is added too, and each is sent with a form.
  fireEvent.change(input, { target: { value: "d.com" } });
  fireEvent.blur(input);
  const sent = [...document.querySelectorAll<HTMLInputElement>("input[name=host]")].map((i) => i.value);
  expect(sent).toEqual(["b.com", "d.com"]);
});

const file = (name: string, size: number, type = "image/png") => {
  const f = new File(["x"], name, { type });
  Object.defineProperty(f, "size", { value: size });
  return f;
};

test("FileUpload takes a dropped file, refuses one that is too large, and takes none while off", () => {
  const onFiles = vi.fn();
  const { rerender } = render(<FileUpload label="Import" multiple maxSize={1536} onFiles={onFiles} />);
  const slot = () => screen.getByText("Import").closest("label")!;
  const [small, big] = [file("a.env", 10), file("b.env", 4096)];
  fireEvent.dragOver(slot());
  expect(slot().hasAttribute("data-over")).toBe(true);
  fireEvent.drop(slot(), { dataTransfer: { files: [small, big] } });
  expect(slot().hasAttribute("data-over")).toBe(false);
  expect(onFiles).toHaveBeenLastCalledWith([small]);
  expect(screen.getByRole("alert").textContent).toBe("b.env: larger than 1.5 KB.");
  press(/Remove a\.env/);
  expect(onFiles).toHaveBeenLastCalledWith([]);
  rerender(<FileUpload label="Import" disabled onFiles={onFiles} />);
  fireEvent.drop(slot(), { dataTransfer: { files: [small] } });
  expect(onFiles).toHaveBeenCalledTimes(2);
});

test("AvatarUpload hands over a cropped square, and says why a file is refused", async () => {
  const drawImage = vi.fn();
  vi.stubGlobal("createImageBitmap", async () => ({ width: 400, height: 200, close() {} }));
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({ fillRect() {}, drawImage } as never);
  // The first quality is too long to store; the second fits.
  vi.spyOn(HTMLCanvasElement.prototype, "toDataURL").mockImplementation(
    (type, quality) => `data:${type};base64,${"A".repeat(quality === 0.9 ? 100 : 10)}`,
  );
  const [onChange, onRemove] = [vi.fn(), vi.fn()];
  render(
    <AvatarUpload name="Dana Lee" src="data:," picture={{ size: 64, maxChars: 50 }} {...{ onChange, onRemove }} />,
  );
  const input = screen.getByLabelText("Upload a picture for Dana Lee");
  const choose = (f: File) => act(async () => void fireEvent.change(input, { target: { files: [f] } }));
  await choose(file("a.gif", 10, "image/gif"));
  expect(screen.getByRole("alert").textContent).toBe("Use a PNG, JPG or WebP image.");
  await choose(file("a.png", 11 * 1024 * 1024));
  expect(screen.getByRole("alert").textContent).toBe("The file is over 10 MB.");
  expect(onChange).not.toHaveBeenCalled();
  await choose(file("a.png", 10));
  expect(onChange).toHaveBeenCalledWith(`data:image/webp;base64,${"A".repeat(10)}`);
  // The middle 200 px of the 400 px wide picture, scaled to 64.
  expect(drawImage.mock.calls[0]!.slice(1)).toEqual([100, 0, 200, 200, 0, 0, 64, 64]);
  expect(screen.queryByRole("alert")).toBeNull();
  vi.stubGlobal("createImageBitmap", async () => Promise.reject(new Error("bad")));
  await choose(file("a.png", 10));
  expect(screen.getByRole("alert").textContent).toBe("That file is not an image this browser can read.");
  press("Remove");
  expect(onRemove).toHaveBeenCalledOnce();
});

const FILTERS = [
  { key: "state", label: "State", options: ["Live", "Paused"] },
  { key: "when", label: "Time", options: ["Today", "Week"], single: true },
];

test("FilterBar ticks several, keeps one of a single choice, and clears them all", () => {
  const onChange = vi.fn();
  render(<FilterBar filters={FILTERS} onChange={onChange} />);
  press("State");
  press("Live", "checkbox");
  press("Paused", "checkbox");
  expect(onChange).toHaveBeenLastCalledWith({ state: ["Live", "Paused"] });
  press("Live", "checkbox");
  press("Paused", "checkbox");
  expect(onChange).toHaveBeenLastCalledWith({});
  fireEvent.keyDown(document.activeElement!, { key: "Escape" });
  press("Time");
  press("Today", "radio");
  press("Week", "radio");
  expect(onChange).toHaveBeenLastCalledWith({ when: ["Week"] });
  fireEvent.keyDown(document.activeElement!, { key: "Escape" });
  expect(button("Time: Week")).toBeTruthy();
  press("Clear filters");
  expect(onChange).toHaveBeenLastCalledWith({});
});

test("a collapsed FilterBar shows each pick as a chip that takes it off", () => {
  const onChange = vi.fn();
  render(
    <FilterBar
      collapsed
      filters={FILTERS}
      defaultValue={{ state: ["Live", "Paused"], when: ["Today"] }}
      onChange={onChange}
    />,
  );
  expect(button(/^Filter/).textContent).toBe("Filter3");
  press(/Remove State: Live/);
  expect(onChange).toHaveBeenLastCalledWith({ state: ["Paused"], when: ["Today"] });
  press(/Remove Time: Today/);
  expect(onChange).toHaveBeenLastCalledWith({ state: ["Paused"] });
});

test("NumberField steps by its step, stops at its limits, and says NaN when empty", () => {
  const onChange = vi.fn();
  render(<NumberField label="Days" defaultValue={25} min={0} max={30} step={5} onChange={onChange} />);
  press("Increase");
  press("Increase");
  expect(onChange.mock.calls.map(([n]) => n)).toEqual([30, 30]);
  press("Decrease");
  expect(onChange).toHaveBeenLastCalledWith(25);
  fireEvent.change(screen.getByLabelText("Days"), { target: { value: "" } });
  expect(onChange).toHaveBeenLastCalledWith(NaN);
});

test("a required field has a star that is not part of its name, and any other field has none", () => {
  const { container } = render(
    <>
      <FieldLabel htmlFor="host" required>
        Host
      </FieldLabel>
      <input id="host" />
      <FieldLabel htmlFor="note">Note</FieldLabel>
      <input id="note" />
      <NumberField label="Days" required />
      <SettingRow title="Workspace name" required />
    </>,
  );
  const starred = [...container.querySelectorAll('[data-slot="required-mark"]')].map(
    (m) => m.parentElement?.textContent,
  );
  expect(starred).toEqual(["Host", "Days", "Workspace name"]);
  expect(screen.getByRole("textbox", { name: "Host" }).id).toBe("host");
});

test("PasswordField is masked until its lock is opened, and masks again", () => {
  render(<PasswordField label="Value" defaultValue="hunter2" />);
  const input = screen.getByLabelText<HTMLInputElement>("Value");
  expect(input.type).toBe("password");
  press("Show value");
  expect(input.type).toBe("text");
  press("Show value");
  expect(input.type).toBe("password");
});

test("HoldToConfirm does nothing on a click or a short hold, and confirms once when held", async () => {
  const onConfirm = vi.fn();
  render(
    <HoldToConfirm duration={60} onConfirm={onConfirm}>
      Revoke
    </HoldToConfirm>,
  );
  const b = button(/Revoke/);
  fireEvent.pointerDown(b, { button: 0 });
  fireEvent.pointerUp(b);
  fireEvent.click(b);
  await act(() => new Promise((r) => setTimeout(r, 120)));
  expect(onConfirm).not.toHaveBeenCalled();
  fireEvent.keyDown(b, { key: "Enter" });
  await waitFor(() => expect(onConfirm).toHaveBeenCalledOnce());
  fireEvent.keyUp(b, { key: "Enter" });
});

test("SlideToUnlock takes four presses, so a stray key confirms nothing", () => {
  const onUnlock = vi.fn();
  render(<SlideToUnlock onUnlock={onUnlock} />);
  const bolt = screen.getByRole<HTMLButtonElement>("slider");
  const at = () => bolt.getAttribute("aria-valuenow");
  for (const key of ["ArrowRight", "ArrowRight", "ArrowLeft", "x"]) fireEvent.keyDown(bolt, { key });
  expect(at()).toBe("25");
  for (let i = 0; i < 3; i++) {
    expect(onUnlock).not.toHaveBeenCalled();
    fireEvent.keyDown(bolt, { key: "ArrowRight" });
  }
  expect(onUnlock).toHaveBeenCalledOnce();
  expect([at(), bolt.disabled, bolt.getAttribute("aria-label")]).toEqual(["100", true, "Unlocked"]);
});

test("DatePicker moves by keys inside its limits, and picks a day or a preset", () => {
  vi.useFakeTimers({ now: new Date(2026, 4, 10, 12), toFake: ["Date"] });
  const onChange = vi.fn();
  render(
    <DatePicker label="Expires" name="exp" min="2026-05-10" max="2027-12-31" presets={[30, 365]} onChange={onChange} />,
  );
  const open = () => press("Expires");
  const key = (k: string) => fireEvent.keyDown(document.activeElement!, { key: k });
  const on = () => (document.activeElement as HTMLElement).dataset.day;
  open();
  expect(on()).toBe("2026-05-10");
  key("ArrowLeft");
  expect(on()).toBe("2026-05-10");
  key("ArrowDown");
  key("ArrowRight");
  key("PageDown");
  expect(on()).toBe("2026-06-18");
  press("Previous month");
  expect(on()).toBe("2026-05-18");
  fireEvent.click(document.activeElement!);
  expect(onChange).toHaveBeenLastCalledWith("2026-05-18");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(button("Expires").textContent).toContain("in 8 days");
  expect(document.querySelector<HTMLInputElement>("input[name=exp]")!.value).toBe("2026-05-18");
  open();
  press("1 year");
  expect(onChange).toHaveBeenLastCalledWith("2027-05-10");
  open();
  key("Escape");
  expect(document.activeElement).toBe(button("Expires"));
  expect(onChange).toHaveBeenCalledTimes(2);
});

test("DateRangePicker takes the two ends in either order, and a preset ends today", () => {
  vi.useFakeTimers({ now: new Date(2026, 4, 10, 12), toFake: ["Date"] });
  const onChange = vi.fn();
  render(<DateRangePicker label="Period" name="p" max="2026-05-10" presets={[7]} onChange={onChange} />);
  const day = (d: string) => document.querySelector<HTMLButtonElement>(`[data-day="${d}"]`)!;
  press("Period");
  expect(day("2026-05-11").disabled).toBe(true);
  fireEvent.click(day("2026-05-08"));
  expect(screen.getByText("Now pick the last day")).toBeTruthy();
  fireEvent.mouseEnter(day("2026-05-05"));
  expect(day("2026-05-06").hasAttribute("data-life")).toBe(true);
  fireEvent.click(day("2026-05-05"));
  expect(onChange).toHaveBeenLastCalledWith({ from: "2026-05-05", to: "2026-05-08" });
  expect(button("Period").textContent).toContain("4 days");
  expect(document.querySelector<HTMLInputElement>("input[name=p]")!.value).toBe("2026-05-05/2026-05-08");
  // Escape halfway drops the first click.
  press("Period");
  fireEvent.click(day("2026-05-01"));
  fireEvent.keyDown(day("2026-05-01"), { key: "Escape" });
  expect(onChange).toHaveBeenCalledOnce();
  press("Period");
  press("Last 7 days");
  expect(onChange).toHaveBeenLastCalledWith({ from: "2026-05-04", to: "2026-05-10" });
});

test("DataTable sorts up, down and back, and selects rows one by one or all", () => {
  const onSelectionChange = vi.fn();
  const rows = [
    { id: "1", name: "beta", uses: 10 },
    { id: "2", name: "alpha", uses: 9 },
    { id: "3", name: "gamma", uses: 100 },
  ];
  const columns = [
    { key: "name", label: "Name", sortable: true },
    { key: "uses", label: "Uses", num: true, sortable: true },
  ];
  const { rerender } = render(<DataTable selectable {...{ columns, rows, onSelectionChange }} />);
  const names = () => [...document.querySelectorAll("tbody tr")].map((r) => r.querySelectorAll("td")[1]!.textContent);
  press("Uses");
  expect(names()).toEqual(["alpha", "beta", "gamma"]);
  expect(screen.getByRole("columnheader", { name: "Uses" }).getAttribute("aria-sort")).toBe("ascending");
  press("Uses");
  expect(names()).toEqual(["gamma", "beta", "alpha"]);
  press("Uses");
  expect(names()).toEqual(["beta", "alpha", "gamma"]);
  press("Select beta", "checkbox");
  expect(onSelectionChange).toHaveBeenLastCalledWith(["1"]);
  const all = screen.getByRole("checkbox", { name: "Select all rows" });
  expect(all.getAttribute("aria-checked")).toBe("mixed");
  fireEvent.click(all);
  expect(onSelectionChange).toHaveBeenLastCalledWith(["1", "2", "3"]);
  press("Select alpha", "checkbox");
  expect(onSelectionChange).toHaveBeenLastCalledWith(["1", "3"]);
  rerender(<DataTable selectable columns={columns} rows={[]} />);
  expect(screen.getByText("Nothing to show.")).toBeTruthy();
});

test("RowActions runs the chosen action, and shows no menu without one", async () => {
  const [rename, remove] = [vi.fn(), vi.fn()];
  const { rerender } = render(
    <RowActions
      name="deploy-bot"
      actions={[
        { label: "Delete", run: remove, danger: true },
        { label: "Rename", run: rename },
      ]}
    />,
  );
  fireEvent.keyDown(button("Actions for deploy-bot"), { key: "Enter" });
  const items = await screen.findAllByRole("menuitem");
  // The one that destroys comes last, whatever order it was given in.
  expect(items.map((i) => i.textContent)).toEqual(["Rename", "Delete"]);
  fireEvent.click(items[0]!);
  expect(rename).toHaveBeenCalledOnce();
  expect(remove).not.toHaveBeenCalled();
  rerender(<RowActions name="deploy-bot" actions={[]} />);
  expect(screen.queryByRole("button")).toBeNull();
});

test("Combobox narrows its list to what is typed and says when nothing matches", async () => {
  const onValueChange = vi.fn();
  render(
    <Combobox items={["production", "staging"]} onValueChange={onValueChange}>
      <ComboboxInput aria-label="Environment" />
      <ComboboxContent>
        <ComboboxEmpty>No environment</ComboboxEmpty>
        <ComboboxList>
          {(e: string) => (
            <ComboboxItem key={e} value={e}>
              {e}
            </ComboboxItem>
          )}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>,
  );
  const input = screen.getByRole("combobox", { name: "Environment" });
  const type = (value: string) =>
    act(async () => void fireEvent.input(input, { target: { value }, inputType: "insertText" }));
  input.focus();
  await type("zzz");
  expect(await screen.findByText("No environment")).toBeTruthy();
  await type("stag");
  await waitFor(() => expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["staging"]));
  await act(async () => void fireEvent.click(screen.getByRole("option")));
  expect(onValueChange.mock.calls[0]![0]).toBe("staging");
});

test("FieldError shows one message as text, several as a list without repeats, and none as nothing", () => {
  const { container, rerender } = render(<FieldError errors={[{ message: "Too short" }, { message: "Too short" }]} />);
  expect(container.querySelector("li")).toBeNull();
  expect(screen.getByRole("alert").textContent).toBe("Too short");
  rerender(<FieldError errors={[{ message: "Too short" }, { message: "No digit" }]} />);
  expect([...container.querySelectorAll("li")].map((l) => l.textContent)).toEqual(["Too short", "No digit"]);
  rerender(<FieldError errors={[]} />);
  expect(container.firstChild).toBeNull();
});

test("the chart's tooltip and legend use the names from its config", () => {
  // jsdom lays nothing out; with nothing to measure by, the chart keeps its starting size.
  vi.stubGlobal("ResizeObserver", undefined);
  const config = { calls: { label: "Agent calls", color: "red" }, denied: { label: "Denied", color: "blue" } };
  const payload = [
    { dataKey: "calls", name: "calls", value: 1234, color: "red", payload: {} },
    { dataKey: "denied", name: "denied", value: 0, color: "blue", payload: {} },
    { dataKey: "hidden", name: "hidden", value: 1, type: "none", payload: {} },
  ] as never;
  const { container, rerender } = render(
    <ChartContainer config={config}>
      <ChartTooltipContent active payload={payload} label="Monday" />
    </ChartContainer>,
  );
  expect(container.querySelector("style")!.textContent).toContain("--color-calls: red;");
  const text = () => container.querySelector('[data-slot="chart"]')!.textContent;
  for (const part of ["Monday", "Agent calls1,234", "Denied0"]) expect(text()).toContain(part);
  expect(text()).not.toContain("hidden");
  rerender(
    <ChartContainer config={config}>
      <ChartLegendContent payload={payload} />
    </ChartContainer>,
  );
  expect(text()).toContain("Agent callsDenied");
});

test("an agent's logo and name come from what its client calls itself", () => {
  expect(agentLogoFor(null, "my script", "Claude Code (plugin:acme:tools)")).toBe("claude");
  expect(agentLogoFor("VS Code")).toBe("copilot");
  expect(agentLogoFor("my script", undefined)).toBeNull();
  expect(agentLabel("Claude Code (plugin:acme:tools)")).toEqual({ name: "Claude Code", via: "acme plugin" });
  expect(agentLabel("Cursor (work)")).toEqual({ name: "Cursor", via: "work" });
  expect(agentLabel("deploy-bot")).toEqual({ name: "deploy-bot", via: null });
});

test("ActionBar is there only while something is selected, in the app's own words", () => {
  const onClear = vi.fn();
  const bar = (count: number) => (
    <LabelsProvider labels={{ actionsFor: (what) => `Pour ${what}` }}>
      <ActionBar count={count} noun="agents" onClear={onClear} />
    </LabelsProvider>
  );
  const { rerender } = render(bar(2));
  expect(screen.getByRole("toolbar", { name: "Pour agents" }).textContent).toContain("2 selected");
  press("Clear");
  expect(onClear).toHaveBeenCalledOnce();
  rerender(bar(0));
  expect(screen.queryByRole("toolbar")).toBeNull();
});

test("a code block's Copy says so for two seconds", async () => {
  vi.useFakeTimers();
  const writeText = vi.fn(async () => {});
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<CodeBlockCopyButton value="smith run" />);
  await act(async () => press("Copy"));
  expect(writeText).toHaveBeenCalledWith("smith run");
  expect(button("Copied")).toBeTruthy();
  act(() => void vi.advanceTimersByTime(2000));
  expect(button("Copy")).toBeTruthy();
});

const Nav = () => (
  <SidebarProvider>
    <Sidebar collapsible="icon">
      <SidebarMenu>
        <SidebarMenuItem>
          <SidebarMenuFlyout>
            <SidebarMenuFlyoutTrigger>
              <SidebarMenuButton>Access</SidebarMenuButton>
            </SidebarMenuFlyoutTrigger>
            <SidebarMenuFlyoutContent title="Access">
              <ul>
                <SidebarMenuFlyoutItem>
                  <SidebarMenuFlyoutButton href="#grants">Grants</SidebarMenuFlyoutButton>
                </SidebarMenuFlyoutItem>
              </ul>
            </SidebarMenuFlyoutContent>
          </SidebarMenuFlyout>
        </SidebarMenuItem>
      </SidebarMenu>
    </Sidebar>
    <SidebarTrigger />
  </SidebarProvider>
);

test("the sidebar folds by its button and its shortcut, and only then shows an item's pages beside it", () => {
  vi.useFakeTimers();
  render(<Nav />);
  const item = button("Access");
  fireEvent.focus(item);
  expect(screen.queryByRole("group", { name: "Access" })).toBeNull();
  press("Hide sidebar");
  expect(button("Show sidebar").getAttribute("aria-expanded")).toBe("false");
  expect(document.cookie).toContain("sidebar_state=false");
  fireEvent.pointerEnter(item, { pointerType: "mouse" });
  const link = within(screen.getByRole("group", { name: "Access" })).getByRole("link", { name: "Grants" });
  fireEvent.keyDown(item, { key: "ArrowRight" });
  expect(document.activeElement).toBe(link);
  // The pointer has a moment to cross the gap to the panel before it closes.
  fireEvent.pointerLeave(item);
  act(() => void vi.advanceTimersByTime(100));
  expect(screen.queryByRole("group", { name: "Access" })).not.toBeNull();
  act(() => void vi.advanceTimersByTime(100));
  expect(screen.queryByRole("group", { name: "Access" })).toBeNull();
  fireEvent.keyDown(window, { key: "b", ctrlKey: true });
  expect(button("Hide sidebar")).toBeTruthy();
});

test("on a phone the sidebar opens as a sheet over the page", () => {
  vi.stubGlobal("innerWidth", 400);
  render(<Nav />);
  expect(screen.queryByRole("dialog")).toBeNull();
  press("Show sidebar");
  expect(within(screen.getByRole("dialog", { name: "Sidebar" })).getByText("Access")).toBeTruthy();
});

test("a Tour walks its steps and tells a finish from a close", async () => {
  const onClose = vi.fn();
  const steps = [
    { target: "#one", title: "Secrets", body: "Kept here." },
    { target: "#two", title: "Agents", body: "Connected here." },
  ];
  const page = (open: boolean) => (
    <>
      <p id="one">1</p>
      <p id="two">2</p>
      <Tour open={open} steps={steps} onClose={onClose} />
    </>
  );
  const { rerender } = render(page(true));
  expect(await screen.findByText("Secrets")).toBeTruthy();
  expect(screen.getByText("01 / 02")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Back" })).toBeNull();
  press("Next");
  expect(await screen.findByText("Agents")).toBeTruthy();
  press("Done");
  await waitFor(() => expect(onClose).toHaveBeenLastCalledWith(true));
  rerender(page(false));
  onClose.mockClear();
  rerender(page(true));
  fireEvent.click(await screen.findByRole("button", { name: "Close the tour" }));
  await waitFor(() => expect(onClose).toHaveBeenLastCalledWith(false));
});
