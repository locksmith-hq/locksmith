// The lab: every candidate renders with no accessibility violation, and the logic a kept one would bring along holds.
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import axe from "axe-core";
import { afterEach, expect, test, vi } from "vitest";
import { TooltipProvider } from "@locksmith-hq/ui/tooltip";
import { LAB, report } from ".";
import { ago } from "./audit";
import { SaveBar, UndoBar, WeekHours, cidr, hourRanges, pairsFrom } from "./forms";
import { covers, minutesOf } from "./gateway";
import { keyName } from "./secrets";
import { AttentionQueue } from "./shell";
import { BulkProgress, PagerBar, QueryBar } from "./tables";

const ALL = LAB.flatMap(([, items]) => items);
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

test("there are 50 candidates, each with its own id", () => {
  expect(ALL).toHaveLength(50);
  expect(new Set(ALL.map((c) => c.id)).size).toBe(50);
});

const RULES = { "color-contrast": { enabled: false }, region: { enabled: false } };
test.each(ALL.map((c) => [c.id, c] as const))("%s renders with no accessibility violations", async (_, c) => {
  const { container } = render(<TooltipProvider>{c.demo()}</TooltipProvider>);
  const { violations } = await axe.run(container, { rules: RULES });
  expect(violations.map((v) => `${v.id}: ${v.nodes[0]?.html.slice(0, 160)}`)).toEqual([]);
});

// A demo is there to be tried: every control is pressed, typed in and moved with the arrow keys, and none may break it.
test.each(ALL.map((c) => [c.id, c] as const))(
  "%s survives being used",
  async (_, c) => {
    const { container } = render(<TooltipProvider>{c.demo()}</TooltipProvider>);
    const all = (q: string) => [...document.querySelectorAll<HTMLElement>(q)].slice(0, 60);
    for (const el of all("button, [role=slider], [role=combobox], input[type=radio], nav a")) {
      if (!el.isConnected) continue;
      await act(async () => {
        el.focus();
        for (const key of ["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp"]) fireEvent.keyDown(el, { key });
        fireEvent.click(el);
      });
    }
    for (const el of all("input:not([type=radio]):not([type=checkbox]):not([type=range]), textarea"))
      for (const value of ["", "10.0.0.0/8", "{{A", "3d"])
        if (el.isConnected) await act(async () => void fireEvent.change(el, { target: { value } }));
    expect(container.querySelector("[data-slot]")).not.toBeNull();
  },
  15_000,
);

test("the report lists picks by verdict, then the notes", () => {
  const text = report({ "query-bar": { verdict: "keep", note: "on Activity first" }, "copy-as": { verdict: "drop" } });
  expect(text).toContain("Keep (1): query-bar");
  expect(text).toContain("Drop (1): copy-as");
  expect(text).toContain("Undecided (48)");
  expect(text).toContain("- query-bar: on Activity first");
});

test("names, times, hours, ranges and pasted pairs are read correctly", () => {
  expect(keyName("Stripe secret-key")).toBe("STRIPE_SECRET_KEY");
  expect(keyName("openaiApiKey")).toBe("OPENAI_API_KEY");
  expect(ago(0, 30_000)).toBe("just now");
  expect(ago(0, 180_000)).toBe("3m ago");
  expect(ago(7_200_000, 0)).toBe("in 2h");
  expect(hourRanges([true, true, false, true])).toBe("00:00 to 02:00, 03:00 to 04:00");
  expect(hourRanges([])).toBe("never");
  expect(cidr("203.0.113.42/24")).toEqual({ from: 203 * 2 ** 24 + 113 * 256, size: 256 });
  expect(cidr("0.0.0.0/0")?.size).toBe(2 ** 32);
  expect(cidr("10.0.0.1")?.size).toBe(1);
  for (const bad of ["", "10.0.0", "10.0.0.256", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/8/8", "010.0.0.1"])
    expect(cidr(bad)).toBeNull();
  expect(pairsFrom("Accept: text/html\n# note\n\nA=b=c\nword")).toEqual([
    { key: "Accept", value: "text/html" },
    { key: "A", value: "b=c" },
  ]);
  expect(typeof covers).toBe("function");
  expect(typeof minutesOf).toBe("function");
});

test("the query bar adds a filter from the keyboard and backspace opens it again", () => {
  const onChange = vi.fn();
  render(<QueryBar fields={{ agent: ["claude-laptop", "ci-deploy"] }} onChange={onChange} />);
  const box = screen.getByRole<HTMLInputElement>("combobox");
  fireEvent.focus(box);
  fireEvent.change(box, { target: { value: "agent:c" } });
  fireEvent.keyDown(box, { key: "ArrowDown" });
  fireEvent.keyDown(box, { key: "Enter" });
  expect(onChange).toHaveBeenLastCalledWith(["agent:claude-laptop"], "");
  fireEvent.keyDown(box, { key: "Backspace" });
  expect(box.value).toBe("agent:claude-laptop");
  expect(onChange).toHaveBeenLastCalledWith([], "agent:claude-laptop");
});

test("undo waits while it is pointed at, then ends once", () => {
  vi.useFakeTimers();
  const onEnd = vi.fn();
  const { container } = render(<UndoBar done="Revoked" seconds={2} onUndo={() => {}} onEnd={onEnd} />);
  const bar = container.firstElementChild!;
  const pass = (n: number) => {
    for (let i = 0; i < n; i++) act(() => void vi.advanceTimersByTime(1000));
  };
  fireEvent.mouseEnter(bar);
  pass(5);
  expect(onEnd).not.toHaveBeenCalled();
  fireEvent.mouseLeave(bar);
  pass(4);
  expect(onEnd).toHaveBeenCalledTimes(1);
});

test("a bulk action keeps going past a failure and retries only that one", async () => {
  const run = vi.fn((item: string) =>
    item === "B" && run.mock.calls.length < 4 ? Promise.reject(new Error("No answer")) : Promise.resolve(),
  );
  render(<BulkProgress doing="Rotating" done="rotated" items={["A", "B", "C"]} run={run} />);
  await act(async () => void fireEvent.click(screen.getByRole("button", { name: "Rotate 3" })));
  expect(screen.getByRole("status").textContent).toBe("2 rotated, 1 failed");
  expect(screen.getByText("No answer")).toBeTruthy();
  await act(async () => void fireEvent.click(screen.getByRole("button", { name: "Retry 1" })));
  expect(run.mock.calls.map(([i]) => i)).toEqual(["A", "B", "C", "B"]);
  expect(screen.getByRole("status").textContent).toBe("All 3 rotated");
});

test("the pager stops at both ends", () => {
  render(<PagerBar total={21} noun="secrets" />);
  const next = screen.getByRole("button", { name: "Next page" });
  expect(screen.getByRole("button", { name: "Previous page" })).toHaveProperty("disabled", true);
  fireEvent.click(next);
  fireEvent.click(next);
  expect(screen.getByRole("status").textContent).toBe("21 to 21 of 21 secrets");
  expect(next).toHaveProperty("disabled", true);
});

test("an approval stays in the queue until it is settled, and putting it off is not an all-clear", () => {
  const item = { id: "a", kind: "approval", title: "Wants production", detail: "", action: "Review" } as const;
  const onAct = vi.fn();
  const { rerender } = render(<AttentionQueue items={[item]} onAct={onAct} />);
  fireEvent.click(screen.getByRole("button", { name: /Review/ }));
  expect(onAct).toHaveBeenCalledWith("a");
  expect(screen.getByText("Wants production")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /Later/ }));
  expect(screen.queryByText(/within their rules/)).toBeNull();
  expect(screen.getByRole("button", { name: "Show 1 for later" })).toBeTruthy();
  rerender(<AttentionQueue items={[]} />);
  expect(screen.getByText(/within their rules/)).toBeTruthy();
});

test("a failed save says so until the changes are discarded", async () => {
  const props = { onSave: () => Promise.reject(new Error("offline")), onDiscard: () => {} };
  const { rerender } = render(<SaveBar changed={["Retention"]} {...props} />);
  await act(async () => void fireEvent.click(screen.getByRole("button", { name: "Save changes" })));
  expect(screen.getByRole("status").textContent).toContain("Not saved");
  fireEvent.click(screen.getByRole("button", { name: "Discard" }));
  rerender(<SaveBar changed={[]} {...props} />);
  expect(screen.getByRole("status").textContent).toBe("All changes saved");
});

test("hours: a mouse press paints, a touch that scrolls does not, a tap sets one", () => {
  const none = Array.from({ length: 7 }, () => Array<boolean>(24).fill(false));
  render(<WeekHours zone="UTC" defaultHours={none} />);
  const cell = screen.getByRole("button", { name: "Mon 03:00" });
  fireEvent.pointerDown(cell, { pointerType: "touch", button: 0 });
  fireEvent.pointerCancel(window);
  expect(cell.getAttribute("aria-pressed")).toBe("false");
  fireEvent.pointerDown(cell, { pointerType: "touch", button: 0 });
  fireEvent.click(cell, { detail: 1 });
  expect(cell.getAttribute("aria-pressed")).toBe("true");
  fireEvent.pointerDown(cell, { pointerType: "mouse", button: 0 });
  fireEvent.click(cell, { detail: 1 });
  expect(cell.getAttribute("aria-pressed")).toBe("false");
});
