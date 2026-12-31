// Behaviour the demos alone do not prove: the states a component moves through after a click.
import { createRef } from "react";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { Badge } from "@locksmith-hq/ui/badge";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { RelayPath } from "@locksmith-hq/ui/relay-path";
import { StepList, StepListItem } from "@locksmith-hq/ui/step-list";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Timeline } from "@locksmith-hq/ui/timeline";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("CopyButton says it failed when the clipboard refuses, and shows no tick", async () => {
  vi.stubGlobal("navigator", { clipboard: { writeText: () => Promise.reject(new Error("blocked")) } });
  const { getByRole } = render(<CopyButton value="sk_live" label="key" />);
  const button = getByRole("button", { name: "Copy key" });
  await act(async () => fireEvent.click(button));
  expect(button.hasAttribute("data-fail")).toBe(true);
  expect(button.classList.contains("ls-done")).toBe(false);
  expect(getByRole("status").textContent).not.toBe("");
});

test("a busy Badge turns a ring beside its label, which alone is read out", () => {
  const { getByText, queryByRole, rerender } = render(<Badge busy>Running</Badge>);
  const badge = getByText("Running");
  expect(badge.querySelector("[data-slot=spinner]")?.getAttribute("aria-hidden")).toBe("true");
  expect(queryByRole("status")).toBeNull();
  rerender(<Badge>Running</Badge>);
  expect(badge.querySelector("[data-slot=spinner]")).toBeNull();
});

test("an indeterminate Checkbox draws a minus instead of a tick", () => {
  const { getByRole } = render(<Checkbox checked="indeterminate" aria-label="All" />);
  const box = getByRole("checkbox");
  expect(box.getAttribute("aria-checked")).toBe("mixed");
  expect(box.querySelector(".lucide-minus")).not.toBeNull();
});

test("StepListItem takes the heading level it is given", () => {
  const { getByRole } = render(
    <StepList>
      <StepListItem title="Sign in" level={2} />
    </StepList>,
  );
  expect(getByRole("heading", { level: 2, name: "Sign in" })).toBeTruthy();
});

test("RelayPath's Pause button stops the loop and Play starts it, even with focus on the button", () => {
  const { getByRole } = render(<RelayPath />);
  const pause = getByRole("button", { name: "Pause" });
  pause.focus();
  fireEvent.click(pause);
  const play = getByRole("button", { name: "Play" });
  fireEvent.click(play);
  expect(getByRole("button", { name: "Pause" })).toBe(play);
});

test("ClampedText offers Show more only when the text is cut, and opens in place", () => {
  // jsdom lays nothing out, so say what a browser would measure: a tall text in a three-line box.
  vi.spyOn(HTMLElement.prototype, "scrollHeight", "get").mockReturnValue(200);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(60);
  const { getByRole } = render(<ClampedText>A very long description</ClampedText>);
  const more = getByRole("button", { name: "Show more" });
  expect(more.getAttribute("aria-expanded")).toBe("false");
  const text = document.getElementById(more.getAttribute("aria-controls")!)!;
  expect(text.hasAttribute("data-clamped")).toBe(true);
  fireEvent.click(more);
  expect(getByRole("button", { name: "Show less" }).getAttribute("aria-expanded")).toBe("true");
  expect(text.hasAttribute("data-clamped")).toBe(false);
});

test("ClampedText shows no button when the text fits", () => {
  const { queryByRole } = render(<ClampedText>Short</ClampedText>);
  expect(queryByRole("button")).toBeNull();
});

test("a Timeline says Newest first above its entries only when it is asked to", () => {
  const items = [{ title: "Key rotated" }];
  const { getByRole, queryByText, rerender } = render(<Timeline items={items} />);
  expect(queryByText("Newest first")).toBeNull();
  rerender(<Timeline items={items} newestFirst />);
  const order = queryByText("Newest first");
  expect(order?.nextElementSibling).toBe(getByRole("list"));
  expect(order?.querySelector(".lucide-arrow-up")).not.toBeNull();
});

describe("what is added on top of a Timeline with newestFirst", () => {
  const log = (...keys: string[]) => (
    <Timeline newestFirst items={keys.map((key) => ({ key, title: `Entry ${key}` }))} />
  );
  const entry = (key: string) => screen.getByText(`Entry ${key}`).closest("li")!;
  beforeEach(() => {
    vi.spyOn(HTMLElement.prototype, "offsetHeight", "get").mockReturnValue(40);
  });

  test("slides in from behind what is above it, and the others stay as they are", async () => {
    const { rerender } = render(log("b", "a"));
    expect(entry("b").hasAttribute("style")).toBe(false);
    rerender(log("d", "c", "b", "a"));
    // Before anything is painted, so nothing below it jumps.
    for (const key of ["d", "c"]) expect(entry(key).style.marginTop).toBe("-40px");
    expect(entry("b").hasAttribute("style")).toBe(false);
    await waitFor(() => expect(entry("d").style.marginTop).toBe(""));
    expect(entry("d").style.opacity).toBe("");
  });

  test("older entries, another list and a scrolled one do not move", () => {
    const { rerender } = render(log("b", "a"));
    const stays = (key: string) => expect(entry(key).style.marginTop).toBe("");
    rerender(log("b", "a", "z"));
    stays("z");
    rerender(log("y", "x"));
    stays("y");
    rerender(log("1", "2", "3", "4", "5", "6", "y", "x"));
    stays("1");
    vi.stubGlobal("scrollY", 300);
    rerender(log("0", "1", "2", "3", "4", "5", "6", "y", "x"));
    stays("0");
  });

  test("a plan does not move, and the caller's ref is the list", () => {
    const ref = createRef<HTMLOListElement>();
    const plan = (...keys: string[]) => (
      <Timeline ref={ref} items={keys.map((key) => ({ key, title: `Entry ${key}` }))} />
    );
    const { rerender } = render(plan("a"));
    rerender(plan("b", "a"));
    expect(entry("b").style.marginTop).toBe("");
    expect(ref.current?.tagName).toBe("OL");
  });
});

describe("Table resizable", () => {
  const Wide = ({ more = false }) => (
    <Table resizable="test">
      <TableHeader>
        <TableRow>
          <TableHead resizes={false}>Pick</TableHead>
          <TableHead>Name</TableHead>
          <TableHead>Path</TableHead>
          {more && <TableHead>Size</TableHead>}
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow>
          <TableCell>x</TableCell>
        </TableRow>
      </TableBody>
    </Table>
  );
  // There is no layout here: a column is 200 wide until it is told a width, and the table is 440.
  beforeEach(() => {
    localStorage.clear();
    vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (this: HTMLElement) {
      return { width: parseFloat(this.style.width) || (this.textContent === "Pick" ? 40 : 200) } as DOMRect;
    });
    vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(440);
    vi.spyOn(Element.prototype, "setPointerCapture").mockImplementation(() => {});
  });
  const widths = () => screen.getAllByRole("columnheader").map((th) => th.style.width);
  const edge = () => screen.getAllByRole("separator")[0]!;

  test("an edge that is dragged widens its column, the next one gives, and that is there the next time", () => {
    const { unmount } = render(<Wide />);
    expect(widths()).toEqual(["", "", ""]);
    // The checkbox column has no edge, and neither edge is part of a column's name.
    expect(screen.getAllByRole("separator")).toHaveLength(2);
    expect(screen.getByRole("columnheader", { name: "Name" })).toBeTruthy();
    fireEvent.pointerDown(edge(), { button: 0, clientX: 100 });
    fireEvent.pointerMove(edge(), { clientX: 150 });
    expect(widths()).toEqual(["40px", "250px", "150px"]);
    fireEvent(edge(), new Event("lostpointercapture"));
    fireEvent.pointerMove(edge(), { clientX: 190 });
    expect(widths()).toEqual(["40px", "250px", "150px"]);
    unmount();
    render(<Wide />);
    expect(widths()).toEqual(["40px", "250px", "150px"]);
  });

  test("the arrow keys do it too, and a double click brings back the table's own widths", () => {
    const { rerender } = render(<Wide />);
    fireEvent.focus(edge());
    expect(edge().getAttribute("aria-valuenow")).toBe("200");
    expect(edge()).toBe(screen.getByRole("separator", { name: "Resize column Name" }));
    fireEvent.keyDown(edge(), { key: "ArrowLeft" });
    expect(widths()).toEqual(["40px", "184px", "216px"]);
    expect(edge().getAttribute("aria-valuenow")).toBe("184");
    fireEvent.keyDown(edge(), { key: "a" });
    fireEvent.pointerDown(edge(), { button: 2, clientX: 100 });
    fireEvent.pointerMove(edge(), { clientX: 150 });
    expect(widths()).toEqual(["40px", "184px", "216px"]);
    // A column that comes later fits in.
    rerender(<Wide more />);
    expect(
      widths()
        .slice(1)
        .reduce((sum, w) => sum + parseFloat(w), 0),
    ).toBeCloseTo(400);
    fireEvent.doubleClick(edge());
    expect(widths()).toEqual(["", "", "", ""]);
    expect(edge().getAttribute("aria-valuenow")).toBe("200");
    expect(localStorage.length).toBe(0);
  });

  test("what is stored badly is left out", () => {
    localStorage.setItem("ls-columns:test", '{"Name":"wide"}');
    const { unmount } = render(<Wide />);
    expect(widths()).toEqual(["", "", ""]);
    unmount();
    localStorage.setItem("ls-columns:test", "{");
    render(<Wide />);
    expect(widths()).toEqual(["", "", ""]);
  });
});
