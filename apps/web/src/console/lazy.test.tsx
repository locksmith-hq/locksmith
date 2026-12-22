import { render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { loadAll, whenShown } from "./lazy";

afterEach(() => sessionStorage.clear());

test("a part loads when it is shown, behind its fallback, and renders at once the next time", async () => {
  const load = vi.fn(async () => () => <p>the page</p>);
  const Page = whenShown(load, <p>waiting</p>);
  expect(load).not.toHaveBeenCalled();
  const first = render(<Page />);
  expect(screen.getByText("waiting")).toBeInTheDocument();
  expect(await screen.findByText("the page")).toBeInTheDocument();
  first.unmount();
  render(<Page />);
  expect(screen.getByText("the page")).toBeInTheDocument();
});

test("a part keeps its state when its code arrives by another way meanwhile", async () => {
  const Page = whenShown(async () => {
    return function Counted() {
      const [id] = useState(() => Math.random());
      return <p data-testid="id">{id}</p>;
    };
  });
  const { rerender } = render(<Page />);
  const id = (await screen.findByTestId("id")).textContent;
  await loadAll();
  rerender(<Page />);
  expect(screen.getByTestId("id").textContent).toBe(id);
});

test("code a new release removed reloads the tab once, and only once", async () => {
  const reload = vi.fn();
  vi.stubGlobal("location", { ...window.location, reload });
  const Gone = whenShown(async () => Promise.reject(new Error("gone")), <p>waiting</p>);
  render(<Gone />);
  await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  expect(screen.getByText("waiting")).toBeInTheDocument();
  vi.unstubAllGlobals();
});
