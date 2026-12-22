import { render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { loadAll, whenShown } from "./lazy";

afterEach(() => vi.unstubAllGlobals());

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

test("a part whose code is gone says so in its own place, never reloads by itself, and asks again next time", async () => {
  const reload = vi.fn();
  vi.stubGlobal("location", { ...window.location, reload });
  const load = vi
    .fn<() => Promise<() => React.ReactNode>>()
    .mockRejectedValueOnce(new Error("gone"))
    .mockResolvedValue(() => <p>the page</p>);
  const Page = whenShown(load, <p>waiting</p>);
  const first = render(
    <>
      <p>a key shown once</p>
      <Page />
    </>,
  );
  const again = await screen.findByRole("button", { name: "Reload the page" });
  expect(screen.getByText("a key shown once")).toBeInTheDocument();
  expect(reload).not.toHaveBeenCalled();
  again.click();
  expect(reload).toHaveBeenCalledTimes(1);
  first.unmount();
  render(<Page />);
  expect(await screen.findByText("the page")).toBeInTheDocument();
});

test("fetching a part ahead of time says when its code is not there", async () => {
  const Gone = whenShown(async () => Promise.reject(new Error("gone")));
  await expect(Gone.fetch()).rejects.toThrow("gone");
});
