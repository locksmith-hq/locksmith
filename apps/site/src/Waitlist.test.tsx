import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Waitlist, type Joined } from "./Waitlist";

function Harness() {
  const [joined, setJoined] = useState<Joined | null>(null);
  return <Waitlist joined={joined} onJoined={setJoined} />;
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

async function submit(answer: unknown, status = 200) {
  vi.stubEnv("VITE_WAITLIST_URL", "https://list.example/");
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(answer), { status })),
  );
  render(<Harness />);
  fireEvent.change(screen.getByLabelText("Email address"), { target: { value: "emily@example.com" } });
  fireEvent.click(screen.getByRole("button", { name: /join the waiting list/i }));
}

it("asks to check the inbox when a confirmation email is on its way", async () => {
  await submit({ ok: true, confirm: true });
  expect(await screen.findByText("Check your inbox.")).toBeVisible();
  expect(screen.getByText(/We sent a confirmation link to emily@example.com/)).toBeVisible();
});

it("says the email is on the list when no confirmation is sent", async () => {
  await submit({ ok: true, confirm: false });
  expect(await screen.findByText("You are on the waiting list.")).toBeVisible();
});

it("shows what went wrong and keeps the form", async () => {
  await submit({ error: "busy" }, 429);
  expect(await screen.findByRole("status")).toHaveTextContent("Too many tries");
  expect(screen.getByLabelText("Email address")).toBeVisible();
});
