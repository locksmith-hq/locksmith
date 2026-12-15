import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { Diagnostics } from "./Diagnostics";

// Without a server the page shows sample events and filters them in the browser.
it("lists log events, opens one in a side panel and exports from a centred modal", async () => {
  const user = userEvent.setup();
  const say = vi.fn();
  render(<Diagnostics say={say} />);
  const table = await screen.findByRole("table", { name: "Log events" });
  expect(within(table).getAllByRole("row")).toHaveLength(9);
  expect(within(table).getByText("secret read failed")).toBeTruthy();
  // Times carry the exact moment for a hover, shown in the browser's zone.
  expect(table.querySelector("time")?.getAttribute("title")).toMatch(/\(\d{4}-\d\d-\d\dT/);
  // An event from an earlier day shows its date beside the time; today's show the time alone.
  const older = within(table).getByText("configuration loaded").closest("tr")!;
  expect(older.querySelector("time")?.textContent).toMatch(/[A-Za-z]{3} \d/);

  // The search narrows the list.
  await user.type(screen.getByRole("searchbox", { name: "Search logs" }), "mail");
  await waitFor(() => expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(2));
  expect(screen.getByText("email not delivered")).toBeTruthy();

  // A row opens the side panel, which shows data only.
  await user.click(screen.getByRole("button", { name: "email not delivered" }));
  const panel = await screen.findByRole("dialog");
  expect(within(panel).getByText("smtp.reply")).toBeTruthy();
  expect(within(panel).getByText("451 try again later")).toBeTruthy();
  expect(within(panel).queryByRole("textbox")).toBeNull();
  // The panel shows the moment in the viewer's zone only, never a raw UTC timestamp.
  expect(panel.textContent).not.toMatch(/\d{4}-\d\d-\d\dT\d/);
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

  // Export opens a form in a modal: a format and a range.
  await user.click(screen.getByRole("button", { name: "Export logs" }));
  const modal = await screen.findByRole("dialog", { name: "Export logs" });
  expect(within(modal).getByRole("radio", { name: /OpenTelemetry JSON/ })).toBeTruthy();
  expect(within(modal).getByText(/match the page's level and search filters/)).toBeTruthy();
  await user.click(within(modal).getByRole("radio", { name: /CSV/ }));
  await user.click(within(modal).getByRole("button", { name: "Export" }));
  expect(say).toHaveBeenCalledWith("Sample data: there are no server logs to export");
});

it("says so when nothing matches", async () => {
  const user = userEvent.setup();
  render(<Diagnostics say={() => {}} />);
  await screen.findByRole("table", { name: "Log events" });
  await user.type(screen.getByRole("searchbox", { name: "Search logs" }), "nothing like this");
  expect(await screen.findByText("No log events match")).toBeTruthy();
});
