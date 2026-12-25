import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Console } from "./Console";

/**
 * Waits until the open page is drawn. A page's code loads when it is first opened, which takes seconds on a busy
 * machine, longer than a query waits.
 */
const drawn = () =>
  waitFor(
    () => {
      if (!document.querySelector("main")) throw new Error("The console is not drawn yet");
      if (document.querySelector("main .page-skeleton")) throw new Error("The page is still loading");
    },
    { timeout: 10_000 },
  );

/**
 * The whole console on its sample workspace, for tests that use it as a person does: open an address, click, type and
 * read what the page then says. Sample changes stay for the rest of the test file, so tests in one file each act on
 * their own secret, project, user or agent.
 */
export async function openConsole(at: string) {
  location.hash = at;
  const view = render(<Console />);
  // An open dialog hides the page from assistive technology, so the element itself is what to wait for.
  await drawn();
  return { ...view, user: userEvent.setup({ pointerEventsCheck: 0 }) };
}

type User = ReturnType<typeof userEvent.setup>;

/** The open page, without the sidebar and the top bar. */
export const page = () => within(screen.getByRole("main"));

/** Goes to another address, as a click on a link does. */
export async function goTo(hash: string) {
  await act(async () => {
    location.hash = hash;
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
  await drawn();
}

/** The table row that holds `text`. */
export const rowOf = (text: string | RegExp) => {
  const row = page()
    .getAllByRole("row")
    .find((r) => (typeof text === "string" ? r.textContent!.includes(text) : text.test(r.textContent!)));
  if (!row) throw new Error(`No row has ${text}`);
  return row;
};

/** Picks an action from the menu of a row or a list item. */
export async function pickAction(user: User, menu: HTMLElement, action: string | RegExp) {
  await user.click(menu);
  await user.click(await screen.findByRole("menuitem", { name: action }));
}
