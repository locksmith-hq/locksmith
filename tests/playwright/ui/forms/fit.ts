// Opens a form modal of the console on sample data and measures every step of it. The specs beside this file list the
// forms; the paid pages have a list of their own in their repository, which runs with this file too.
import { expect, test, type Locator, type Page } from "@playwright/test";

export interface Form {
  /** The file under apps/web/src/console that draws it. */
  file: string;
  name: string;
  at: string;
  /** From the page to the open form: the names of the buttons and menu items to press, in order. */
  open: (string | RegExp)[];
  /** Choices that show more fields. Every step is measured again after each `measure()`. */
  fill?: (form: Locator, page: Page, measure: () => Promise<void>) => Promise<void>;
}

export const button = (l: Locator, name: string | RegExp) => l.getByRole("button", { name, exact: true });

export async function show(page: Page, at: string) {
  // The setup guide covers part of the page.
  await page.addInitScript(() => localStorage.setItem("locksmith.console.onboarding", '{"Acme":"off"}'));
  await page.goto(`/${at}`);
  await page.locator("main").first().waitFor();
}

/** Every step of the open form that is taller than its room, as "Limits: 812px of fields in 475px". */
const tooLong = (page: Page) =>
  page.evaluate(async () => {
    // A step not shown yet has not asked for its fonts, and the fallback ones are wider: a cold browser measured those.
    await Promise.all([...document.fonts].map((f) => f.load()));
    const body = [...document.querySelectorAll<HTMLElement>("[data-slot=modal-body]")].at(-1);
    // A form on the kit's plain dialog, with no body that scrolls: the dialog itself must fit the window.
    if (!body) {
      const dialog = [...document.querySelectorAll<HTMLElement>("[role=dialog]")].at(-1)!;
      return dialog.scrollHeight > window.innerHeight ? [`the dialog: ${dialog.scrollHeight}px`] : [];
    }
    const names = [...(body.closest("[role=dialog]")?.querySelectorAll("[data-slot=stepper] li") ?? [])];
    const steps = [...body.querySelectorAll<HTMLElement>("[data-form-step]")];
    const measure = (name: string) =>
      body.scrollHeight > body.clientHeight + 1 ? [`${name}: ${body.scrollHeight}px in ${body.clientHeight}px`] : [];
    if (steps.length < 2) return measure("the form");
    // Each step in turn, whether or not the ones before it are filled in; then back to the one that was open.
    const open = steps.findIndex((s) => !s.hidden);
    const long = steps.flatMap((_, i) => {
      steps.forEach((s, j) => (s.hidden = i !== j));
      return measure(names[i]?.textContent ?? `step ${i + 1}`);
    });
    steps.forEach((s, j) => (s.hidden = j !== open));
    return long;
  });

export const fits = async (page: Page, what: string) =>
  expect
    .soft(await tooLong(page), `${what}: split the fields into steps (FormSteps), or into more of them`)
    .toEqual([]);

/** One test per form: it opens, and every step fits, also after each choice that shows more fields. */
export function eachFits(forms: Form[]) {
  for (const f of forms)
    test(`${f.name} fits`, async ({ page }) => {
      await show(page, f.at);
      for (const name of f.open)
        await page
          .getByRole("button", { name, exact: true })
          .or(page.getByRole("menuitem", { name, exact: true }))
          .or(page.getByRole("combobox", { name, exact: true }))
          .or(page.getByRole("option", { name, exact: true }))
          .first()
          .click();
      const form = page.getByRole("dialog").last();
      await expect(form.locator("input, textarea, [role=combobox], [role=radio]").first()).toBeAttached();
      await fits(page, f.name);
      await f.fill?.(form, page, () => fits(page, f.name));
    });
}
