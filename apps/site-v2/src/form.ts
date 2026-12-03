// The waiting list forms. There are two on the page and they act as one: joining through either confirms both.
import { join, MESSAGES } from "./waitlist";

const JOINED = "You are on the waiting list. We will email you when Locksmith is ready to try.";

export function forms(all: NodeListOf<HTMLFormElement>) {
  const joined = () =>
    all.forEach((form) => {
      const done = document.createElement("p");
      done.className = "join__done";
      done.setAttribute("role", "status");
      done.textContent = JOINED;
      form.replaceWith(done);
    });

  all.forEach((form) => {
    const email = form.querySelector<HTMLInputElement>('input[name="email"]');
    const trap = form.querySelector<HTMLInputElement>('input[name="company"]');
    const button = form.querySelector<HTMLButtonElement>("button[type=submit]");
    const note = form.querySelector<HTMLElement>("[data-join-note]");
    if (!email || !button || !note) return;
    const label = button.textContent ?? "";
    const hint = note.textContent ?? "";
    note.id = `${email.id}-note`;
    email.setAttribute("aria-describedby", note.id);

    email.addEventListener("input", () => {
      if (!email.hasAttribute("aria-invalid")) return;
      email.removeAttribute("aria-invalid");
      delete note.dataset.tone;
      note.textContent = hint;
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (button.disabled) return;
      button.disabled = true;
      button.textContent = "Joining the list";
      const result = await join(email.value, trap?.value ?? "");
      button.disabled = false;
      button.textContent = label;
      if (result === "joined") {
        joined();
        // The door opens for whoever joined.
        document.querySelector("[data-close-mark] .ls-vault-mark")?.setAttribute("data-open", "true");
        window.dispatchEvent(new CustomEvent("ls:joined"));
        return;
      }
      note.dataset.tone = "error";
      note.textContent = MESSAGES[result];
      if (result === "invalid") {
        email.setAttribute("aria-invalid", "true");
        email.focus();
      }
    });
  });
}
