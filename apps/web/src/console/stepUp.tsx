// A change that wants a code entered in the last few minutes (making someone an admin or owner, say): the API answers
// step-up-required, the user enters a code from their email or authenticator app in a dialog, and the change is made again.
import { useSyncExternalStore } from "react";
import { type CodeApi, EmailCodeDialog, problemType, STEP_UP } from "./EmailCode";

let settle: ((entered: boolean) => void) | null = null;
let asking: Promise<boolean> | null = null;
const listeners = new Set<() => void>();
const changed = () => listeners.forEach((l) => l());

/** Opens the dialog, or joins the one already open; answers whether the user entered a code. */
function askForCode(): Promise<boolean> {
  asking ??= new Promise<boolean>((resolve) => {
    settle = (entered) => {
      settle = null;
      asking = null;
      changed();
      resolve(entered);
    };
    changed();
  });
  return asking;
}

/** Makes `change`; when the API wants a fresh code first, asks the user for one and makes it once more. */
export async function withFreshCode<T>(change: () => Promise<T>): Promise<T> {
  try {
    return await change();
  } catch (e) {
    // With no dialog on the page nobody could answer, so the refusal goes to the caller.
    if (problemType(e) !== STEP_UP || listeners.size === 0) throw e;
  }
  if (!(await askForCode()))
    throw new Error("This change needs a two-factor authentication (2FA) code, and none was entered.");
  return change();
}

/** The dialog [`withFreshCode`] opens. On the page once, in the console's shell. */
export function StepUpDialog({ api }: { api: CodeApi }) {
  const open = useSyncExternalStore(
    (l) => (listeners.add(l), () => void listeners.delete(l)),
    () => settle !== null,
  );
  return <EmailCodeDialog api={api} open={open} done={() => settle?.(true)} cancel={() => settle?.(false)} />;
}
