// Times as the user's system writes them. Making a format takes far longer than using it, and a page has hundreds.
const CLOCK = { hour: "numeric", minute: "2-digit", second: "2-digit" } as const;
const DAY = { weekday: "short", day: "numeric", month: "short" } as const;
const SHORT = { hour: "numeric", minute: "2-digit" } as const;
let made:
  | { zone: number; clock: Intl.DateTimeFormat; short: Intl.DateTimeFormat; day: Intl.DateTimeFormat }
  | undefined;

function formats(at: Date) {
  // A laptop travels while the app is open.
  const zone = at.getTimezoneOffset();
  if (made?.zone !== zone)
    made = {
      zone,
      clock: new Intl.DateTimeFormat([], CLOCK),
      short: new Intl.DateTimeFormat([], SHORT),
      day: new Intl.DateTimeFormat([], DAY),
    };
  return made;
}

/** "10:35:12 AM", of milliseconds since 1970. */
export const clock = (ms: number) => formats(new Date(ms)).clock.format(ms);
/** "10:35 AM", where there is little room. */
export const shortClock = (ms: number) => formats(new Date(ms)).short.format(ms);
/** "Sat, Dec 26". */
export const date = (ms: number) => formats(new Date(ms)).day.format(ms);
