// Keycloak's own wording for a refused password ("Invalid password: password is blacklisted.") reads like a log
// line. These are the same refusals in plain words. Anything not listed here is shown as Keycloak wrote it.

const PLAIN: [RegExp, (m: RegExpMatchArray) => string][] = [
  [
    /password is (blacklisted|in a blacklist|on a deny ?list)/i,
    () => "This password is too common. Choose one that is harder to guess.",
  ],
  [/minimum length (\d+)/i, (m) => `Use at least ${m[1]} characters.`],
  [/maximum length (\d+)/i, (m) => `Use at most ${m[1]} characters.`],
  [/at least (\d+) numerical digits?/i, (m) => `Include at least ${m[1]} ${m[1] === "1" ? "digit" : "digits"}.`],
  [/at least (\d+) lower ?case/i, (m) => `Include at least ${m[1]} lowercase ${m[1] === "1" ? "letter" : "letters"}.`],
  [/at least (\d+) upper ?case/i, (m) => `Include at least ${m[1]} uppercase ${m[1] === "1" ? "letter" : "letters"}.`],
  [
    /at least (\d+) special/i,
    (m) => `Include at least ${m[1]} ${m[1] === "1" ? "symbol" : "symbols"}, such as ! or #.`,
  ],
  [/(equal to|contain) the (username|email)/i, () => "Your password can't contain your email address."],
  [/any of (the )?last (\d+) passwords/i, () => "Choose a password you haven't used recently."],
];

/** `text` in plain words when it is one of Keycloak's password refusals; otherwise `text` as it is. */
export function plainMessage(text: string): string;
export function plainMessage(text: string | undefined): string | undefined;
export function plainMessage(text: string | undefined): string | undefined {
  if (!text || !/^\s*invalid password/i.test(text)) return text;
  for (const [pattern, say] of PLAIN) {
    const m = text.match(pattern);
    if (m) return say(m);
  }
  return "This password isn't allowed. Choose a longer one that is harder to guess.";
}
