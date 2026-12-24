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

// The first single sign-on of someone who already has a password account: Keycloak asks for that password once
// (infra/docker/keycloak-start.sh, keep_first_sign_in_flow) and words it as "Authenticate to link your account with
// <provider>".
const LINK =
  "You already have a Locksmith account with this email. Enter its password once to use single sign-on from now on. No password yet, or your company changed its identity provider? Choose Forgot your password, or ask an owner or admin for a password reset link.";

/** `text` in plain words when it is one of Keycloak's password refusals or its link prompt; otherwise `text` as it is. */
export function plainMessage(text: string): string;
export function plainMessage(text: string | undefined): string | undefined;
export function plainMessage(text: string | undefined): string | undefined {
  if (text && /^\s*authenticate to link your account/i.test(text)) return LINK;
  if (!text || !/^\s*invalid password/i.test(text)) return text;
  for (const [pattern, say] of PLAIN) {
    const m = text.match(pattern);
    if (m) return say(m);
  }
  return "This password isn't allowed. Choose a longer one that is harder to guess.";
}
