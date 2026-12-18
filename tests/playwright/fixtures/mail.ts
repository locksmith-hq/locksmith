// Mailpit (compose), where the dev stack's emails land.
import { DEV } from "../stacks";

/** The newest email to `to` sent at or after `after` (ms), waiting up to 15 seconds for it. */
async function newest(to: string, after: number): Promise<{ ID: string; Subject: string } | undefined> {
  const mail = DEV.mail;
  for (let i = 0; i < 30; i++) {
    const found = (await (await fetch(`${mail}/search?query=${encodeURIComponent(`to:${to}`)}&limit=1`)).json()) as {
      messages: { ID: string; Created: string; Subject: string }[];
    };
    const m = found.messages[0];
    if (m && Date.parse(m.Created) >= after) return m;
    await new Promise((r) => setTimeout(r, 500));
  }
  return undefined;
}

/** The sign-in code in the newest email the API sent to `to` ("Enter 123456 in Locksmith…"; not in the subject). */
export async function mailedCode(to: string, after: number): Promise<string> {
  const m = await newest(to, after);
  const text = m && ((await (await fetch(`${DEV.mail}/message/${m.ID}`)).json()) as { Text: string }).Text;
  const code = text && /Enter (\d{6}) in Locksmith/.exec(text)?.[1];
  if (!code) throw new Error(`No sign-in code reached ${to}`);
  return code;
}

/** The link in the newest email to `to` that Keycloak sent through mailpit (compose), waiting for it to arrive. */
export async function mailedLink(to: string, after: number): Promise<string> {
  const mail = DEV.mail;
  for (let i = 0; i < 30; i++) {
    const found = (await (await fetch(`${mail}/search?query=${encodeURIComponent(`to:${to}`)}&limit=1`)).json()) as {
      messages: { ID: string; Created: string }[];
    };
    const m = found.messages[0];
    if (m && Date.parse(m.Created) >= after) {
      const { Text } = (await (await fetch(`${mail}/message/${m.ID}`)).json()) as { Text: string };
      const link = /https?:\/\/\S+action-token\S+/.exec(Text)?.[0];
      if (link) return link;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`No email reached ${to}`);
}

/** The subject of the newest email to `to` sent at or after `after` (ms), waiting up to 15 seconds for it. */
export async function mailedSubject(to: string, after: number): Promise<string> {
  const m = await newest(to, after);
  if (!m) throw new Error(`No email reached ${to}`);
  return m.Subject;
}
