// Mailpit (compose), where the dev stack's emails land.
import { DEV } from "../stacks";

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
