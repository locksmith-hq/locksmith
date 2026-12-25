// Sample data for `npm run dev` in a plain browser, and for screenshots. Never in the shipped app (`bridge.ts`).
// A page brings its own in `src/pages/<page>/sample.ts`: `export default { "GET /v1/agents": {...} }`, by the request
// without its query, or by the command's name with a function of its arguments.
import type { Session } from "./bridge";

export type Samples = Record<string, unknown>;

const pages = import.meta.glob<{ default: Samples }>("../pages/*/sample.ts", { eager: true });
const samples: Samples = Object.assign(
  {
    "GET /v1/orgs": {
      items: [
        { id: "org_acme", name: "Acme", role: "owner" },
        { id: "org_side", name: "Side projects", role: "member" },
      ],
    },
    "GET /v1/me": { email: "dana@acme.example", display_name: "Dana Reyes", live_updates: null },
  },
  ...Object.values(pages).map((p) => p.default),
);

// `?signed-out` in the address starts at the sign-in page.
let session: Session = location.search.includes("signed-out")
  ? { signed_in: false, server: null, workspace: null }
  : { signed_in: true, server: "https://locksmith.example.com", workspace: "org_acme" };

export async function call<T>(command: string, args: Record<string, unknown> = {}): Promise<T> {
  const answer = (): unknown => {
    switch (command) {
      case "session":
        return session;
      case "sign_in":
        return (session = { signed_in: true, server: String(args.server), workspace: null });
      case "sign_out":
        return (session = { signed_in: false, server: null, workspace: null });
      case "choose_workspace":
        return (session = { ...session, workspace: String(args.id) });
      case "api": {
        const found = samples[`${String(args.method)} ${String(args.path).split("?")[0]}`];
        return { status: found ? 200 : 404, body: JSON.stringify(found ?? { title: "No sample data" }) };
      }
      default: {
        const found = samples[command];
        return typeof found === "function" ? (found as (a: typeof args) => unknown)(args) : found;
      }
    }
  };
  return answer() as T;
}
