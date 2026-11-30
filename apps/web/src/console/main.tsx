// The Locksmith web console. This is the product's UI and where its work continues. Served by `vite` at /.
// With VITE_API_URL set it reads the control plane (./live.ts), as the person who signs in (./SignIn.tsx) at
// VITE_OIDC_ISSUER (client VITE_OIDC_CLIENT_ID), or, with no issuer, as the organization in VITE_DEV_ORG (dev auth only).
// Without VITE_API_URL it runs on the sample data in ./data.ts.
// VITE_API_URL=/ means this origin: `vite` proxies /v1 to the API (vite.config.ts).
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createClient } from "@locksmith/control-plane-client";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import "../app.css";
import "./kit-compat.css";
import "./console.css";
import { Loader } from "@locksmith-hq/ui/loader";
import { createAuth } from "./auth";
import { SignIn } from "./SignIn";
import { load } from "./live";
import { chooseOrg, chosenOrg } from "./org-choice";

const root = createRoot(document.getElementById("root")!);
const url: string | undefined = import.meta.env.VITE_API_URL;
const org: string | undefined = import.meta.env.VITE_DEV_ORG;
const issuer: string | undefined = import.meta.env.VITE_OIDC_ISSUER;
const clientId: string | undefined = import.meta.env.VITE_OIDC_CLIENT_ID;

/** Reads the control plane when one is configured. False when the person has to sign in first. */
async function open(): Promise<boolean> {
  // Unset or empty (an unset repository variable reaches the build as "") means sample data; "/" means this origin.
  if (!url) return true;
  const base = url.replace(/\/$/, "");
  if (!(issuer && clientId)) {
    if (org) await load(createClient(org, base), org);
    return true;
  }
  const auth = createAuth({
    issuer,
    clientId,
    redirectUri: `${location.origin}/`,
    hostedDomain: import.meta.env.VITE_OIDC_HOSTED_DOMAIN,
    apiBase: base,
  });
  const page = (notice?: string) => root.render(<SignIn auth={auth} notice={notice} />);
  root.render(<Loader fill label="Signing in" />);
  await auth.start();
  const s = auth.getState();
  if (s.status !== "signed-in") {
    page(s.status === "signed-out" ? s.notice : undefined);
    return false;
  }
  // A session that ends later (expiry, Sign out) goes back to the sign-in page.
  auth.subscribe((n) => n.status === "signed-out" && page(n.notice));
  let picked = chosenOrg();
  // The list is read in the personal org (no header): a stale remembered org would answer 404 and hide the way out.
  const orgs = await createClient("", base, () => auth.token()).listOrgs();
  // A remembered org the person has left (or that no longer exists) falls back to their personal org.
  if (picked && !orgs.some((o) => o.id === picked)) {
    picked = undefined;
    chooseOrg();
  }
  const client = createClient(
    "",
    base,
    () => auth.token(),
    () => picked,
  );
  await load(client, "current", { name: s.user.name ?? s.user.email ?? "", email: s.user.email ?? "" }, orgs);
  return true;
}

try {
  if (await open()) {
    // Imported after the load: the console's stores copy ./data when their modules are first evaluated.
    const { Console } = await import("./Console");
    // Paid pages register themselves when a build has them. This folder is git-ignored and empty in the open build.
    await Promise.all(Object.values(import.meta.glob("./paid/*.tsx")).map((page) => page()));
    root.render(
      <StrictMode>
        <Console />
      </StrictMode>,
    );
  }
} catch (e) {
  // Never fall back to sample data here: it would look like the organization's own.
  root.render(
    <Alert variant="destructive" className="m-6 w-auto">
      <AlertTitle>The console could not read the control plane</AlertTitle>
      <AlertDescription>{e instanceof Error ? e.message : String(e)}</AlertDescription>
    </Alert>,
  );
}
