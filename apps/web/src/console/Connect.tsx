// The Connect page (change c1-connect-agent): where an MCP client (Claude Code, the Claude app, Cursor...) signs its
// agent in. The client opens <console>/connect with an OAuth authorization request; the person, already signed in,
// sees which app asks and where it sends them back, picks the workspace and allows. The API makes the app's agent,
// grants it the secrets the person may use themselves, and returns the redirect with a one-time code. Nothing here
// sees a token or a secret: the code goes straight back to the app, which exchanges it with its PKCE verifier.
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Mark } from "@locksmith-hq/ui/mark";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { useState } from "react";
import { AppearanceToggle, useAppearance } from "@locksmith-hq/ui/appearance";

export interface ConnectOrg {
  id: string;
  name: string;
  personal: boolean;
}

export interface ConnectRequest {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  state?: string;
  /** From the client id: shown only. The API checks the request again on Allow. */
  clientName: string;
  /** Where the person goes back to, as shown: "this computer" for a loopback address, else the host. */
  returnsTo: string;
}

/** The OAuth request in this page's address, or an error to show. */
export function readRequest(search: string): ConnectRequest | { error: string } {
  const q = new URLSearchParams(search);
  const clientId = q.get("client_id") ?? "";
  const redirectUri = q.get("redirect_uri") ?? "";
  const codeChallenge = q.get("code_challenge") ?? "";
  const codeChallengeMethod = q.get("code_challenge_method") ?? "S256";
  if (q.get("response_type") !== "code" || !clientId || !redirectUri || !codeChallenge)
    return { error: "This link is not a complete sign-in request. Start the connection again from your app." };
  if (codeChallengeMethod !== "S256") return { error: "This app asks for a sign-in method Locksmith does not allow." };
  let clientName = "An app";
  try {
    if (!clientId.startsWith("lsc_")) throw new Error("not ours");
    const b64 = clientId.slice(4).replace(/-/g, "+").replace(/_/g, "/");
    const json = new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
    const n = (JSON.parse(json) as { n?: unknown }).n;
    if (typeof n === "string" && n.trim()) clientName = n.trim();
  } catch {
    return { error: "This app is not registered with Locksmith. Start the connection again from your app." };
  }
  let returnsTo: string;
  try {
    const u = new URL(redirectUri);
    const scheme = u.protocol.slice(0, -1);
    returnsTo =
      scheme !== "http" && scheme !== "https"
        ? `the ${scheme} app on this computer`
        : ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)
          ? "this computer"
          : u.hostname;
  } catch {
    return { error: "This sign-in request has an invalid return address." };
  }
  const state = q.get("state");
  return {
    clientId,
    redirectUri,
    codeChallenge,
    codeChallengeMethod,
    ...(state !== null ? { state } : {}),
    clientName,
    returnsTo,
  };
}

/** Sends the approval as the person, in the workspace they chose, and returns where to go next. */
export type Approve = (
  orgId: string,
  personal: boolean,
  req: ConnectRequest,
) => Promise<{ redirect_to: string; granted: number }>;

type Phase = { at: "ask" } | { at: "sending" } | { at: "done"; granted: number } | { at: "cancelled" };

export function Connect({
  request,
  orgs,
  initialOrg,
  approve,
  navigate = (u) => window.location.assign(u),
}: {
  request: ConnectRequest | { error: string };
  orgs: ConnectOrg[];
  initialOrg?: string | undefined;
  approve: Approve;
  navigate?: (url: string) => void;
}) {
  const [appearance, setAppearance] = useAppearance();
  const [org, setOrg] = useState(initialOrg ?? orgs[0]?.id ?? "");
  const [phase, setPhase] = useState<Phase>({ at: "ask" });
  const [failure, setFailure] = useState<string>();
  const chosen = orgs.find((o) => o.id === org);

  const allow = async () => {
    if ("error" in request || !chosen) return;
    setFailure(undefined);
    setPhase({ at: "sending" });
    try {
      const out = await approve(chosen.id, chosen.personal, request);
      setPhase({ at: "done", granted: out.granted });
      navigate(out.redirect_to);
    } catch (e) {
      setPhase({ at: "ask" });
      setFailure(
        // The only refusal of a signed-in person's Allow: an owner or admin blocked their agents here.
        (e as { status?: number } | null)?.status === 403
          ? `An owner or admin of ${chosen.name} blocked your agents, so no app can connect for you there until they unblock you.`
          : "Locksmith could not connect the app. Try again, or start the connection again from your app.",
      );
    }
  };

  return (
    <main className="relative grid min-h-screen place-items-center bg-[radial-gradient(60%_50%_at_50%_0%,color-mix(in_oklab,var(--brand)_14%,transparent),transparent_70%)] p-6">
      <AppearanceToggle value={appearance} onValueChange={setAppearance} className="absolute top-4 right-4" />
      <Card className="animate-in fade-in-0 duration-300 motion-reduce:animate-none w-full max-w-[420px] gap-4 rounded-[18px] px-7 pt-8 pb-6 shadow-md">
        <div className="flex flex-col items-center gap-2 text-center">
          <Mark size={56} />
          <Wordmark size={20} />
        </div>
        {"error" in request ? (
          <Alert variant="destructive">
            <AlertTitle>This connection cannot continue</AlertTitle>
            <AlertDescription>{request.error}</AlertDescription>
          </Alert>
        ) : phase.at === "cancelled" ? (
          <p className="m-0 text-center text-[15px] leading-[22px] text-muted-foreground">
            Nothing was connected. You can close this tab.
          </p>
        ) : phase.at === "done" ? (
          <p className="m-0 text-center text-[15px] leading-[22px]" role="status">
            {request.clientName} is connected. Going back to it now.
          </p>
        ) : (
          <>
            <div className="flex flex-col gap-1.5 text-center">
              <h1 className="m-0 text-lg font-semibold">Connect {request.clientName}</h1>
              <p className="m-0 text-[15px] leading-[22px] text-muted-foreground">
                {request.clientName} becomes an agent of this workspace. It can use the secrets you can use, only
                through Locksmith, and never sees their values.
              </p>
            </div>
            {orgs.length > 1 && (
              <label className="flex flex-col gap-1.5 text-sm font-medium">
                Workspace
                <Select value={org} onValueChange={setOrg}>
                  <SelectTrigger aria-label="Workspace" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {orgs.map((o) => (
                      <SelectItem key={o.id} value={o.id}>
                        {o.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </label>
            )}
            <ul className="m-0 flex list-disc flex-col gap-1 pl-5 text-sm text-muted-foreground">
              <li>Every use is checked and written to the audit log.</li>
              <li>Stop it any time from Agent sessions, or delete its agent.</li>
              <li>After you allow, you go back to {request.returnsTo}.</li>
            </ul>
            {failure && (
              <Alert variant="destructive">
                <AlertDescription>{failure}</AlertDescription>
              </Alert>
            )}
            <div className="flex flex-col gap-2.5">
              <Button
                size="lg"
                className="w-full"
                disabled={!chosen || phase.at === "sending"}
                onClick={() => void allow()}
              >
                {phase.at === "sending" ? "Connecting…" : "Allow"}
              </Button>
              <Button
                size="lg"
                variant="outline"
                className="w-full"
                disabled={phase.at === "sending"}
                onClick={() => setPhase({ at: "cancelled" })}
              >
                Cancel
              </Button>
            </div>
          </>
        )}
      </Card>
    </main>
  );
}
