// Connections (c1 6.3): a person's own accounts at outside providers, metadata only. Connect opens the
// provider's authorize URL in the system browser; the confirm runs in the web console, and this window
// refreshes the list when it regains focus.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Loader } from "@locksmith-hq/ui/loader";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import {
  OAuthError,
  type ConnectionsApi,
  type ConnectionSummary,
  type ProviderSummary,
} from "@locksmith/control-plane-client";
import { useCallback, useEffect, useState } from "react";
import * as api from "./api";

const returnTo = () => `${controlConsole()}#/settings/connections`;
const controlConsole = () => api.controlPlane.url().replace(/\/+$/, "");

const WHY: Record<string, string> = {
  unknown_provider: "That provider is not available here.",
  return_to_not_allowed: "This address is not allowed to finish a connection.",
  connection_needs_reconnect: "That connection needs to be reconnected first.",
};
const problem = (e: unknown) =>
  e instanceof OAuthError
    ? e.status === 403 && !e.slug
      ? "You do not have access to connections."
      : ((e.slug && WHY[e.slug]) ?? "Something went wrong. Try again.")
    : "Something went wrong. Try again.";

type Load =
  | { s: "loading" }
  | { s: "error"; text: string }
  | { s: "ready"; providers: ProviderSummary[]; conns: ConnectionSummary[] };

export function Connections({ client = api.connectionsApi }: { client?: () => ConnectionsApi }) {
  const [api_] = useState(client);
  const [st, setSt] = useState<Load>({ s: "loading" });
  const [fail, setFail] = useState("");
  const [asked, setAsked] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      const [providers, conns] = await Promise.all([api_.providers(), api_.connections()]);
      setSt({ s: "ready", providers, conns });
    } catch (e) {
      setSt({ s: "error", text: problem(e) });
    }
  }, [api_]);
  useEffect(() => {
    void load();
    // The confirm runs in the web console: pick the new connection up when this window is back in front.
    const again = () => void load();
    window.addEventListener("focus", again);
    return () => window.removeEventListener("focus", again);
  }, [load]);

  const run = async (f: () => Promise<void>) => {
    setFail("");
    try {
      await f();
    } catch (e) {
      setFail(problem(e));
    }
  };
  const connect = (provider: string) =>
    run(async () => {
      const { authorize_url } = await api_.connect({ provider, return_to: returnTo() });
      await api.openExternal(authorize_url);
    });
  const nameOf = (ps: ProviderSummary[], id: string) => ps.find((p) => p.provider === id)?.name ?? id;

  return (
    <section aria-label="Connections">
      <PageHeader
        title="Connections"
        lede="Your own accounts at outside providers. Agents you allow use them through the gateway; they never receive the token."
      />
      {fail && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{fail}</AlertDescription>
        </Alert>
      )}
      {st.s === "loading" && (
        <div role="status" aria-label="Loading connections">
          <Loader />
        </div>
      )}
      {st.s === "error" && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>
            {st.text}{" "}
            <Button variant="outline" size="sm" type="button" onClick={() => void load()}>
              Try again
            </Button>
          </AlertDescription>
        </Alert>
      )}
      {st.s === "ready" && (
        <>
          <h2>Your connections</h2>
          {st.conns.length === 0 && <p>You have not connected an account yet.</p>}
          {st.conns.map((c) => (
            <div key={c.id} className="flex items-center justify-between gap-3 py-2">
              <div>
                <b>{nameOf(st.providers, c.provider)}</b> · {c.account_login}
                <p>
                  {c.status === "refresh_failed"
                    ? "Needs reconnecting: the provider no longer accepts the saved sign-in."
                    : `Connected ${c.connected_at.slice(0, 10)}`}
                </p>
              </div>
              <div className="flex gap-2">
                {c.status === "refresh_failed" && (
                  <Button variant="outline" size="sm" type="button" onClick={() => void connect(c.provider)}>
                    Reconnect {nameOf(st.providers, c.provider)}
                  </Button>
                )}
                {asked === c.id ? (
                  <>
                    <Button
                      variant="destructive"
                      size="sm"
                      type="button"
                      onClick={() =>
                        void run(async () => {
                          await api_.disconnect(c.id);
                          setAsked(null);
                          await load();
                        })
                      }
                    >
                      Disconnect {c.account_login}
                    </Button>
                    <Button variant="ghost" size="sm" type="button" onClick={() => setAsked(null)}>
                      Keep
                    </Button>
                  </>
                ) : (
                  <Button variant="outline" size="sm" type="button" onClick={() => setAsked(c.id)}>
                    Disconnect
                  </Button>
                )}
              </div>
            </div>
          ))}
          <h2>Connect an account</h2>
          {st.providers.length === 0 && <p>No providers are set up. Ask an administrator to enable one.</p>}
          {st.providers.map((p) => (
            <div key={p.provider} className="flex items-center justify-between gap-3 py-2">
              <div>
                <b>{p.name}</b>
                <p>Access asked for: {p.scopes.join(", ") || "the provider's defaults"}</p>
              </div>
              <Button
                variant="outline"
                size="sm"
                type="button"
                aria-label={`Connect ${p.name}`}
                onClick={() => void connect(p.provider)}
              >
                Connect
              </Button>
            </div>
          ))}
          <p className="text-sm">After you allow access in your browser, confirm the connection in the web console.</p>
        </>
      )}
    </section>
  );
}
