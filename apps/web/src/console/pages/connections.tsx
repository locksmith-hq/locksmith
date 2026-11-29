// Settings > Connections: a person's own accounts at outside providers (GitHub, Slack...), which agents can
// then use through the gateway without ever holding the token. Metadata only; the page never sees a token.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Label } from "@locksmith-hq/ui/label";
import { Loader } from "@locksmith-hq/ui/loader";
import {
  OAuthError,
  parseCallback,
  type CallbackResult,
  type ConnectionGrantSummary,
  type ConnectionsApi,
  type ConnectionSummary,
  type ProviderSummary,
} from "@locksmith/control-plane-client";
import { useCallback, useEffect, useState } from "react";
import { Dropdown, Option } from "../../Dropdown";
import { agents } from "../data";
import { consoleConnectionsApi } from "../connections-api";
import { Empty, Head, type PageProps } from "../kit";
import "../settings.css";

const WHY: Record<string, string> = {
  unknown_provider: "That provider is not available here.",
  return_to_not_allowed: "This console address is not allowed to finish a connection.",
  flow_expired: "The connection took too long to finish. Start it again.",
  flow_not_found: "That connection was already finished or never started.",
  wrong_person: "That connection was started by someone else, so it was not saved.",
  provider_error: "The provider did not allow the connection.",
  exchange_failed: "The provider did not complete the connection. Try again.",
  connection_needs_reconnect: "That connection needs to be reconnected first.",
  no_grant: "No agent has been given this connection.",
  host_not_allowed: "That address is not one of the provider's.",
};

/** What to tell the person about a failed call: a 403 is a permission problem, everything else a retry. */
function problem(e: unknown): { forbidden: boolean; text: string } {
  if (e instanceof OAuthError) {
    if (e.status === 403 && !e.slug) return { forbidden: true, text: "You do not have access to connections." };
    return { forbidden: false, text: (e.slug && WHY[e.slug]) || "Something went wrong. Try again." };
  }
  return { forbidden: false, text: "Something went wrong. Try again." };
}

const date = (iso: string) => iso.slice(0, 10);
const nameOf = (ps: ProviderSummary[], id: string) => ps.find((p) => p.provider === id)?.name ?? id;

type Load =
  | { s: "loading" }
  | { s: "error"; forbidden: boolean; text: string }
  | { s: "ready"; providers: ProviderSummary[]; conns: ConnectionSummary[] };

function useConnections(api: ConnectionsApi) {
  const [st, setSt] = useState<Load>({ s: "loading" });
  const load = useCallback(async () => {
    try {
      const [providers, conns] = await Promise.all([api.providers(), api.connections()]);
      setSt({ s: "ready", providers, conns });
    } catch (e) {
      setSt({ s: "error", ...problem(e) });
    }
  }, [api]);
  useEffect(() => {
    void load();
  }, [load]);
  return [st, load] as const;
}

/** `returnTo` is where the provider sends the person back to; `callback` is what the redirect carried. */
export function ConnectionsView({
  api,
  returnTo,
  callback,
  say,
  open = (url) => void (location.href = url),
  clear = () => history.replaceState(null, "", location.pathname + location.search + "#/settings/connections"),
}: {
  api: ConnectionsApi;
  returnTo: string;
  callback?: { flow: string; result: CallbackResult } | null;
  say: (note: string) => void;
  open?: (url: string) => void;
  /** Drops `?flow=...&result=...` from the address once read, so a reload never replays a used flow. */
  clear?: () => void;
}) {
  const [st, load] = useConnections(api);
  const [busy, setBusy] = useState<string | null>(null);
  const [fail, setFail] = useState<string | null>(null);
  const [asked, setAsked] = useState<string | null>(null);
  const [left, setLeft] = useState<ConnectionSummary | null>(null);
  const [pending, setPending] = useState(callback?.result === "pending_confirm" ? callback.flow : null);
  const [cb] = useState(callback);
  useEffect(() => {
    if (cb) clear();
  }, [cb, clear]);

  const run = async (key: string, f: () => Promise<void>) => {
    setBusy(key);
    setFail(null);
    try {
      await f();
    } catch (e) {
      setFail(problem(e).text);
    } finally {
      setBusy(null);
    }
  };
  const connect = (p: ProviderSummary) =>
    run(`c:${p.provider}`, async () =>
      open((await api.connect({ provider: p.provider, return_to: returnTo })).authorize_url),
    );
  const confirm = () =>
    run("confirm", async () => {
      if (!pending) return;
      const c = await api.confirm(pending);
      setPending(null);
      say(`Connected ${c.account_login}`);
      await load();
    });
  const disconnect = (c: ConnectionSummary) =>
    run(`d:${c.id}`, async () => {
      const gone = await api.disconnect(c.id);
      setAsked(null);
      setLeft(gone);
      say("Disconnected");
      await load();
    });

  const callbackError = cb && cb.result !== "pending_confirm" ? (WHY[cb.result] ?? null) : null;

  return (
    <section>
      <Head
        title="Connections"
        sub="Your own accounts at outside providers. Agents you allow can use them through the gateway; they never receive the token."
      />
      {callbackError && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{callbackError}</AlertDescription>
        </Alert>
      )}
      {fail && (
        <Alert variant="destructive" className="mb-4" role="alert">
          <AlertDescription>{fail}</AlertDescription>
        </Alert>
      )}
      {pending && (
        <Card className="panel" role="region" aria-label="Finish connecting">
          <h2>Finish connecting</h2>
          <p className="muted">
            The provider says you allowed access. Confirm that this was you to save the connection.
          </p>
          <div className="inline-form" style={{ marginTop: 12 }}>
            <Button type="button" onClick={() => void confirm()} disabled={busy === "confirm"}>
              Confirm connection
            </Button>
            <Button variant="ghost" type="button" onClick={() => setPending(null)}>
              Cancel
            </Button>
          </div>
        </Card>
      )}
      {left && left.revoked_at_provider === false && (
        <Alert className="mb-4" role="status">
          <AlertDescription>
            Disconnected here. {nameOf(st.s === "ready" ? st.providers : [], left.provider)} does not support revoking
            from Locksmith, so also remove Locksmith from your{" "}
            {nameOf(st.s === "ready" ? st.providers : [], left.provider)} account settings (revoke at provider).
          </AlertDescription>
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
            {!st.forbidden && (
              <Button variant="outline" size="sm" type="button" onClick={() => void load()}>
                Try again
              </Button>
            )}
          </AlertDescription>
        </Alert>
      )}
      {st.s === "ready" && st.providers.length === 0 && (
        <Empty icon="key">No providers are set up. Ask an administrator to enable one.</Empty>
      )}
      {st.s === "ready" && st.providers.length > 0 && (
        <>
          <Card className="panel" role="region" aria-labelledby="conn-yours">
            <h2 id="conn-yours">Your connections</h2>
            {st.conns.length === 0 && <p className="muted">You have not connected an account yet.</p>}
            {st.conns.map((c) => (
              <div className="set-row" key={c.id}>
                <div>
                  <b>{nameOf(st.providers, c.provider)}</b> · {c.account_login}
                  <p>
                    {c.status === "refresh_failed"
                      ? "Needs reconnecting: the provider no longer accepts the saved sign-in."
                      : `Connected ${date(c.connected_at)}`}
                    {" · "}
                    {c.scopes.join(", ") || "default access"}
                  </p>
                </div>
                <div className="set-ctl">
                  {c.status === "refresh_failed" && (
                    <Button
                      variant="outline"
                      size="sm"
                      type="button"
                      disabled={busy === `c:${c.provider}`}
                      onClick={() => {
                        const p = st.providers.find((x) => x.provider === c.provider);
                        if (p) void connect(p);
                      }}
                    >
                      Reconnect
                    </Button>
                  )}
                  {asked === c.id ? (
                    <>
                      <span className="muted">
                        {st.providers.find((p) => p.provider === c.provider)?.revoke_supported
                          ? "Locksmith will also revoke it at the provider."
                          : "The provider cannot be told to revoke it; you also need to revoke at provider."}
                      </span>
                      <Button
                        variant="destructive"
                        size="sm"
                        type="button"
                        disabled={busy === `d:${c.id}`}
                        onClick={() => void disconnect(c)}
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
          </Card>
          <Card className="panel" role="region" aria-labelledby="conn-add">
            <h2 id="conn-add">Connect an account</h2>
            {st.providers.map((p) => (
              <div className="set-row" key={p.provider}>
                <div>
                  <b>{p.name}</b>
                  <p>Access asked for: {p.scopes.join(", ") || "the provider's defaults"}</p>
                </div>
                <div className="set-ctl">
                  <Button
                    variant="outline"
                    size="sm"
                    type="button"
                    aria-label={`Connect ${p.name}`}
                    disabled={busy === `c:${p.provider}`}
                    onClick={() => void connect(p)}
                  >
                    Connect
                  </Button>
                </div>
              </div>
            ))}
          </Card>
        </>
      )}
    </section>
  );
}

/** "Use my connection" on the Grants page: let one of your agents use one of your connected accounts. */
export function UseMyConnection({
  api,
  say,
  onClose,
}: {
  api?: ConnectionsApi;
  say: (note: string) => void;
  onClose: () => void;
}) {
  const [fallback] = useState(() => api ?? consoleConnectionsApi());
  const use = api ?? fallback;
  const [st, load] = useConnections(use);
  const [agent, setAgent] = useState(agents[0]?.name ?? "");
  const [conn, setConn] = useState("");
  const [fail, setFail] = useState<string | null>(null);
  const [given, setGiven] = useState<ConnectionGrantSummary[]>([]);
  const usable = st.s === "ready" ? st.conns.filter((c) => c.status === "connected") : [];
  const pick = usable.some((c) => c.id === conn) ? conn : (usable[0]?.id ?? "");

  const give = async (e: React.FormEvent) => {
    e.preventDefault();
    setFail(null);
    try {
      const g = await use.createGrant({ agent_id: agent, connection_id: pick });
      setGiven((x) => [...x, g]);
      say(`${agent} can now use your ${nameOf(st.s === "ready" ? st.providers : [], g.provider)} connection`);
      onClose();
    } catch (err) {
      setFail(problem(err).text);
    }
  };

  return (
    <Card className="panel form">
      <form className="contents" onSubmit={(e) => void give(e)} aria-label="Use my connection">
        <h2>Use my connection</h2>
        {st.s === "loading" && <Loader />}
        {st.s === "error" && (
          <Alert variant="destructive" role="alert">
            <AlertDescription>
              {st.text}{" "}
              {!st.forbidden && (
                <Button variant="outline" size="sm" type="button" onClick={() => void load()}>
                  Try again
                </Button>
              )}
            </AlertDescription>
          </Alert>
        )}
        {st.s === "ready" && usable.length === 0 && (
          <p className="hint">
            You have no connected account yet. <a href="#/settings/connections">Connect one</a> first.
          </p>
        )}
        {st.s === "ready" && usable.length > 0 && (
          <div className="add">
            <Label className="field">
              Agent
              <Dropdown name="agent" value={agent} onChange={(v) => setAgent(v)}>
                {agents.map((a) => (
                  <Option key={a.name}>{a.name}</Option>
                ))}
              </Dropdown>
            </Label>
            <Label className="field">
              Connection
              <Dropdown name="connection" value={pick} onChange={(v) => setConn(v)}>
                {usable.map((c) => (
                  <Option key={c.id} value={c.id}>
                    {nameOf(st.providers, c.provider)} · {c.account_login}
                  </Option>
                ))}
              </Dropdown>
            </Label>
            <Button type="submit">Give access</Button>
            <Button variant="ghost" type="button" onClick={onClose}>
              Cancel
            </Button>
          </div>
        )}
        {fail && (
          <p className="gw-warn" role="alert">
            {fail}
          </p>
        )}
        {given.length > 0 && <p className="hint">Shared {given.length}.</p>}
        <p className="hint">The agent acts as you through the gateway. It is never handed the token.</p>
      </form>
    </Card>
  );
}

/** The page at `#/settings/connections`. The provider redirects back with `?flow=...&result=...`. */
export function Connections({ say }: PageProps) {
  const [callback] = useState(() => parseCallback(location.hash.split("?")[1] ?? ""));
  const [api] = useState(() => consoleConnectionsApi());
  const returnTo = `${location.origin}${location.pathname}#/settings/connections`;
  return <ConnectionsView api={api} returnTo={returnTo} callback={callback} say={say} />;
}
