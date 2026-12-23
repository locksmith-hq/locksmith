// The install's own GitHub App (Settings > GitHub App, self-hosted installs). "Create GitHub App" runs GitHub's
// manifest flow through the gateway: a popup on the gateway takes this window's binding, posts the app's manifest to
// GitHub, and saves the app GitHub makes. Its key and secrets never reach the console or the API.
import { useEffect, useRef, useState } from "react";
import type { GithubAppStatus } from "@locksmith/control-plane-client";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { send } from "./live";
import { liveOffered } from "./live-updates";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

/** How long the console keeps waiting for GitHub (GitHub gives the flow an hour). */
const WAIT_MS = 60 * 60 * 1000;
/** How often it looks at the popup, and without live updates reads the app too. */
const POLL_MS = 3000;

/** The gateway's last page names why a setup did not finish. */
const SETUP_REASONS: Record<string, string> = {
  expired: "The setup expired or was already used. Try again.",
  denied: "The app was not created on GitHub.",
  exists: "This install already has a GitHub App.",
  not_available: "This install cannot save a GitHub App.",
  not_saved: "GitHub made the app, but the gateway could not save it. Delete the app on GitHub and try again.",
};

/** A GitHub organization's login: letters, digits and single hyphens. */
export const isLogin = (s: string) => /^[A-Za-z0-9](?:-?[A-Za-z0-9]){0,38}$/.test(s);

type Wait = { at: "idle" } | { at: "waiting" } | { at: "failed"; why: string };

export function GithubAppCard({ say }: { say: (note: string) => void }) {
  const [status, setStatus] = useState<GithubAppStatus | null>(null);
  const [problem, setProblem] = useState("");
  const [asking, setAsking] = useState(false);
  const [organization, setOrganization] = useState("");
  const [wait, setWait] = useState<Wait>({ at: "idle" });
  const stop = useRef<() => void>(() => {});
  const mounted = useRef(true);

  const load = () =>
    send((r) => r.githubApp())
      .then((s) => {
        if (!mounted.current) return s;
        setStatus(s ?? null);
        setProblem("");
        return s;
      })
      .catch((e: Error) => {
        if (mounted.current) setProblem(e.message);
        return undefined;
      });

  useEffect(() => {
    mounted.current = true;
    void load();
    return () => {
      mounted.current = false;
      stop.current();
    };
  }, []);

  const watch = (startUrl: string, binding: string, popup: Window) => {
    const origin = new URL(startUrl).origin;
    const until = Date.now() + WAIT_MS;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let over = false;
    let bound = false;
    let closedReads = 0;
    const finish = (next: Wait, made = false) => {
      over = true;
      stop.current();
      if (!mounted.current) return;
      setWait(next);
      if (made) say("GitHub App created");
    };
    const read = () => {
      if (over) return;
      clearTimeout(timer);
      void load().then((s) => {
        if (over) return;
        if (s?.app) return finish({ at: "idle" }, true);
        if (Date.now() > until) return finish({ at: "failed", why: SETUP_REASONS.expired! });
        // GitHub's page and the gateway's last page close the popup; closed on two reads in a row with no app means
        // the user closed it.
        closedReads = popup.closed ? closedReads + 1 : 0;
        if (closedReads >= 2) return finish({ at: "failed", why: "The window was closed before GitHub made the app." });
        later();
      });
    };
    // The popup's last page says when it is over, and closing the popup ends it: with live updates nothing reads until
    // then. The gateway holds the app, so the API has no change to tell.
    const look = () => {
      if (Date.now() > until) return read();
      if (liveOffered() && !popup.closed) later();
      else read();
    };
    const later = () => {
      timer = setTimeout(look, POLL_MS);
    };
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== origin || e.source !== popup) return;
      const data = e.data as { type?: unknown; ok?: unknown; reason?: unknown } | null;
      if (data?.type === "locksmith-github-app-ready" && !bound) {
        bound = true;
        popup.postMessage({ type: "locksmith-github-app-binding", binding }, origin);
      }
      // A hint only: the API's answer decides.
      if (data?.type === "locksmith-github-app") {
        if (data.ok === false && typeof data.reason === "string")
          return finish({ at: "failed", why: SETUP_REASONS[data.reason] ?? "The setup did not finish. Try again." });
        read();
      }
    };
    window.addEventListener("message", onMessage);
    stop.current = () => {
      over = true;
      clearTimeout(timer);
      window.removeEventListener("message", onMessage);
      if (!popup.closed) popup.close();
    };
    popup.location.href = startUrl;
    later();
  };

  const create = () => {
    const org = organization.trim();
    stop.current();
    // Opened in the click, so the browser lets it through; it goes to the gateway once the setup exists.
    const popup = window.open("", "locksmith-github-app", "popup,width=1000,height=800");
    let dropped = false;
    stop.current = () => {
      dropped = true;
      popup?.close();
    };
    setAsking(false);
    setWait({ at: "waiting" });
    send((r) => r.startGithubAppSetup(org || undefined))
      .then((started) => {
        if (dropped || !mounted.current) return popup?.close();
        if (!started) {
          popup?.close();
          return setWait({ at: "failed", why: "Creating a GitHub App needs a live install." });
        }
        if (!popup) return setWait({ at: "failed", why: "Allow pop-ups for this site, then try again." });
        watch(started.start_url, started.binding, popup);
      })
      .catch((e: Error) => {
        popup?.close();
        if (!dropped && mounted.current) setWait({ at: "failed", why: e.message });
      });
  };

  const app = status?.app;
  const orgProblem = organization.trim() && !isLogin(organization.trim()) ? "Enter the organization's login." : "";
  return (
    <Card variant="panel" className="panel block" role="region" aria-label="GitHub App">
      <SettingRow
        title="GitHub App"
        about={
          app
            ? app.source === "created"
              ? `Connections to GitHub install ${app.slug}${app.owner ? `, owned by ${app.owner}` : ""}.`
              : `Connections to GitHub install ${app.slug}, set in the gateway's settings.`
            : status?.can_create
              ? "Create this install's own GitHub App. Connections to GitHub then install it instead of using a token."
              : "Set LOCKSMITH_GITHUB_APP_* in the gateway's settings, or run the gateway with a data volume to create one here."
        }
      >
        {app ? (
          <Button variant="outline" size="sm" asChild>
            <a href={app.html_url} target="_blank" rel="noreferrer">
              Open on GitHub
            </a>
          </Button>
        ) : status?.can_create ? (
          <Button size="sm" type="button" disabled={wait.at === "waiting"} onClick={() => setAsking(true)}>
            {wait.at === "waiting" ? "Waiting for GitHub…" : "Create GitHub App"}
          </Button>
        ) : null}
      </SettingRow>
      {(problem || wait.at === "failed") && (
        <Alert variant="destructive">
          <AlertDescription>{wait.at === "failed" ? wait.why : problem}</AlertDescription>
        </Alert>
      )}
      {asking && (
        <Modal onClose={() => setAsking(false)}>
          <ModalHeader>
            <ModalTitle>Create GitHub App</ModalTitle>
            <ModalDescription>
              GitHub opens in a new window with the app's name and permissions filled in. Create it there and this
              install saves it.
            </ModalDescription>
          </ModalHeader>
          <form
            id="github-app-form"
            className="contents"
            onSubmit={(e) => {
              e.preventDefault();
              if (!orgProblem) create();
            }}
          >
            <ModalBody className="grid gap-1.5">
              <Label htmlFor="github-app-org">Organization</Label>
              <Input
                id="github-app-org"
                value={organization}
                placeholder="Your GitHub organization's login"
                aria-invalid={!!orgProblem}
                onChange={(e) => setOrganization(e.target.value)}
              />
              <p className="text-[13px] text-muted-foreground">
                {orgProblem ||
                  "Leave it empty to create the app in your own account; only that account can then install it."}
              </p>
            </ModalBody>
          </form>
          <ModalFooter>
            <Button variant="ghost" type="button" onClick={() => setAsking(false)}>
              Cancel
            </Button>
            <Button type="submit" form="github-app-form" disabled={!!orgProblem}>
              Continue to GitHub
            </Button>
          </ModalFooter>
        </Modal>
      )}
    </Card>
  );
}
