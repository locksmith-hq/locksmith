// @vitest-environment jsdom
import { afterAll, describe, expect, it, vi } from "vitest";
import * as Sentry from "@sentry/react";
import { withFlow } from "./flow";
import { apiTargets } from "./session";
import { scrubEnvelope, scrubbingTransport } from "./transport";

// Not a real DSN: the host is reserved (.invalid) and nothing is ever sent to it; a fake transport takes every envelope.
const FAKE_DSN = "https://public@o0.ingest.invalid/1";
// A canary built at run time, shaped like a Locksmith proxy token, and a share-link key.
const CANARY = "lsk_" + "canary".repeat(6);
const SHARE_KEY = "K".repeat(43);

describe("startTelemetry", () => {
  it("loads and starts nothing without a DSN", async () => {
    vi.resetModules();
    const { startTelemetry, reportError } = await import("./sentry");
    const load = vi.fn();
    for (const env of [{}, { VITE_SENTRY_DSN: "" }, { VITE_SENTRY_DSN: "  " }])
      await expect(startTelemetry({ env, propagateTo: [] }, load)).resolves.toBe(false);
    reportError(new Error("nobody hears this"));
    expect(load).not.toHaveBeenCalled();
  });

  it("starts Sentry with the build's DSN, privacy options and tags", async () => {
    vi.resetModules();
    const { startTelemetry } = await import("./sentry");
    const init = vi.fn();
    const setTag = vi.fn();
    const fake = {
      ...Sentry,
      init,
      setTag,
      browserTracingIntegration: () => ({ name: "BrowserTracing" }),
      replayIntegration: (o: unknown) => ({ name: "Replay", o }),
    } as unknown as typeof Sentry;
    const env = { VITE_SENTRY_DSN: FAKE_DSN, VITE_SENTRY_ENVIRONMENT: "test", VITE_SENTRY_TUNNEL: "/monitoring" };
    await expect(
      startTelemetry({ env, propagateTo: apiTargets("/"), tags: { "ls.session_id": "s" } }, async () => fake),
    ).resolves.toBe(true);
    const o = init.mock.calls[0]![0] as Sentry.BrowserOptions & { replaysSessionSampleRate: number };
    expect(o.dsn).toBe(FAKE_DSN);
    expect(o.environment).toBe("test");
    expect(o.tunnel).toBe("/monitoring");
    expect(o.propagateTraceparent).toBe(true);
    expect(o.tracePropagationTargets).toEqual(apiTargets("/"));
    expect(o.replaysSessionSampleRate).toBe(0);
    expect(o.replaysOnErrorSampleRate).toBe(1);
    expect(o.dataCollection).toMatchObject({ userInfo: false, cookies: false, httpBodies: [], urlQueryParams: false });
    const replay = (o.integrations as unknown as { name: string; o: Record<string, unknown> }[]).find(
      (i) => i.name === "Replay",
    )!.o;
    expect(replay).toMatchObject({
      maskAllText: true,
      maskAllInputs: true,
      blockAllMedia: true,
      networkDetailAllowUrls: [],
      networkCaptureBodies: false,
    });
    expect(setTag).toHaveBeenCalledWith("ls.session_id", "s");
  });
});

describe("scrubEnvelope", () => {
  it("scrubs a replay recording's page address and fixes its length", () => {
    const recording =
      JSON.stringify({ segment_id: 0 }) +
      "\n" +
      JSON.stringify([
        { type: 4, data: { href: `https://console.example/#/s/${SHARE_KEY}`, width: 1, height: 1 } },
        { type: 5, data: { tag: "breadcrumb", payload: { message: `copied ${CANARY}` } } },
      ]);
    const envelope = [
      { event_id: "1" },
      [
        [{ type: "replay_event" }, { urls: [`https://console.example/?code=${CANARY}`] }],
        [{ type: "replay_recording", length: recording.length }, recording],
        [{ type: "attachment", length: 3 }, new Uint8Array([1, 2, 3])],
      ],
    ] as unknown as Parameters<typeof scrubEnvelope>[0];
    const [, items] = scrubEnvelope(envelope) as unknown as [unknown, [Record<string, unknown>, unknown][]];
    const all = JSON.stringify(items);
    expect(all).not.toContain(SHARE_KEY);
    expect(all).not.toContain(CANARY);
    expect(items).toHaveLength(2); // the unreadable binary item is dropped
    const [header, payload] = items[1]!;
    expect(header["length"]).toBe(new TextEncoder().encode(payload as string).length);
    expect(payload as string).toContain('"href":"https://console.example/"');
  });

  it("scrubs a whole DOM snapshot, however deep the page", () => {
    // An rrweb full snapshot nests a node, then its childNodes, for every element: 40 elements down here.
    let node: Record<string, unknown> = {
      type: 2,
      tagName: "a",
      attributes: { href: `https://console.example/#/invite/${SHARE_KEY}`, title: `copy ${CANARY}` },
      childNodes: [{ type: 3, textContent: `token ${CANARY}` }],
    };
    for (let i = 0; i < 40; i++) node = { type: 2, tagName: "div", attributes: {}, childNodes: [node] };
    const recording =
      JSON.stringify({ segment_id: 1 }) + "\n" + JSON.stringify([{ type: 2, data: { node, initialOffset: {} } }]);
    const envelope = [
      {},
      [[{ type: "replay_recording", length: recording.length }, recording]],
    ] as unknown as Parameters<typeof scrubEnvelope>[0];
    const [, items] = scrubEnvelope(envelope) as unknown as [unknown, [Record<string, unknown>, string][]];
    expect(items[0]![1]).not.toContain(CANARY);
    expect(items[0]![1]).not.toContain(SHARE_KEY);
    expect(items[0]![1]).toContain('"href":"https://console.example/"');
  });
});

describe("the Sentry pipeline", () => {
  const sent: string[] = [];
  afterAll(() => Sentry.close());

  it("never sends a canary secret, and tags flow and trace", async () => {
    const { sentryOptions } = await import("./sentry");
    const options = sentryOptions(Sentry, { env: { VITE_SENTRY_DSN: FAKE_DSN }, propagateTo: apiTargets("/") });
    const fake: Parameters<typeof scrubbingTransport>[0] = (o) =>
      Sentry.createTransport(o, async (req) => {
        sent.push(typeof req.body === "string" ? req.body : new TextDecoder().decode(req.body));
        return { statusCode: 200 };
      });
    Sentry.init({ ...options, transport: scrubbingTransport(fake) });
    history.replaceState(null, "", `/#/s/${SHARE_KEY}`);
    Sentry.addBreadcrumb({ category: "fetch", data: { url: `https://api.example/v1/x?token=${CANARY}` } });
    Sentry.addBreadcrumb({ category: "console", message: `Authorization: Bearer ${CANARY}` });
    try {
      withFlow("secret.read", () => {
        throw new Error(`could not open ${CANARY}`);
      });
    } catch (e) {
      Sentry.captureException(e);
    }
    Sentry.captureMessage(`plain message with ${CANARY} and https://x.example/?k=${CANARY}`);
    await Sentry.flush(2000);
    const all = sent.join("\n");
    expect(sent.length).toBeGreaterThan(0);
    expect(all).not.toContain(CANARY);
    expect(all).not.toContain("canary");
    expect(all).not.toContain(SHARE_KEY);
    expect(all).toContain('"critical_flow":"secret.read"');
    expect(all).toMatch(/"trace_id":"[0-9a-f]{32}"/);
  });
});
