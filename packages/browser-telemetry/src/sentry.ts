// Sentry for the console and the website, behind a build-time DSN. A build without `VITE_SENTRY_DSN` (the free and
// on-premise builds) never loads the SDK and sends nothing; an organization that runs its own Sentry sets its own DSN
// when it builds. With a DSN: errors, page-load and API spans with W3C `traceparent` to our own API only, and Session
// Replay recorded around errors only, with Sentry's masking on and every URL stripped of its query and fragment.

import type { BrowserOptions, ErrorEvent, EventHint } from "@sentry/react";
import { flowOf } from "./flow";
import { scrubDeep } from "./scrub";
import { scrubbingTransport } from "./transport";

type Sentry = typeof import("@sentry/react");

/** What a build sets, read from `import.meta.env`. */
export interface TelemetryEnv {
  VITE_SENTRY_DSN?: string;
  VITE_SENTRY_ENVIRONMENT?: string;
  VITE_SENTRY_RELEASE?: string;
  VITE_SENTRY_TUNNEL?: string;
  VITE_SENTRY_TRACES_SAMPLE_RATE?: string;
}

export interface TelemetryConfig {
  /** The build's environment (`import.meta.env`). No `VITE_SENTRY_DSN` there means no Sentry at all. */
  env: TelemetryEnv | Record<string, unknown>;
  /**
   * Where trace headers (`traceparent`, `sentry-trace`, `baggage`) may go: our own API only, as anchored patterns
   * (`apiTargets`). An empty list sends them nowhere.
   */
  propagateTo: RegExp[];
  /** Tags on every event, such as `ls.session_id`. */
  tags?: Record<string, string>;
}

const text = (v: unknown) => (typeof v === "string" && v.trim() !== "" ? v.trim() : undefined);

/** The DSN this build was given, or undefined. */
export const sentryDsn = (env: TelemetryConfig["env"]) => text((env as TelemetryEnv).VITE_SENTRY_DSN);

/** Traces sampled: 100% while traffic is low (design: "Sampling"); a build may set a lower rate. */
function tracesRate(env: TelemetryEnv): number {
  const n = Number(text(env.VITE_SENTRY_TRACES_SAMPLE_RATE) ?? "1");
  return Number.isFinite(n) && n >= 0 && n <= 1 ? n : 1;
}

/** Only the user agent of the page's own request is kept; its referer, cookies, query and body never are. */
function trimRequest(event: ErrorEvent): void {
  const r = event.request;
  if (!r) return;
  const agent = r.headers?.["User-Agent"] ?? r.headers?.["user-agent"];
  r.headers = agent ? { "User-Agent": agent } : {};
  delete r.cookies;
  delete r.data;
  delete r.query_string;
}

/** Adds `critical_flow` (from `withFlow`) and `trace_id` tags, then scrubs the whole event. */
function prepareEvent(event: ErrorEvent, hint: EventHint): ErrorEvent {
  const flow = flowOf(hint.originalException);
  const trace = event.contexts?.trace?.trace_id;
  event.tags = {
    ...event.tags,
    ...(flow ? { critical_flow: flow } : {}),
    ...(typeof trace === "string" && trace ? { trace_id: trace } : {}),
  };
  trimRequest(event);
  return scrubDeep(event);
}

/** Sentry's options for this build. `S` is the SDK module, passed in so a test can build them with a fake transport. */
export function sentryOptions(S: Sentry, config: TelemetryConfig): BrowserOptions {
  const env = config.env as TelemetryEnv;
  const tunnel = text(env.VITE_SENTRY_TUNNEL);
  const environment = text(env.VITE_SENTRY_ENVIRONMENT);
  const release = text(env.VITE_SENTRY_RELEASE);
  return {
    dsn: sentryDsn(env),
    ...(environment ? { environment } : {}),
    ...(release ? { release } : {}),
    ...(tunnel ? { tunnel } : {}),
    // SDK 11 replaced `sendDefaultPii` with `dataCollection`, which collects everything when unset. Nothing personal,
    // no headers, cookies, query strings or bodies.
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      genAI: { inputs: false, outputs: false },
      graphQL: { document: false, variables: false },
      databaseQueryData: false,
      stackFrameVariables: false,
    },
    integrations: [
      S.browserTracingIntegration(),
      S.replayIntegration({
        // Sentry's defaults, stated so they are never turned off: all text masked, inputs masked, media blocked.
        maskAllText: true,
        maskAllInputs: true,
        blockAllMedia: true,
        maskAttributes: ["title", "placeholder", "aria-label", "alt"],
        // Elements marked `data-sentry-block` (the kit's secret, reveal, copy and share-link parts) are blocked by
        // Sentry's default selector: an empty box of the same size, not even the value's length.
        // No request or response details or bodies, for any URL.
        networkDetailAllowUrls: [],
        networkCaptureBodies: false,
        // Uncompressed, so the transport can read and scrub every recording before it leaves.
        useCompression: false,
        beforeAddRecordingEvent: (event) => scrubDeep(event),
      }),
    ],
    tracesSampleRate: tracesRate(env),
    tracePropagationTargets: config.propagateTo,
    propagateTraceparent: true,
    // Replays only around an error: none for ordinary sessions, every session that hits an error.
    replaysSessionSampleRate: 0,
    replaysOnErrorSampleRate: 1.0,
    beforeSend: prepareEvent,
    beforeBreadcrumb: (breadcrumb) => scrubDeep(breadcrumb),
    // SDK 11 streams spans; `beforeSendTransaction` only runs with the old static lifecycle, so spans (page loads,
    // API calls) are scrubbed here: names and attributes lose query strings, fragments and secret shapes.
    beforeSendSpan: (span) => scrubDeep(span),
    transport: scrubbingTransport(S.makeFetchTransport),
  };
}

let loading: Promise<Sentry | undefined> | undefined;

/**
 * Starts Sentry when the build has a DSN; otherwise does nothing and loads nothing. Resolves true once it runs.
 * `load` is the SDK import, replaceable in tests.
 */
export function startTelemetry(
  config: TelemetryConfig,
  load: () => Promise<Sentry> = () => import("@sentry/react"),
): Promise<boolean> {
  if (!sentryDsn(config.env)) return Promise.resolve(false);
  loading ??= load().then(
    (S) => {
      S.init(sentryOptions(S, config));
      for (const [k, v] of Object.entries(config.tags ?? {})) S.setTag(k, v);
      return S;
    },
    () => undefined, // An SDK that fails to load (blocked, offline) leaves the page working.
  );
  return loading.then(Boolean);
}

/**
 * Reports an error that the page caught itself (an error boundary, a top-level catch). Does nothing without Sentry.
 * `componentStack` comes from React's error info.
 */
export function reportError(error: unknown, info?: { componentStack?: string | null }): void {
  void loading?.then((S) => {
    if (!S) return;
    if (info) S.captureReactException(error, { componentStack: info.componentStack ?? "" });
    else S.captureException(error);
  });
}
