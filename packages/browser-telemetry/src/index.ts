// Browser telemetry for the console (apps/web) and the website (apps/site): Sentry behind a build-time DSN, the
// secret scrubber every report passes, the console's session id and the critical-flow tag (observability design:
// "End-to-end tracing", "Secret redaction" and "Session Replay in the console").
export { REDACTED, scrubDeep, scrubText, stripUrl } from "./scrub";
export { apiTargets, sessionBaggageFetch, sessionId, SESSION_BAGGAGE_KEY } from "./session";
export { flowOf, withFlow } from "./flow";
export { reportError, sentryDsn, startTelemetry } from "./sentry";
export type { TelemetryConfig, TelemetryEnv } from "./sentry";
export { ErrorBoundary } from "./boundary";
export type { ErrorBoundaryProps } from "./boundary";
