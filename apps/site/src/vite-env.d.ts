/// <reference types="vite/client" />
interface ImportMetaEnv {
  /** Where the waiting list form posts. Unset, the form says the list is not connected. */
  readonly VITE_WAITLIST_URL?: string;
  /** Sentry for the site (@locksmith/browser-telemetry): unset, nothing loads or is sent. */
  readonly VITE_SENTRY_DSN?: string;
  readonly VITE_SENTRY_ENVIRONMENT?: string;
  readonly VITE_SENTRY_RELEASE?: string;
  /** A same-origin path that forwards Sentry envelopes, so blockers do not drop them. */
  readonly VITE_SENTRY_TUNNEL?: string;
  readonly VITE_SENTRY_TRACES_SAMPLE_RATE?: string;
}
interface ImportMeta {
  readonly env: ImportMetaEnv;
}
