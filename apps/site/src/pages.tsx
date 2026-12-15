import { StrictMode, useState } from "react";
import type { ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { ErrorBoundary, startTelemetry } from "@locksmith/browser-telemetry";
import { CrashScreen } from "./CrashScreen";
import { Closing, Join } from "./sections/Closing";
import { Nav } from "./sections/Nav";
import "./site.css";
import type { Joined } from "./Waitlist";

/**
 * Renders a page into #root, inside an error boundary. With VITE_SENTRY_DSN set at build time, errors and replays
 * around them go to Sentry (@locksmith/browser-telemetry); without it nothing loads or is sent. The site has no API of
 * its own in this repository (the waiting list endpoint lives elsewhere and does not accept trace headers), so trace
 * headers go nowhere.
 */
export function mount(page: ReactNode) {
  void startTelemetry({ env: import.meta.env, propagateTo: [] });
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <ErrorBoundary fallback={<CrashScreen />}>{page}</ErrorBoundary>
    </StrictMode>,
  );
}

/** A page of its own beside the home page: the same nav and footer around its sections. */
export function Subpage({ children }: { children: ReactNode }) {
  const [joined, setJoined] = useState<Joined | null>(null);
  return (
    <>
      <a href="#main" className="skip">
        Skip to the content
      </a>
      <Nav />
      <main id="main">
        {children}
        <Join joined={joined} onJoined={setJoined} />
      </main>
      <Closing />
    </>
  );
}
