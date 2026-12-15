import { Component } from "react";
import type { ErrorInfo, ReactNode } from "react";
import { reportError } from "./sentry";

export interface ErrorBoundaryProps {
  /** What shows in place of the tree once it throws: the app's own calm screen. */
  fallback: ReactNode;
  children?: ReactNode;
}

/**
 * The app's root error boundary. A render error shows `fallback` instead of a blank page, and is reported to Sentry
 * with its component stack when the build has Sentry (it does nothing more without it). Built on React's own boundary,
 * not Sentry's, so a build without a DSN never loads the SDK.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  override componentDidCatch(error: unknown, info: ErrorInfo): void {
    reportError(error, info);
  }

  override render(): ReactNode {
    return this.state.failed ? this.props.fallback : this.props.children;
  }
}
