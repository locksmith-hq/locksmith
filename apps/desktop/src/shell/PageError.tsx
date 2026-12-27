import { Component, type ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";

/** Keeps a page that breaks while it draws from taking the whole window with it. */
export class PageError extends Component<{ children: ReactNode }, { broke: boolean }> {
  override state = { broke: false };
  static getDerivedStateFromError() {
    return { broke: true };
  }
  override render() {
    if (!this.state.broke) return this.props.children;
    return (
      <EmptyState
        kind="error"
        title="This page could not be shown"
        action={
          <Button type="button" onClick={() => this.setState({ broke: false })}>
            Try again
          </Button>
        }
      >
        The other pages still work.
      </EmptyState>
    );
  }
}
