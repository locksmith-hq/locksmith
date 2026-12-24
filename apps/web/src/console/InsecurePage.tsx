import { EmptyState } from "@locksmith-hq/ui/empty-state";

/**
 * What the console shows on a plain http address other than localhost. Browsers keep the cryptography that signs users in
 * and seals secrets for secure addresses, so nothing here could work.
 */
export function InsecurePage() {
  return (
    <main className="grid min-h-svh place-items-center bg-background p-6">
      <EmptyState kind="error" title="Open Locksmith over https" className="max-w-md">
        This address uses plain http. Browsers allow signing in and sealing secrets only over https, or on localhost. If
        you run this server, put it behind a reverse proxy that serves https and set{" "}
        <span className="font-mono">LOCKSMITH_URL</span> to that address.
      </EmptyState>
    </main>
  );
}
