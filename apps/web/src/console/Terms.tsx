// The terms of service, between sign-in and the console, on an install that has terms of its own (Locksmith Cloud:
// `LOCKSMITH_TERMS_VERSION`). The API says which version is current and which the user accepted (`GET /v1/me`);
// accepting records the version and the time (`POST /v1/me/terms`). A self-hosted install has none and shows nothing.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Link } from "@locksmith-hq/ui/link";
import { useId, useState } from "react";
import { CardPage } from "./EmailCode";

/** The terms as `GET /v1/me` gives them. */
export interface TermsState {
  version: string;
  url: string;
  accepted: boolean;
  accepted_version?: string | null;
  accepted_at?: string | null;
}

/** Between sign-in and the console: the user has not accepted the current terms. */
export function TermsPage({
  terms,
  accept,
  done,
  signOut,
}: {
  terms: TermsState;
  accept: (version: string) => Promise<unknown>;
  done: () => void;
  signOut: () => void;
}) {
  const id = useId();
  const [agreed, setAgreed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const changed = Boolean(terms.accepted_version);
  const submit = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await accept(terms.version);
      done();
    } catch (e) {
      // 409: the terms changed while the page was open. A reload shows the new version.
      const status = (e as { status?: number } | null)?.status;
      setError(
        status === 409
          ? "These terms have just changed. Reload the page to read the new version."
          : "Your acceptance could not be saved. Try again.",
      );
      setBusy(false);
    }
  };
  return (
    <CardPage
      title={changed ? "Our terms have changed" : "Terms of service"}
      lede={
        changed
          ? "Read the new version of the terms of service and accept it to continue."
          : "Read the terms of service and accept them to start using Locksmith."
      }
    >
      <div className="flex w-full items-start gap-3 text-left">
        <Checkbox id={id} checked={agreed} onCheckedChange={(on) => setAgreed(on === true)} className="mt-0.5" />
        <label htmlFor={id} className="text-sm leading-5">
          I have read and agree to the{" "}
          <Link href={terms.url} external>
            Terms of service
          </Link>
          .
        </label>
      </div>
      {error && (
        <Alert variant="destructive" className="text-left">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <Button size="lg" className="w-full" disabled={!agreed || busy} onClick={() => void submit()}>
        Accept and continue
      </Button>
      <Button variant="ghost" size="sm" onClick={signOut}>
        Sign out
      </Button>
    </CardPage>
  );
}
