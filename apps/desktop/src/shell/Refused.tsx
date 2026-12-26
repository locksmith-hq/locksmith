import { useState } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import type { Gate, Session } from "../lib/bridge";
import { EntryCard } from "./EntryCard";
import { Others, SignOut } from "./ways-out";

interface Props {
  gate: Exclude<Gate, { why: "code" }>;
  session: Session;
  /** Another workspace was opened, which may let them in. */
  onSession: (s: Session) => void;
  /** Read what was refused again. */
  again: () => void;
}

/** The whole window while the workspace does not accept this way to sign in, or this network: why, and the ways out. */
export function Refused({ gate, session, onSession, again }: Props) {
  const [failed, setFailed] = useState("");
  const network = gate.why === "network";
  return (
    <EntryCard title={network ? "Not available from this network" : "Sign in another way"}>
      <p className="text-sm text-muted-foreground">{gate.message}</p>
      {failed && (
        <Alert variant="destructive" className="text-left">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
      <div className="flex w-full flex-col gap-2.5">
        {network && (
          <Button type="button" size="lg" className="w-full" onClick={again}>
            Try again
          </Button>
        )}
        <SignOut size="lg" variant={network ? "outline" : "default"} className="w-full" onFail={setFailed} />
      </div>
      <Others session={session} onSession={onSession} />
    </EntryCard>
  );
}
