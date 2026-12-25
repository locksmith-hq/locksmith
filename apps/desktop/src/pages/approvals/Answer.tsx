// The open request until it is answered, then what became of it. Give it the request's id as its key, so that an answer is
// never shown on another request.
import { useState } from "react";
import { Request } from "./Request";
import { title, type Approval } from "./words";

interface Props {
  approval: Approval;
  /** Whether it still waits: someone else may have answered it. */
  waits: boolean;
  onBusy?: (busy: boolean) => void;
  onDone: () => void;
}

export function Answer({ approval, waits, onBusy = () => {}, onDone }: Props) {
  const [answer, setAnswer] = useState("");
  const said = answer || (waits ? "" : "This request is no longer waiting.");
  if (!said) {
    return (
      <Request
        approval={approval}
        onBusy={onBusy}
        onAnswer={(text) => {
          setAnswer(text);
          onDone();
        }}
      />
    );
  }
  return (
    <>
      <p className="text-sm wrap-anywhere text-muted-foreground">{title(approval)}</p>
      <p role="status" className="font-semibold">
        {said}
      </p>
    </>
  );
}
