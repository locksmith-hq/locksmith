// Starting a session.
import { NOW, type PageProps } from "../../kit";
import { H, LEVEL, ME, allowed, cmdOf, needsApproval, sl, useBroker, whoOptions } from "./sample";
import { useState } from "react";
import { openSession } from "./actions";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../../Modal";
import { Check } from "lucide-react";
import { CommandBox } from "./parts";
import { Button } from "@locksmith-hq/ui/button";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Dropdown, Option } from "../../../Dropdown";
import { Input } from "@locksmith-hq/ui/input";

// ---- Start a session: pick who, resource, an allowed account and a reason ----
export function StartPanel({ onClose, say }: { onClose: () => void; say: PageProps["say"] }) {
  const [w, set] = useBroker();
  const [who, setWho] = useState(ME);
  const [res, setRes] = useState(w.res[0]?.name ?? "");
  const [pick, setPick] = useState("");
  const [reason, setReason] = useState("");
  const [done, setDone] = useState<{ kind: "open"; id: string; cmd: string } | { kind: "ask" } | null>(null);
  const r = w.res.find((x) => x.name === res);
  const options = w.accts.filter((a) => a.res === res && allowed(a, who));
  const chosen = options.find((a) => a.id === pick) ?? options[0];
  const ask = r ? needsApproval(w.cfg, r) : false;
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!chosen || !r || r.problem) return;
    if (ask) {
      set((x) => ({
        ...x,
        seq: x.seq + 1,
        reqs: [
          ...x.reqs,
          { id: `req_${x.seq}`, who, acct: chosen.id, reason: reason.trim(), asked: NOW, status: "waiting" },
        ],
      }));
      setDone({ kind: "ask" });
      say(`Asked for approval to use ${chosen.id}`);
    } else {
      setDone({
        kind: "open",
        id: `ses_9${String(w.seq).padStart(2, "0")}`,
        cmd: cmdOf({ acct: chosen.name, res: chosen.res }),
      });
      set((x) => openSession(x, who, chosen.id, reason.trim(), "Not needed"));
      say(`Session opened on ${chosen.res}`);
    }
  };
  if (done) {
    return (
      <Modal onClose={onClose} label={done.kind === "open" ? `Session ${done.id} is open` : "Waiting for approval"}>
        {done.kind === "open" ? (
          <>
            <ModalHeader icon={<Check />} iconTone="success">
              <ModalTitle>Session {done.id} is open</ModalTitle>
              <ModalDescription>
                Run this in a terminal to connect. The password is never shown: the broker types it in for you.
              </ModalDescription>
            </ModalHeader>
            <ModalBody>
              <CommandBox cmd={done.cmd} say={say} />
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={onClose}>
                Close
              </Button>
              <Button asChild>
                <a href={sl(done.id)}>Open session</a>
              </Button>
            </ModalFooter>
          </>
        ) : (
          <>
            <ModalHeader>
              <ModalTitle>Waiting for approval</ModalTitle>
              <ModalDescription>
                Your request is in the “Approval requests” list on Sessions. A second user approves it, and then the
                session opens.
              </ModalDescription>
            </ModalHeader>
            <ModalFooter>
              <Button type="button" onClick={onClose}>
                See the request
              </Button>
            </ModalFooter>
          </>
        )}
      </Modal>
    );
  }
  return (
    <Modal wide onClose={onClose} label="Start a session">
      <form className="contents" onSubmit={submit} aria-label="Start a session">
        <ModalHeader>
          <ModalTitle>Start a session</ModalTitle>
          <ModalDescription>Every session is recorded. The account's password is typed in for you.</ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-3">
          <div className="br-start !mt-0">
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              <span>
                Who
                <RequiredMark />
              </span>
              <Dropdown aria-required value={who} onChange={(e) => setWho(e)}>
                {whoOptions.map((p) => (
                  <Option key={p}>{p}</Option>
                ))}
              </Dropdown>
            </Label>
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              <span>
                Resource
                <RequiredMark />
              </span>
              <Dropdown aria-required value={res} onChange={(e) => setRes(e)}>
                {w.res.map((x) => (
                  <Option key={x.name}>{x.name}</Option>
                ))}
              </Dropdown>
            </Label>
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              <span>
                Account
                <RequiredMark />
              </span>
              <Dropdown
                aria-required
                value={chosen?.id ?? ""}
                disabled={options.length === 0}
                onChange={(e) => setPick(e)}
              >
                {options.map((a) => (
                  <Option key={a.id} value={a.id}>
                    {a.name} ({LEVEL[a.level].toLowerCase()})
                  </Option>
                ))}
              </Dropdown>
            </Label>
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full br-reason">
              <span>
                Reason
                <RequiredMark />
              </span>
              <Input
                value={reason}
                required
                onChange={(e) => setReason(e.target.value)}
                placeholder="Why this session is needed"
                autoComplete="off"
              />
            </Label>
          </div>
          {!r && <p className="hint">Add a resource first, so there is something to connect to.</p>}
          {r && options.length === 0 && (
            <p className="hint">
              {who} has no account on {res}. Ask an admin to add {who} to one of its accounts under{" "}
              <a
                className="ml-auto cursor-pointer rounded-sm py-0.5 text-[13px] font-semibold text-[var(--brand-text)] underline decoration-1 underline-offset-[3px] hover:decoration-2"
                href={`${H}/accounts`}
              >
                Accounts
              </a>
              , or pick another resource.
            </p>
          )}
          {r?.problem && (
            <p className="hint !text-(--warning-text)">
              {res} cannot be reached right now ({r.problem}), so a session cannot open. Fix the connection first.
            </p>
          )}
          {chosen && !r?.problem && (
            <p className="hint">
              {ask
                ? `${res} needs approval (${w.cfg.approval.toLowerCase()}). This sends a request and nothing connects until a second user approves.`
                : "No approval is needed. The session opens at once and is recorded."}
            </p>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={!chosen || !r || !!r.problem}>
            {ask ? "Ask for approval" : "Start session"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
