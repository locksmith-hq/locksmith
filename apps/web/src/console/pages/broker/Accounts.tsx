// The accounts on a resource, and who may use them.
import { Empty, Head, Icon, plural, type PageProps } from "../../kit";
import { LEVEL, allowed, idOf, lastUsed, live, type Acct, type Level, useBroker } from "./sample";
import { useState } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../../Modal";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Dropdown, Option } from "../../../Dropdown";
import { Input } from "@locksmith-hq/ui/input";
import { WhoEditor } from "./parts";
import { removeAcct, setWho } from "./actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";

// ---- Accounts ----
export function Accounts({ say }: PageProps) {
  const [w, set] = useBroker();
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState<string[]>([]);
  const [err, setErr] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [who, setWhoDraft] = useState<string[]>([]);
  const [removing, setRemoving] = useState(false);
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const res = String(f.get("res"));
    const name = String(f.get("name")).trim().toLowerCase();
    if (w.accts.some((a) => a.id === `${name}@${res}`)) {
      setErr(`${res} already has an account called ${name}.`);
      return;
    }
    set((x) => ({
      ...x,
      accts: [...x.accts, { id: `${name}@${res}`, name, res, level: String(f.get("level")) as Level, who: draft }],
    }));
    say(`Added ${name} on ${res}`);
    closeAdd();
  };
  const closeAdd = () => {
    setAdding(false);
    setDraft([]);
    setErr("");
  };
  const open = (a: Acct) => {
    setEditing(a.id);
    setWhoDraft(a.who);
    setRemoving(false);
  };
  const edited = w.accts.find((a) => a.id === editing);
  const dropped = edited ? live(w).filter((s) => idOf(s) === editing && !allowed({ ...edited, who }, s.who)) : [];
  return (
    <section>
      <Head title="Accounts">
        <Button type="button" disabled={adding || w.res.length === 0} onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add account
        </Button>
      </Head>
      {adding && (
        <Modal wide onClose={closeAdd} label="Add an account">
          <form className="contents" onSubmit={add} aria-label="Add account">
            <ModalHeader>
              <ModalTitle>Add an account</ModalTitle>
              <ModalDescription>
                The broker generates the password and changes it after every session. Nobody is ever shown it.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <div className="br-start !mt-0">
                <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                  <span>
                    Resource
                    <RequiredMark />
                  </span>
                  <Dropdown aria-required name="res">
                    {w.res.map((r) => (
                      <Option key={r.name}>{r.name}</Option>
                    ))}
                  </Dropdown>
                </Label>
                <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                  <span>
                    Name
                    <RequiredMark />
                  </span>
                  <Input
                    name="name"
                    required
                    autoFocus
                    placeholder="readonly"
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={err ? true : undefined}
                    onChange={() => setErr("")}
                  />
                </Label>
                <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                  <span>
                    What it can do
                    <RequiredMark />
                  </span>
                  <Dropdown aria-required name="level" defaultValue="read">
                    {(Object.keys(LEVEL) as Level[]).map((l) => (
                      <Option key={l} value={l}>
                        {LEVEL[l]}
                      </Option>
                    ))}
                  </Dropdown>
                </Label>
              </div>
              {err && (
                <p className="hint !mt-0 !text-(--destructive-text)" role="alert">
                  {err}
                </p>
              )}
              <WhoEditor label="Who may use it" draft={draft} setDraft={setDraft} />
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={closeAdd}>
                Cancel
              </Button>
              <Button type="submit">Add account</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      {edited && (
        <Modal wide onClose={() => setEditing(null)} label={`Change access for ${edited.id}`}>
          <form
            className="contents"
            aria-label={`Change access for ${edited.id}`}
            onSubmit={(e) => {
              e.preventDefault();
              set((x) => setWho(x, edited.id, who));
              say(
                dropped.length
                  ? `Saved. Ended ${plural(dropped.length, "session")} for users who lost access.`
                  : `Updated ${edited.id}`,
              );
              setEditing(null);
            }}
          >
            <ModalHeader>
              <ModalTitle>
                Change access to <span className="mono">{edited.name}</span> on {edited.res}
              </ModalTitle>
              <ModalDescription>
                {LEVEL[edited.level]}. Whoever loses access is disconnected when you save.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-3 pb-2">
              <WhoEditor label="Users, groups and agents" draft={who} setDraft={setWhoDraft} />
              {dropped.length > 0 && (
                <p className="hint !mt-0 !text-(--warning-text)" role="status">
                  Saving ends {plural(dropped.length, "live session")}: {dropped.map((s) => s.who).join(", ")}.
                </p>
              )}
            </ModalBody>
            <ModalFooter>
              <Button
                variant="ghost"
                className="mr-auto text-(--destructive-text)"
                type="button"
                onClick={() => setRemoving(true)}
              >
                Remove account
              </Button>
              <Button variant="outline" type="button" onClick={() => setEditing(null)}>
                Cancel
              </Button>
              <Button type="submit">Save</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      <ConfirmDialog
        danger
        open={removing && !!edited}
        onClose={() => setRemoving(false)}
        onConfirm={() => {
          if (!edited) return;
          set((x) => removeAcct(x, edited.id));
          say(`Removed ${edited.id}`);
          setEditing(null);
        }}
        title={edited ? `Remove ${edited.id}?` : ""}
        confirmLabel="Remove account"
      >
        {edited &&
          `Ends ${plural(live(w).filter((s) => idOf(s) === edited.id).length, "live session")} and nobody can use ${edited.id} again. Recordings stay.`}
      </ConfirmDialog>
      {w.accts.length === 0 ? (
        <Empty icon="sessions">
          <b>No accounts.</b> Add an account to a resource so someone can connect to it.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Account</TableHead>
                <TableHead>Can do</TableHead>
                <TableHead>Who may use it</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {w.accts.map((a) => (
                <TableRow key={a.id}>
                  <TableCell>
                    <span className="strong mono">{a.name}</span>
                    <br />
                    <span className="text-muted-foreground small">on {a.res}</span>
                  </TableCell>
                  <TableCell>{LEVEL[a.level]}</TableCell>
                  <TableCell>
                    <ul className="br-who" aria-label={`Who may use ${a.id}`}>
                      {a.who.length ? a.who.map((p) => <li key={p}>{p}</li>) : <li>Nobody</li>}
                    </ul>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{lastUsed(w, a)}</TableCell>
                  <TableCell className="num">
                    <Button
                      variant="ghost"
                      size="sm"
                      type="button"
                      aria-haspopup="dialog"
                      aria-label={`Change access for ${a.id}`}
                      onClick={() => open(a)}
                    >
                      Change access
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <p className="hint br-note">
        <Icon name="lock" />
        <span>
          Passwords are generated by the broker, stored encrypted and changed after every session. They are typed into
          the connection for you and never appear on screen, in recordings or in logs.
        </span>
      </p>
    </section>
  );
}
