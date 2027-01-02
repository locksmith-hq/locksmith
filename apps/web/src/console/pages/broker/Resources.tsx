// Databases and servers that users may reach.
import { Empty, Head, Icon, plural, type PageProps } from "../../kit";
import { kinds, live, type Kind, useBroker } from "./sample";
import { useState } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../../Modal";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../../../Dropdown";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Health } from "./parts";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { removeRes } from "./actions";

// ---- Resources ----
export function Resources({ say }: PageProps) {
  const [w, set] = useBroker();
  const [kind, setKind] = useState<Kind | "All">("All");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const shown = w.res.filter((r) => kind === "All" || r.kind === kind);
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const name = String(f.get("name")).trim().toLowerCase();
    if (w.res.some((r) => r.name === name)) {
      setErr(`There is already a resource called ${name}.`);
      return;
    }
    set((x) => ({
      ...x,
      res: [...x.res, { name, kind: String(f.get("kind")) as Kind, where: String(f.get("where")).trim() }],
    }));
    say(`Added ${name}`);
    close();
  };
  const close = () => {
    setAdding(false);
    setErr("");
  };
  return (
    <section>
      <Head title="Resources">
        <Button type="button" disabled={adding} onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add resource
        </Button>
      </Head>
      {adding && (
        <Modal onClose={close} label="Add a resource">
          <form className="contents" onSubmit={add} aria-label="Add resource">
            <ModalHeader>
              <ModalTitle>Add a resource</ModalTitle>
              <ModalDescription>
                The broker connects from inside your network, so the resource needs no public address.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Name
                  <RequiredMark />
                </span>
                <Input
                  name="name"
                  required
                  autoFocus
                  placeholder="reports-db"
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={err ? true : undefined}
                  onChange={() => setErr("")}
                />
              </Label>
              {err && (
                <p className="hint !mt-0 !text-(--destructive-text)" role="alert">
                  {err}
                </p>
              )}
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Kind
                  <RequiredMark />
                </span>
                <Dropdown aria-required name="kind">
                  {kinds.map((k) => (
                    <Option key={k}>{k}</Option>
                  ))}
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Where it is
                  <RequiredMark />
                </span>
                <Input name="where" required placeholder="Production · eu-west-1" autoComplete="off" />
              </Label>
              <p className="hint !mt-0">
                Start the place with “Production” or “Staging” so approval rules apply. Add an account next, so someone
                can connect.
              </p>
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Add resource</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(kind)} aria-label="Kind">
          {(["All", ...kinds] as const).map((k) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setKind(k)}>
              {k}
              <span className="n">{k === "All" ? w.res.length : w.res.filter((r) => r.kind === k).length}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {shown.length === 0 ? (
        <Empty icon="db">
          <b>{kind === "All" ? "No resources yet." : `No ${kind} resources.`}</b> Add a database or server so the broker
          can open sessions to it.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table className="br-res">
            <TableHeader>
              <TableRow>
                <TableHead>Resource</TableHead>
                <TableHead>Kind</TableHead>
                <TableHead className="num">Accounts</TableHead>
                <TableHead className="num">Live now</TableHead>
                <TableHead>Health</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((r) => {
                const accts = w.accts.filter((a) => a.res === r.name).length;
                const n = live(w).filter((s) => s.res === r.name).length;
                return (
                  <TableRow key={r.name}>
                    <TableCell>
                      <span className="strong">{r.name}</span>
                      <span className="br-sub">{r.where}</span>
                    </TableCell>
                    <TableCell>{r.kind}</TableCell>
                    <TableCell className="num">{accts}</TableCell>
                    <TableCell className="num">
                      {n > 0 ? (
                        <span className="br-live">
                          <i />
                          {n}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">0</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <Health r={r} />
                      {r.fix && <p className="br-fix text-muted-foreground small">{r.fix}</p>}
                    </TableCell>
                    <TableCell className="num">
                      <RowActions
                        name={r.name}
                        actions={[{ label: "Remove", run: () => setRemoving(r.name), danger: true }]}
                      />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={() => {
          if (!removing) return;
          set((x) => removeRes(x, removing));
          say(`Removed ${removing}`);
        }}
        title={removing ? `Remove ${removing}?` : ""}
        confirmLabel="Remove"
      >
        {removing &&
          `Removing ${removing} deletes ${plural(
            w.accts.filter((a) => a.res === removing).length,
            "account",
          )} from the broker and ends ${plural(
            live(w).filter((s) => s.res === removing).length,
            "live session",
          )} at once. Past recordings are kept.`}
      </ConfirmDialog>
    </section>
  );
}
