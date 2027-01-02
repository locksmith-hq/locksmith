// One secret: its value, versions and who may use it.
import { Badge } from "@locksmith-hq/ui/badge";
import type { Secret } from "./data";
import type { Db } from "./state";
import { useEffect, useState } from "react";
import { isLive, send, waitsForApproval, warmSeal } from "./live";
import { useBindings } from "./pages/bindings-data";
import { Icon, NOW, ago, sentForApproval } from "./kit";
import { SecretValueField, takeSecretValue } from "./SecretValueField";
import { DatabaseOfSecret } from "./DatabaseTest";
import { can } from "./permissions";
import { Button } from "@locksmith-hq/ui/button";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { plural } from "./time";
import { Trash2 } from "lucide-react";

export type DetailStep = "rotate";

/** A secret's current version; one made without a value (through the hub MCP) has none yet. */
export const Version = ({ n }: { n: number }) =>
  n > 0 ? (
    <span className="mono">v{n}</span>
  ) : (
    <Badge variant="outline" title="Add a version to give it a value">
      No value yet
    </Badge>
  );

/** A secret's row, opened: its versions, a new version, and delete. Never a value: nobody can read one back here. */
export function SecretDetail({
  s,
  db,
  canEdit,
  start,
  patch,
  onDelete,
  onShare,
}: {
  s: Secret;
  db: Db;
  canEdit: boolean;
  start?: DetailStep;
  patch: (f: (s: Secret) => Secret) => void;
  onDelete: () => void;
  /** Share the current version by link: owners, admins and the project's admins only. */
  onShare?: () => void;
}) {
  const [rotating, setRotating] = useState(canEdit && start === "rotate");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();
  // From the API when it answers; until then (and on sample data) the versions the row already knows.
  const [versions, setVersions] = useState<{ version: number; at: number | null }[] | null>(null);
  useEffect(() => {
    if (!isLive()) return;
    let on = true;
    send((r) => r.versions(s.project, s.env, s.id)).then(
      (v) => on && v && setVersions(v),
      () => undefined,
    );
    return () => {
      on = false;
    };
  }, [s.project, s.env, s.id]);
  // The sealer and the environment's seal key load while the value is pasted, so Save only waits for the write.
  useEffect(() => {
    if (rotating) warmSeal(s.project, s.env);
  }, [rotating, s.project, s.env]);

  const shown =
    versions ??
    Array.from({ length: s.version }, (_, i) => ({
      version: s.version - i,
      at: i ? null : s.updated,
    }));
  const next = s.version + 1;
  const [bindings] = useBindings();
  const database = bindings.find((b) => b.kind === "pg" && b.spec.secret_id === s.id);
  // "Restore this version": the older value comes back as a new version on top; nothing is rewritten.
  const [restoring, setRestoring] = useState<number | null>(null);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreError, setRestoreError] = useState<string>();
  const closeRestore = () => {
    if (restoreBusy) return;
    setRestoring(null);
    setRestoreError(undefined);
  };
  const restore = (from: number) => {
    setRestoreBusy(true);
    setRestoreError(undefined);
    send((r) => r.restoreVersion(s.project, s.env, s.id, from)).then(
      (version) => {
        const v = version ?? next;
        patch((x) => ({ ...x, version: v, updated: NOW }));
        setVersions((vs) => (vs ? [{ version: v, at: NOW }, ...vs.filter((x) => x.version !== v)] : vs));
        setRestoreBusy(false);
        setRestoring(null);
        db.say(`${s.name} is now v${v}, with the value of v${from}`);
      },
      (err: Error) => {
        setRestoreBusy(false);
        if (waitsForApproval(err)) {
          setRestoring(null);
          sentForApproval(`v${from} of ${s.name} comes back`, s.project);
          return;
        }
        setRestoreError(`v${from} was not restored: ${err.message}`);
      },
    );
  };

  const save = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (saving) return;
    // Read once, sent once, and the field is cleared now: the console never keeps what was typed.
    const form = e.currentTarget;
    const value = takeSecretValue(form);
    if (!value) {
      setError("Paste the new value first.");
      form.querySelector("textarea")?.focus();
      return;
    }
    setError(undefined);
    setSaving(true);
    send((r) => r.newVersion(s.project, s.env, s.id, s.version, value)).then(
      (version) => {
        const v = version ?? next;
        patch((x) => ({ ...x, version: v, updated: NOW }));
        setVersions((vs) => (vs ? [{ version: v, at: NOW }, ...vs.filter((x) => x.version !== v)] : vs));
        setSaving(false);
        setRotating(false);
        db.say(`${s.name} is now v${v}`);
      },
      (err: Error) => {
        setSaving(false);
        if (waitsForApproval(err)) {
          setRotating(false);
          sentForApproval(`${s.name} gets its new value`, s.project);
          return;
        }
        setError(`v${next} was not saved: ${err.message} Paste the value again to retry.`);
      },
    );
  };

  return (
    <div className="flex flex-col gap-5 bg-muted/40 px-6 py-5">
      {database && <DatabaseOfSecret b={database} canTest={can("bindings.manage")} />}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="m-0 text-sm font-semibold">Versions</h3>
          <p className="m-0 text-[13px] text-muted-foreground">
            Agents get the current version unless they ask for an older one by number. Older versions are kept.
          </p>
        </div>
        <div className="flex gap-2">
          {onShare && (
            <Button variant="outline" size="sm" type="button" onClick={onShare}>
              <Icon name="share" />
              Share by link
            </Button>
          )}
          {canEdit && !rotating && (
            <Button variant="outline" size="sm" type="button" onClick={() => setRotating(true)}>
              <Icon name="rotate" />
              New version
            </Button>
          )}
        </div>
      </div>

      {rotating && (
        <Modal
          onClose={() => {
            if (saving) return;
            setRotating(false);
            setError(undefined);
          }}
        >
          <form
            noValidate
            className="contents"
            onSubmit={save}
            aria-label={`New version of ${s.name}`}
            aria-busy={saving}
          >
            <ModalHeader icon={<Icon name="key" />}>
              <ModalTitle>New version of {s.name}</ModalTitle>
              <ModalDescription>
                Saved as v{next} in {s.env}, the new current version. v{s.version} and every older version stay in the
                history, and agents get v{next} from their next call.
              </ModalDescription>
            </ModalHeader>
            <ModalBody>
              <SecretValueField
                label={`Value for v${next}`}
                placeholder="Paste the new value"
                error={error}
                busy={saving}
                autoFocus
                onEdit={() => error && setError(undefined)}
              />
            </ModalBody>
            <ModalFooter>
              <Button
                variant="ghost"
                type="button"
                disabled={saving}
                onClick={() => {
                  setRotating(false);
                  setError(undefined);
                }}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={saving}>
                {saving && <Spinner />}
                {saving ? `Saving v${next}…` : `Save v${next}`}
              </Button>
            </ModalFooter>
          </form>
        </Modal>
      )}

      {restoring !== null && (
        <Modal onClose={closeRestore}>
          <ModalHeader icon={<Icon name="key" />}>
            <ModalTitle>
              Restore v{restoring} of {s.name}
            </ModalTitle>
            <ModalDescription>
              The value of v{restoring} is saved again as v{next}, the new current version. v{s.version} and every older
              version stay in the history.
            </ModalDescription>
          </ModalHeader>
          <ModalBody className="grid gap-3 text-[13px]">
            <p className="m-0 text-muted-foreground">
              Agents get v{next} from now on, unless they ask for a version by number. The value is never shown, and the
              restore is recorded in Activity.
            </p>
            {restoreError && (
              <p role="alert" className="m-0 text-destructive">
                {restoreError}
              </p>
            )}
          </ModalBody>
          <ModalFooter>
            <Button variant="outline" type="button" disabled={restoreBusy} onClick={closeRestore}>
              Cancel
            </Button>
            <Button type="button" disabled={restoreBusy} onClick={() => restore(restoring)}>
              {restoreBusy && <Spinner />}
              {restoreBusy ? `Restoring as v${next}…` : `Restore as v${next}`}
            </Button>
          </ModalFooter>
        </Modal>
      )}

      <ol className="m-0 list-none overflow-hidden rounded-lg border border-border bg-card p-0">
        {shown.slice(0, 5).map((v, i) => (
          <li
            key={v.version}
            className="flex min-h-11 items-center gap-3 border-t border-border px-4 text-[13px] first:border-t-0"
          >
            <span className="mono w-10 font-semibold">v{v.version}</span>
            {i === 0 ? <Badge variant="secondary">Current</Badge> : null}
            <span className="ml-auto text-muted-foreground">
              {v.at !== null ? `Saved ${ago(v.at)}` : isLive() ? "" : "Earlier"}
            </span>
            {canEdit && i > 0 && (
              <Button
                variant="ghost"
                size="sm"
                type="button"
                aria-label={`Restore v${v.version}`}
                onClick={() => setRestoring(v.version)}
              >
                <Icon name="rotate" />
                Restore
              </Button>
            )}
          </li>
        ))}
        {shown.length > 5 && (
          <li className="border-t border-border px-4 py-2.5 text-[13px] text-muted-foreground">
            And {plural(shown.length - 5, "older version")}.
          </li>
        )}
      </ol>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
        <p className="m-0 flex items-center gap-2 text-[13px] text-muted-foreground">
          <Icon name="lock" />
          Nobody can read a value back here, not you and not an agent. It can only be replaced.
        </p>
        {canEdit && (
          <Button variant="ghost" size="sm" type="button" className="text-(--destructive-text)" onClick={onDelete}>
            <Trash2 />
            Delete secret
          </Button>
        )}
      </div>
    </div>
  );
}
