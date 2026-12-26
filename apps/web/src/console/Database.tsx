// A PostgreSQL database agents query without holding its password. The password is saved sealed, like any secret; a
// binding says which server, database and user it is for, and agents name the database by that binding.
import { FieldDescription } from "@locksmith-hq/ui/field";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { type FormEvent, useRef, useState } from "react";
import { DatabaseAddress, DatabaseOptions, DatabaseUser } from "./DatabaseFields";
import { FormSteps } from "./FormSteps";
import { send } from "./live";
import { Modal, ModalDescription, ModalTitle } from "./Modal";
import {
  type Binding,
  type Fields,
  blankFields,
  databaseProblems,
  fromDatabaseUrl,
  slug,
  specOf,
  uniqueName,
  useBindings,
} from "./pages/bindings-data";
import { SecretValueField, takeSecretValue } from "./SecretValueField";

type Name = "host" | "port" | "database" | "login";

export function AddDatabase({
  project,
  env,
  taken,
  onAdded,
  onClose,
}: {
  project: string;
  env: string;
  taken: string[];
  /** `id` is none on sample data; `waits` when the password is only saved once someone approves it. */
  onAdded: (name: string, id: string | undefined, waits: boolean) => void;
  onClose: () => void;
}) {
  const [bindings, setBindings] = useBindings();
  const [typed, setTyped] = useState("");
  const [f, setF] = useState<Fields>(() => ({ ...blankFields(), kind: "pg", host: "", port: "5432" }));
  const set = (p: Partial<Fields>) => setF((x) => ({ ...x, ...p }));
  const [tried, setTried] = useState<string[]>([]);
  const [noPassword, setNoPassword] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();
  const box = useRef<HTMLDivElement>(null);
  const password = () => box.current?.querySelector<HTMLTextAreaElement>("textarea[name=value]");

  const name = keyName(typed);
  const badName = !name || /^\d/.test(name) || taken.includes(name);
  const bindingName = uniqueName(
    slug(name),
    bindings.map((b) => b.name),
  );
  const errs = databaseProblems(f);
  const err = (k: Name) => (tried.includes(k) ? errs[k] : undefined);
  const passes = (...names: Name[]) => {
    setTried((t) => [...new Set([...t, ...names])]);
    return !names.some((k) => errs[k]);
  };
  const paste = (url: string) => {
    const found = fromDatabaseUrl(url);
    if (!found) return setTried((t) => [...t, "host"]);
    set(found.fields);
    // The password goes straight to its own field and is never in React state.
    const field = password();
    if (field && found.password) {
      field.value = found.password;
      field.dispatchEvent(new Event("input", { bubbles: true }));
    }
  };

  const save = (e: FormEvent<HTMLFormElement>) => {
    if (saving) return;
    const value = takeSecretValue(e.currentTarget);
    setSaving(true);
    setError(undefined);
    const { secret_id: _, ...spec } = specOf(f);
    send((r) =>
      r.addWithBinding(project, env, name, value, {
        kind: "pg",
        name: bindingName,
        spec,
      } as Parameters<typeof r.addWithBinding>[4]),
    ).then(
      (saved) => {
        const b: Binding = saved
          ? { ...saved.binding, source: "manual" }
          : { id: `local-${Date.now()}`, kind: "pg", name: bindingName, spec, source: "manual" };
        setBindings((l) => [...l, b]);
        onAdded(name, saved?.id, saved?.waits ?? false);
      },
      (e: Error) => {
        setSaving(false);
        setError(`${name} was not added: ${e.message.replace(/\.$/, "")}. Enter the password again.`);
      },
    );
  };

  return (
    <Modal onClose={() => !saving && onClose()} wide>
      <FormSteps
        label="Add a database"
        header={
          <>
            <ModalTitle>Add a PostgreSQL database to {env}</ModalTitle>
            <ModalDescription>
              Agents run queries on it through Locksmith, which signs in for them. No agent ever has the password.
            </ModalDescription>
          </>
        }
        submit="Add database"
        busy={saving}
        busyLabel="Adding…"
        error={error}
        onSubmit={save}
        steps={[
          {
            name: "Database",
            check: () => passes("host", "port", "database") && !badName,
            body: (
              <>
                <KeyNameField
                  inert={saving}
                  value={typed}
                  onValueChange={setTyped}
                  placeholder="Orders database"
                  environment={env}
                  taken={saving ? [] : taken}
                />
                <DatabaseAddress id="db" f={f} set={set} err={err} onUrl={paste} />
                {!badName && <FieldDescription>Agents ask for it as {bindingName}.</FieldDescription>}
              </>
            ),
          },
          {
            name: "Sign-in",
            check: () => {
              const missing = !password()?.value.trim();
              setNoPassword(missing);
              return passes("login") && !missing;
            },
            body: (
              <div ref={box} className="contents">
                <DatabaseUser id="db" f={f} set={set} err={err} />
                <SecretValueField
                  label="Password"
                  placeholder="Paste the password"
                  busy={saving}
                  error={noPassword ? "Enter the user's password." : undefined}
                  onEdit={() => setNoPassword(false)}
                />
                <DatabaseOptions id="db" f={f} set={set} />
              </div>
            ),
          },
        ]}
      />
    </Modal>
  );
}
