// An SSH server agents log in to without holding its key. The key is made in this browser (or pasted) and saved sealed,
// like any secret; a binding says which server and user it is for. The gateway signs a login only after the server proved
// that it has the saved server key, so that key is asked for here and never guessed.
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { FieldDescription, FieldError } from "@locksmith-hq/ui/field";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { useEffect, useState } from "react";
import { FormSteps } from "./FormSteps";
import { loadSealer, send } from "./live";
import { KeyField, ServerFields } from "./SshFields";
import { Modal, ModalDescription, ModalTitle } from "./Modal";
import {
  type Binding,
  type Fields,
  blankFields,
  slug,
  specOf,
  sshProblems,
  uniqueName,
  useBindings,
} from "./pages/bindings-data";

type Set = (p: Partial<Fields>) => void;

/** A command or a line to copy, on one line of its own. */
function Line({ value, label }: { value: string; label: string }) {
  return (
    <span className="flex min-w-0 items-center gap-1 rounded-md border bg-muted/40 pl-2.5 text-foreground">
      <code className="min-w-0 flex-1 truncate font-mono text-xs">{value}</code>
      <CopyButton value={value} label={label} />
    </span>
  );
}

type Key = Awaited<ReturnType<Awaited<ReturnType<typeof loadSealer>>["newSshKey"]>>;

/** Names the server, takes its key, and makes or takes the key agents log in with. */
export function AddSshServer({
  project,
  env,
  taken,
  onAdded,
  onClose,
}: {
  project: string;
  env: string;
  taken: string[];
  /** `id` is none on sample data; `waits` when the key is only saved once someone approves it. */
  onAdded: (name: string, id: string | undefined, waits: boolean) => void;
  onClose: () => void;
}) {
  const [bindings, setBindings] = useBindings();
  const [typed, setTyped] = useState("");
  const [f, setF] = useState<Fields>(() => ({ ...blankFields(), kind: "ssh", host: "" }));
  const set: Set = (p) => setF((x) => ({ ...x, ...p }));
  const [tried, setTried] = useState<string[]>([]);
  const [from, setFrom] = useState<"new" | "own">("new");
  const [made, setMade] = useState<Key>();
  const [unmade, setUnmade] = useState(false);
  const [pasted, setPasted] = useState("");
  const [own, setOwn] = useState<Key | string>();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();

  useEffect(() => {
    let on = true;
    loadSealer()
      .then((s) => s.newSshKey())
      .then(
        (k) => on && setMade(k),
        () => on && setUnmade(true),
      );
    return () => {
      on = false;
    };
  }, []);
  const paste = (text: string) => {
    setPasted(text);
    setOwn(undefined);
    if (!text.trim()) return;
    loadSealer()
      .then((s) => s.readSshKey(text))
      .then(setOwn, (e: Error) => setOwn(OWN_ERROR[e.message] ?? "That key could not be read."));
  };

  const name = keyName(typed);
  const badName = !name || /^\d/.test(name) || taken.includes(name);
  const key = from === "new" ? made : typeof own === "object" ? own : undefined;
  const errs = sshProblems({ ...f, publicKey: key?.publicKey ?? "" });
  const err = (k: "host" | "port" | "login" | "hostKey") => (tried.includes(k) ? errs[k] : undefined);
  const passes =
    (...names: ("host" | "port" | "login" | "hostKey")[]) =>
    () => {
      setTried((t) => [...new Set([...t, ...names])]);
      return !names.some((k) => errs[k]) && !(names.includes("host") && badName);
    };
  const ownError = typeof own === "string" ? own : tried.includes("own") && !key ? "Paste the private key." : undefined;
  const who = `${f.login.trim() || "the user"} on ${f.host.trim() || "the server"}`;

  const save = () => {
    if (saving || !key) return;
    setSaving(true);
    setError(undefined);
    const { secret_id: _, ...spec } = specOf({ ...f, publicKey: key.publicKey });
    const bindingName = uniqueName(
      slug(name),
      bindings.map((b) => b.name),
    );
    send((r) =>
      r.addWithBinding(project, env, name, key.file, {
        kind: "ssh",
        name: bindingName,
        spec,
      } as Parameters<typeof r.addWithBinding>[4]),
    ).then(
      (saved) => {
        const b: Binding = saved
          ? { ...saved.binding, source: "manual" }
          : { id: `local-${Date.now()}`, kind: "ssh", name: bindingName, spec, source: "manual" };
        setBindings((l) => [...l, b]);
        onAdded(name, saved?.id, saved?.waits ?? false);
      },
      (e: Error) => {
        setSaving(false);
        setError(`${name} was not added: ${e.message}`);
      },
    );
  };

  return (
    <Modal onClose={() => !saving && onClose()} wide>
      <FormSteps
        label="Add an SSH server"
        header={
          <>
            <ModalTitle>Add an SSH server to {env}</ModalTitle>
            <ModalDescription>
              Agents log in with smith ssh. Locksmith signs each login, and no agent ever has the key.
            </ModalDescription>
          </>
        }
        submit="Add server"
        busy={saving}
        busyLabel="Adding…"
        error={error}
        onSubmit={save}
        steps={[
          {
            name: "Server",
            check: passes("host", "port", "login"),
            body: (
              <>
                <KeyNameField
                  inert={saving}
                  value={typed}
                  onValueChange={setTyped}
                  placeholder="Web server 1"
                  environment={env}
                  taken={saving ? [] : taken}
                />
                <ServerFields id="ssh" f={f} set={set} err={err} />
                <FieldDescription>
                  Use a separate user for agents, with only the rights they need: an agent can do whatever that user
                  can.
                </FieldDescription>
              </>
            ),
          },
          {
            name: "Server key",
            check: passes("hostKey"),
            body: (
              <>
                <KeyField
                  id="ssh-host-key"
                  label="The server's public key"
                  value={f.hostKey}
                  error={err("hostKey")}
                  hint="Locksmith signs a login only for the server that has this key."
                  onChange={(hostKey) => set({ hostKey })}
                />
                <div className="grid grid-cols-[minmax(0,1fr)] gap-1.5 text-[13px] text-muted-foreground">
                  To get it, run this on the server:
                  <Line value="cat /etc/ssh/ssh_host_ed25519_key.pub" label="command for the server" />
                </div>
                <div className="grid grid-cols-[minmax(0,1fr)] gap-1.5 text-[13px] text-muted-foreground">
                  Or this from a network you trust, which takes whatever key answers:
                  <Line
                    value={`ssh-keyscan -t ed25519 -p ${f.port.trim() || "22"} ${f.host.trim() || "host"}`}
                    label="command for your computer"
                  />
                </div>
              </>
            ),
          },
          {
            name: "Login key",
            check: () => {
              setTried((t) => [...t, "own"]);
              return !!key;
            },
            body: (
              <>
                <ToggleGroup
                  type="single"
                  value={from}
                  onValueChange={(v) => v && setFrom(v as "new" | "own")}
                  aria-label="Login key"
                  className="w-full"
                >
                  <ToggleGroupItem value="new" className="flex-1">
                    New key
                  </ToggleGroupItem>
                  <ToggleGroupItem value="own" className="flex-1">
                    Existing key
                  </ToggleGroupItem>
                </ToggleGroup>
                {from === "own" && (
                  <KeyField
                    id="ssh-own-key"
                    label="Private key"
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    value={pasted}
                    error={ownError}
                    hint="An Ed25519 key without a passphrase. It is encrypted in this browser before it is sent."
                    onChange={paste}
                  />
                )}
                {key && (
                  <div className="grid grid-cols-[minmax(0,1fr)] gap-1.5 text-[13px] text-muted-foreground">
                    Add this line to ~/.ssh/authorized_keys of {who}:
                    <Line value={`${key.publicKey} locksmith`} label="public key" />
                  </div>
                )}
                {from === "new" && unmade && (
                  <FieldError>This browser could not make a key. Reload the page, or use an existing key.</FieldError>
                )}
                {from === "new" && made && (
                  <FieldDescription>
                    The key was made in this browser. Its private half is encrypted before it is sent, and nobody can
                    read it back.
                  </FieldDescription>
                )}
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}

/** What `readSshKey` refuses, and what to do about it. */
const OWN_ERROR: Record<string, string> = {
  "not an OpenSSH private key": "Not a private key in OpenSSH's format. Its first line says BEGIN OPENSSH PRIVATE KEY.",
  "the private key has a passphrase": "This key has a passphrase. Make a new key, or save a copy without one.",
  "the private key is not Ed25519": "Only Ed25519 keys work here. Make a new key instead.",
};
