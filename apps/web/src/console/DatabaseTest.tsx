// What a saved database's user can do, asked of the database by the gateway. An agent can do whatever that user can, so
// this is where the limit is seen.
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import type { DatabaseAccount } from "@locksmith/control-plane-client";
import { useState } from "react";
import { send } from "./live";
import type { Binding } from "./pages/bindings-data";

/** What the sample workspace shows in place of a real database's answer. */
const SAMPLE: DatabaseAccount = {
  superuser: false,
  become_superuser: false,
  create_role: false,
  create_db: false,
  bypass_rls: false,
  replication: false,
  server_files: false,
  readable: 14,
  writable: 0,
};

const tables = (n: number) => (n === 1 ? "1 table or view" : `${n.toLocaleString("en-US")} tables and views`);

/** The answer in plain sentences; `bad` when the user should be another one. */
export function verdict(a: DatabaseAccount, readOnly: boolean): { bad: boolean; lines: string[] } {
  if (a.superuser)
    return {
      bad: true,
      lines: [
        "This user is a superuser. The query_database tool refuses it, but an agent that connects another way can do anything on the server. Save a user with only the rights agents need.",
      ],
    };
  if (a.become_superuser)
    return {
      bad: true,
      lines: [
        "This user can become a superuser, and agents' queries run. An agent can then do anything on the server. Save a user with only the rights agents need.",
      ],
    };
  const powers = [
    a.server_files && "read or write files on the server or run its programs",
    a.create_role && "make users and change their rights",
    a.bypass_rls && "see rows that row-level security hides",
    a.replication && "copy the server's data by replication",
    a.create_db && "make databases",
  ].filter((p): p is string => !!p);
  const lines = [
    a.readable === 0 ? "It signs in, but can read no table or view yet." : `It can read ${tables(a.readable)}.`,
    a.writable === 0 ? "It can change none." : `It can change ${tables(a.writable)}.`,
  ];
  if (readOnly && a.writable > 0)
    lines.push("Read only stops mistakes, not an agent that means to write. Save a user that can only read.");
  if (powers.length > 0) lines.push(`It can also ${powers.join(", ")}. Agents seldom need that.`);
  return { bad: powers.length > 0 || (readOnly && a.writable > 0), lines };
}

export function TestDatabase({ b }: { b: Binding }) {
  const [testing, setTesting] = useState(false);
  const [account, setAccount] = useState<DatabaseAccount>();
  const [error, setError] = useState<string>();
  const run = () => {
    setTesting(true);
    setAccount(undefined);
    setError(undefined);
    send((r) => r.testDatabase(b.id))
      .then(
        (a) => setAccount(a ?? SAMPLE),
        (e: Error) => setError(e.message),
      )
      .finally(() => setTesting(false));
  };
  const found = account && verdict(account, b.spec.read_only === true);
  return (
    <div className="grid justify-items-start gap-2">
      <Button type="button" size="sm" variant="outline" disabled={testing} onClick={run}>
        {testing && <Spinner />}
        {testing ? "Testing…" : "Test user"}
      </Button>
      <div
        role="status"
        className={`grid gap-1 text-[13px] ${error || found?.bad ? "text-destructive" : "text-muted-foreground"}`}
      >
        {error && <p className="m-0">{error}</p>}
        {found?.lines.map((l) => (
          <p key={l} className="m-0">
            {l}
          </p>
        ))}
      </div>
    </div>
  );
}

/** A secret's opened row, when it is a database's password: the database, and the test of its user. */
export function DatabaseOfSecret({ b, canTest }: { b: Binding; canTest: boolean }) {
  const { host, port, user, database } = b.spec as { host: string; port: number; user: string; database: string };
  return (
    <div className="grid gap-3">
      <div>
        <h3 className="m-0 text-sm font-semibold">PostgreSQL database</h3>
        <p className="m-0 text-[13px] text-muted-foreground">
          {database} on {host}:{port} as {user}. Agents ask for it as {b.name}.
        </p>
      </div>
      {canTest && <TestDatabase key={b.id} b={b} />}
    </div>
  );
}
