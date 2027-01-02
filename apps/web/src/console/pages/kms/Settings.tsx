// The defaults for new keys, on sample data.
import { ROTATIONS, type Cfg } from "./sample";
import { Head, SettingsBar, type PageProps } from "../../kit";
import { days, useKms } from "./store";
import { useState } from "react";
import { connections } from "../../data";
import { Sel } from "./parts";
import { Card } from "@locksmith-hq/ui/card";
import { SettingRow } from "@locksmith-hq/ui/setting-row";

const LABELS: Record<keyof Cfg, string> = {
  rotation: "default rotation",
  wait: "deletion wait",
  root: "root key",
  aws: "AWS connection",
};

/** KMS rules, in sections: how new keys rotate and are deleted, and where the root key lives. Plan usage is on Plan and billing. */
export function Settings({ say }: PageProps) {
  const kms = useKms(say);
  const saved = kms.cfg;
  const [draft, setDraft] = useState<Cfg | null>(null);
  const s = draft ?? saved;
  const changed = (Object.keys(LABELS) as (keyof Cfg)[]).filter((x) => s[x] !== saved[x]);
  const awsConns = connections.filter((c) => c.provider === "AWS");
  const set = (k: keyof Cfg, val: string | number) => setDraft({ ...s, [k]: val });
  const save = async () => {
    kms.setCfg(s);
    kms.admin(`Changed KMS settings: ${changed.map((x) => LABELS[x]).join(", ")}`);
    setDraft(null);
  };
  const pick = (k: "root" | "aws", label: string, options: string[]) => (
    <Sel
      label={label}
      value={s[k]}
      onChange={(x) => set(k, x)}
      options={options.map((o): [string, string] => [o, o])}
    />
  );
  return (
    <form className="settings kms-page kms-stack" onSubmit={(ev) => ev.preventDefault()}>
      <Head title="Settings" />
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-keys">
        <h2 id="kms-keys">New keys</h2>
        <SettingRow
          title="Default rotation"
          about="The rotation a new key starts with. Rotating adds a new version; older versions still open or verify what they made."
        >
          <Sel
            label="Default rotation"
            value={String(s.rotation)}
            onChange={(x) => set("rotation", Number(x))}
            options={ROTATIONS.map(([n, t]) => [String(n), t])}
          />
        </SettingRow>
        <SettingRow
          title="Wait before a deletion takes effect"
          about="A deleted key is disabled for this long and can be brought back. After that, data it protects cannot be read."
        >
          <Sel
            label="Wait before deletion"
            value={String(s.wait)}
            onChange={(x) => set("wait", Number(x))}
            options={[7, 14, 30].map((n): [string, string] => [String(n), days(n)])}
          />
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-root">
        <h2 id="kms-root">Root key</h2>
        <SettingRow
          title="Where the root key lives"
          about="The root key protects all other keys. It is set when the workspace is created, so changing it re-wraps every key."
        >
          {pick("root", "Where the root key lives", ["Locksmith-managed", "Your own AWS KMS"])}
        </SettingRow>
        {s.root === "Your own AWS KMS" && (
          <SettingRow
            title="AWS connection"
            about="Locksmith asks your AWS account to unwrap keys. If you turn that off in AWS, every key stops working at once."
          >
            {awsConns.length ? (
              pick(
                "aws",
                "AWS connection",
                awsConns.map((c) => c.name),
              )
            ) : (
              <span className="set-fixed">No AWS connection yet. Add one in Integrations.</span>
            )}
          </SettingRow>
        )}
      </Card>
      <SettingsBar changed={changed.map((x) => LABELS[x])} onSave={save} onDiscard={() => setDraft(null)} />
    </form>
  );
}
