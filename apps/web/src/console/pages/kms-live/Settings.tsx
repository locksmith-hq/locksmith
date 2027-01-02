// The workspace's defaults for new keys.
import { Head, SettingsBar, changedIn, type PageProps } from "../../kit";
import { Sel, UsageNote, WAITS, days, rotationsWith, useDefaults, useUsage, workspaceAdmin } from "./parts";
import { useState } from "react";
import type { KmsDefaults } from "@locksmith/control-plane-client";
import { send } from "../../live";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Card } from "@locksmith-hq/ui/card";
import { SettingRow } from "@locksmith-hq/ui/setting-row";

/**
 * The workspace's KMS defaults: the rotation a new key starts with and how long a scheduled deletion waits. Each key
 * keeps its own afterwards. Owners and admins change them; others see them. Plan usage is on Plan and billing.
 */
export function LiveSettings({ say }: PageProps) {
  const usage = useUsage();
  const saved = useDefaults();
  const [draft, setDraft] = useState<KmsDefaults | null>(null);
  const [now, setNow] = useState<KmsDefaults | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const base = now ?? saved;
  const s = draft ?? base;
  const canEdit = workspaceAdmin();
  const changed =
    s && base ? changedIn({ rotation_days: "default rotation", deletion_days: "default deletion wait" }, s, base) : [];
  const save = async () => {
    if (!s) return;
    setBusy(true);
    setErr("");
    try {
      const d = await send((r) =>
        r.setKmsDefaults({ rotation_days: s.rotation_days ?? 0, deletion_days: s.deletion_days }),
      );
      setNow(d ?? s);
      setDraft(null);
      say("Saved the KMS defaults");
    } catch (e) {
      setErr((e as Error).message);
      throw e;
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="settings kms-page kms-stack" onSubmit={(ev) => ev.preventDefault()}>
      <Head title="Settings" />
      <UsageNote usage={usage} />
      {err && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{err}</AlertDescription>
        </Alert>
      )}
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-keys">
        <h2 id="kms-keys">New keys</h2>
        <SettingRow
          title="Default rotation"
          about="The rotation a new key starts with. You can change it on each key. Rotating adds a new version; older versions still open or verify what they made."
        >
          {s ? (
            <Sel
              label="Default rotation"
              value={String(s.rotation_days ?? 0)}
              onChange={(x) => setDraft({ ...s, rotation_days: Number(x) || null })}
              options={rotationsWith(s.rotation_days).map(([n, t]) => [String(n), t])}
              disabled={!canEdit || busy}
            />
          ) : (
            <span className="set-fixed">…</span>
          )}
        </SettingRow>
        <SettingRow
          title="Default deletion wait"
          about="How long a key scheduled for deletion waits. It is disabled meanwhile and the deletion can be cancelled. After that, data it protects cannot be read."
        >
          {s ? (
            <Sel
              label="Default deletion wait"
              value={String(s.deletion_days)}
              onChange={(x) => setDraft({ ...s, deletion_days: Number(x) })}
              options={(WAITS.includes(s.deletion_days)
                ? WAITS
                : [...WAITS, s.deletion_days].sort((x, y) => x - y)
              ).map((n): [string, string] => [String(n), days(n)])}
              disabled={!canEdit || busy}
            />
          ) : (
            <span className="set-fixed">…</span>
          )}
        </SettingRow>
        {!canEdit && <p className="text-muted-foreground">Only workspace owners and admins change these.</p>}
      </Card>
      <SettingsBar changed={changed} onSave={save} onDiscard={() => setDraft(null)} />
    </form>
  );
}
