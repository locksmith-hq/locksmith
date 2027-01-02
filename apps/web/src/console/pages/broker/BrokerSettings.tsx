// The broker's settings.
import { HOUR, Head, Icon, NOW, SettingsBar, Switch, changedIn, plural, type PageProps } from "../../kit";
import { MAXLEN, SETTING_LABELS, live, maxSecs, useBroker } from "./sample";
import { useState } from "react";
import { Dropdown, Option } from "../../../Dropdown";
import { endSessions } from "./actions";
import { Card } from "@locksmith-hq/ui/card";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";

// ---- Settings ----

// Settings are real: they decide who needs approval, when live sessions are cut off, and which transcript lines are blocked.
export function BrokerSettings({ say }: PageProps) {
  const [w, set] = useBroker();
  const saved = w.cfg;
  const [s, setS] = useState(saved);
  const [cmd, setCmd] = useState("");
  const cut = live(w).filter((x) => x.started + (MAXLEN[s.maxLen] ?? 4 * HOUR) <= NOW);
  const pick = (k: "maxLen" | "approval" | "keep", label: string, options: string[]) => (
    <Dropdown aria-label={label} value={s[k]} onChange={(e) => setS((x) => ({ ...x, [k]: e }))}>
      {options.map((o) => (
        <Option key={o}>{o}</Option>
      ))}
    </Dropdown>
  );
  const addCmd = () => {
    const c = cmd.trim();
    if (c && !s.blocked.includes(c)) setS((x) => ({ ...x, blocked: [...x.blocked, c] }));
    setCmd("");
  };
  const save = async () => {
    set((x) => {
      const n = { ...x, cfg: s };
      return endSessions(n, (y) => y.started + maxSecs(s) <= NOW, "Time limit reached");
    });
    say(
      cut.length
        ? `Settings saved. Ended ${plural(cut.length, "session")} past the new limit.`
        : "Access Broker settings saved",
    );
  };
  return (
    <form className="settings" onSubmit={(e) => e.preventDefault()}>
      <Head title="Settings" />
      <Card variant="panel" className="panel block" role="region" aria-labelledby="br-limits">
        <h2 id="br-limits">Session limits</h2>
        <SettingRow
          title="Longest session"
          about="A session ends on its own after this long, even if it is busy. Users can open a new one."
        >
          {pick("maxLen", "Longest session", ["1 hour", "4 hours", "8 hours"])}
        </SettingRow>
        {cut.length > 0 && (
          <p className="hint !text-(--warning-text)" role="status">
            Saving this ends {plural(cut.length, "live session")} that already ran longer:{" "}
            {cut.map((x) => `${x.who} on ${x.res}`).join(", ")}.
          </p>
        )}
        <SettingRow
          title="A session needs approval"
          about="A second user must approve before the connection opens. Agents wait until someone does."
        >
          {pick("approval", "A session needs approval", ["Never", "Production only", "Always"])}
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="br-rec">
        <h2 id="br-rec">Recording</h2>
        <SettingRow
          title="Record every session"
          about="Always on. A session nobody can look back on cannot be audited, so this cannot be turned off."
        >
          <span className="set-fixed">
            <Switch label="Record every session (always on)" checked disabled onChange={() => {}} />
          </span>
        </SettingRow>
        <SettingRow
          title="Keep recordings for"
          about="After this, a recording is deleted for good. Deleting early is not possible."
        >
          {pick("keep", "Keep recordings for", ["30 days", "90 days", "1 year", "7 years"])}
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="br-block">
        <h2 id="br-block">Blocked commands</h2>
        <p className="text-muted-foreground small">
          A command that contains one of these is stopped before it runs, for everyone including admins. Transcript
          lines that match are marked “Blocked: never ran”.
        </p>
        <ul className="br-block" aria-label="Blocked commands">
          {s.blocked.map((b) => (
            <li key={b}>
              <code>{b}</code>
              <Button
                variant="ghost"
                size="sm"
                type="button"
                aria-label={`Stop blocking ${b}`}
                onClick={() => setS((x) => ({ ...x, blocked: x.blocked.filter((y) => y !== b) }))}
              >
                <Icon name="x" />
              </Button>
            </li>
          ))}
          {s.blocked.length === 0 && (
            <li className="text-muted-foreground">Nothing is blocked. Every command is allowed and recorded.</li>
          )}
        </ul>
        <div className="br-addrow flex flex-wrap items-center gap-2">
          <Input
            aria-label="Command to block"
            placeholder="DROP TABLE"
            value={cmd}
            onChange={(e) => setCmd(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addCmd();
              }
            }}
            autoComplete="off"
          />
          <Button variant="outline" type="button" onClick={addCmd} disabled={!cmd.trim()}>
            Block command
          </Button>
        </div>
      </Card>
      <SettingsBar changed={changedIn(SETTING_LABELS, s, saved)} onSave={save} onDiscard={() => setS(saved)} />
    </form>
  );
}
