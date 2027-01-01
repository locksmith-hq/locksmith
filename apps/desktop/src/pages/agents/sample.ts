import type { Hooks } from "./hooks";
import type { Agent } from "./computer";

const ago = (minutes: number) => Math.floor(Date.now() / 1000) - minutes * 60;

const agent = (id: string, name: string, rest: Partial<Agent>): Agent => ({
  id,
  name,
  protected: "yes",
  folders: [],
  open: 1,
  since: null,
  seen: null,
  problem: null,
  ...rest,
});

let hooks = true;

const agents = () => [
  agent("claude-code", "Claude Code", { folders: ["acme-api", "acme-web"], since: ago(42) }),
  agent("cursor", "Cursor", { since: ago(95), open: 2 }),
  agent("codex", "Codex", { folders: ["billing"], since: ago(28) }),
  agent("gemini-cli", "Gemini CLI", { folders: ["acme-ml"], seen: ago(1100) }),
  agent("kiro", "Kiro", { protected: "unconfirmed" }),
];

export default {
  "plugin:agents|agents": (): Agent[] => agents().map((a) => (hooks ? a : { ...a, protected: "off" })),
  "plugin:agents|hooks": (): Hooks => ({ on: hooks, kept_by: null }),
  "plugin:agents|set_hooks": ({ on }: { on: boolean }) => {
    hooks = on;
  },
};
