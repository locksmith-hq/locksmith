import type { Agent } from "./computer";

const ago = (minutes: number) => Math.floor(Date.now() / 1000) - minutes * 60;

const agent = (id: string, name: string, rest: Partial<Agent>): Agent => ({
  id,
  name,
  protected: "yes",
  folders: [],
  since: null,
  seen: null,
  put_back: null,
  problem: null,
  ...rest,
});

export default {
  "plugin:agents|agents": () => [
    agent("claude-code", "Claude Code", { folders: ["acme-api", "acme-web"], since: ago(42) }),
    agent("cursor", "Cursor", { since: ago(95), put_back: ago(30) }),
    agent("codex", "Codex", { folders: ["billing"], since: ago(8), protected: "after_review" }),
    agent("gemini-cli", "Gemini CLI", { folders: ["acme-ml"], seen: ago(1100) }),
    agent("kiro", "Kiro", { protected: "unconfirmed" }),
  ],
};
