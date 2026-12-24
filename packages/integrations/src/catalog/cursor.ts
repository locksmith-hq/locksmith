import { entry } from "../helpers";
import { base64 } from "../render";
import type { Integration } from "../types";

export const cursor: Integration = {
  id: "cursor",
  name: "Cursor",
  kind: "ide",
  docs: "https://cursor.com/docs/context/mcp",
  methods: [
    {
      kind: "deeplink",
      label: "Add to Cursor",
      href: (s) =>
        `cursor://anysphere.cursor-deeplink/mcp/install?name=${encodeURIComponent(s.name)}&config=${encodeURIComponent(base64(JSON.stringify(entry(s))))}`,
      note: "Opens Cursor with Locksmith filled in. Confirm it there, then sign in when Cursor asks.",
    },
    {
      kind: "config",
      label: "Project file",
      file: ".cursor/mcp.json",
      format: "json",
      value: (s) => ({ mcpServers: { [s.name]: entry(s) } }),
    },
  ],
};
