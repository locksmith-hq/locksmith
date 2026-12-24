// The integrations catalog (c1-connect-agent): how each IDE, app and agent framework connects to Locksmith over MCP.
// Every client talks to the same standard server (OAuth: a browser sign-in, or client credentials for code without a user), so adding a
// client is one file under `catalog/` and one line below. The shared test renders every entry for every server shape. A framework also
// gets a driver in tests/playwright/backend/frameworks/program.ts, which runs its code every night.
import { antigravity } from "./catalog/antigravity";
import { claudeApp } from "./catalog/claude-app";
import { claudeCode } from "./catalog/claude-code";
import { codex } from "./catalog/codex";
import { crewai } from "./catalog/crewai";
import { cursor } from "./catalog/cursor";
import { geminiCli } from "./catalog/gemini-cli";
import { googleAdk } from "./catalog/google-adk";
import { langchain } from "./catalog/langchain";
import { mastra } from "./catalog/mastra";
import { openaiAgents } from "./catalog/openai-agents";
import { other } from "./catalog/other";
import { pydanticAi } from "./catalog/pydantic-ai";
import { vercelAi } from "./catalog/vercel-ai";
import { vscode } from "./catalog/vscode";
import { windsurf } from "./catalog/windsurf";
import type { Integration } from "./types";

export const INTEGRATIONS: Integration[] = [
  claudeCode,
  claudeApp,
  codex,
  cursor,
  vscode,
  geminiCli,
  antigravity,
  windsurf,
  mastra,
  vercelAi,
  openaiAgents,
  langchain,
  googleAdk,
  crewai,
  pydanticAi,
  other,
];

export { ICONS, type Icon } from "./icons";
export { PROVIDER_ICONS, providerIcon } from "./provider-icons";
export { SYNC_CATALOG, SYNC_CATEGORIES, SYNC_MOST_USED, type SyncCategory, type SyncTarget } from "./sync-catalog";
export { render } from "./render";
export type { Integration, Rendered, Server } from "./types";
