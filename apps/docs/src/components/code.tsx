import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import {
  CodeBlock,
  CodeBlockActions,
  CodeBlockContent,
  CodeBlockCopyButton,
  CodeBlockHeader,
  CodeBlockTitle,
} from "@locksmith-hq/ui/code-block";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";

const LANGS: Record<string, string> = { sh: "bash", shell: "bash", console: "bash", yml: "yaml", env: "dotenv" };
const LABELS: Record<string, string> = { bash: "Shell", toml: "TOML", yaml: "YAML", json: "JSON", dotenv: ".env" };

/** A fenced code block: the kit's CodeBlock, coloured by Shiki, with a copy button. */
export function Code({ code, language, title }: { code: string; language: string; title?: string | null }) {
  const lang = LANGS[language] ?? language;
  const label = title ?? LABELS[lang] ?? (lang ? lang.toUpperCase() : null);
  return (
    <CodeBlock className="doc-code">
      {label ? (
        <CodeBlockHeader>
          <CodeBlockTitle>{label}</CodeBlockTitle>
          <CodeBlockActions>
            <CodeBlockCopyButton value={code} aria-label={`Copy ${label} code`} />
          </CodeBlockActions>
        </CodeBlockHeader>
      ) : (
        <CodeBlockActions>
          <CodeBlockCopyButton value={code} aria-label="Copy code" />
        </CodeBlockActions>
      )}
      <CodeBlockContent language={lang || undefined}>{code}</CodeBlockContent>
    </CodeBlock>
  );
}

// Tab groups with the same labels follow each other: pick Linux once and every such group on the page shows Linux,
// on this page and the next (kept in localStorage).
const SyncContext = createContext<{ chosen: Record<string, string>; choose: (key: string, label: string) => void }>({
  chosen: {},
  choose: () => {},
});
const STORAGE = "locksmith-docs-tabs";

export function TabSync({ children }: { children: ReactNode }) {
  const [chosen, setChosen] = useState<Record<string, string>>({});
  useEffect(() => {
    try {
      setChosen(JSON.parse(localStorage.getItem(STORAGE) ?? "{}"));
    } catch {
      // Nothing stored, or storage blocked: the first tab of each group shows.
    }
  }, []);
  const choose = (key: string, label: string) =>
    setChosen((c) => {
      const next = { ...c, [key]: label };
      try {
        localStorage.setItem(STORAGE, JSON.stringify(next));
      } catch {
        // Storage blocked: the choice lasts for this page.
      }
      return next;
    });
  return <SyncContext.Provider value={{ chosen, choose }}>{children}</SyncContext.Provider>;
}

export interface CodeTab {
  label: string;
  code: string;
  language: string;
  title?: string | null;
}

/** Consecutive fenced blocks with a `tab="…"` label, as one block with tabs. */
export function CodeTabs({ tabs }: { tabs: CodeTab[] }) {
  const { chosen, choose } = useContext(SyncContext);
  const key = tabs.map((t) => t.label).join("|");
  const value = tabs.some((t) => t.label === chosen[key]) ? chosen[key]! : tabs[0]!.label;
  return (
    <Tabs value={value} onValueChange={(v) => choose(key, v)} className="doc-code-tabs">
      <TabsList variant="line" aria-label="Show this code for">
        {tabs.map((t) => (
          <TabsTrigger key={t.label} value={t.label}>
            {t.label}
          </TabsTrigger>
        ))}
      </TabsList>
      {tabs.map((t) => (
        <TabsContent key={t.label} value={t.label} className="mt-0" forceMount data-label={t.label}>
          <Code code={t.code} language={t.language} title={t.title} />
        </TabsContent>
      ))}
    </Tabs>
  );
}
