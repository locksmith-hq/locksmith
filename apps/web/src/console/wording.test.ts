// The console calls the humans in a workspace "users", never "person" or "people" (AGENTS.md). This reads every
// console source file (tests aside), keeps only what a user can read on screen (JSX text, and string and template
// literals that are not names, keys or comparisons) and fails on those words, naming the file and line.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { expect, test } from "vitest";

const root = import.meta.dirname;
const WORD = /\b(person|persons|people|person's)\b/i;
const OPTIONAL = /\boptional\b/i;

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === "paid" || e.name === "node_modules" ? [] : sources(p);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) && !e.name.endsWith(".d.ts") ? [p] : [];
  });
}

// A string that is a key, a name or a value compared in code rather than words on screen.
function notWords(n: ts.Node): boolean {
  const p = n.parent;
  if (!p) return false;
  if (ts.isImportDeclaration(p) || ts.isExportDeclaration(p) || ts.isExternalModuleReference(p)) return true;
  if (ts.isLiteralTypeNode(p)) return true;
  if (ts.isPropertyAssignment(p) && p.name === n) return true;
  if (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) return true;
  if (ts.isCaseClause(p)) return true;
  if (
    ts.isBinaryExpression(p) &&
    [
      ts.SyntaxKind.EqualsEqualsEqualsToken,
      ts.SyntaxKind.ExclamationEqualsEqualsToken,
      ts.SyntaxKind.EqualsEqualsToken,
      ts.SyntaxKind.ExclamationEqualsToken,
    ].includes(p.operatorToken.kind)
  )
    return true;
  // className, data-* and other attributes that are not read on screen.
  if (ts.isJsxAttribute(p)) {
    const name = p.name.getText();
    return !["title", "label", "aria-label", "placeholder", "alt", "sub", "lede", "description"].includes(name);
  }
  return false;
}

// What a user reads, with its line: JSX text, and string and template literals that read as words.
function visibleStrings(file: string, text: string): { line: number; text: string }[] {
  const sf = ts.createSourceFile(
    file,
    text,
    ts.ScriptTarget.Latest,
    true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  const out: { line: number; text: string }[] = [];
  const add = (n: ts.Node, s: string, word = false) => {
    // A literal that is one lower-case word with no space ("person", "people-list") is a value or a key, not a sentence.
    if (word && /^[a-z][\w-]*$/.test(s.trim())) return;
    out.push({ line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, text: s });
  };
  const visit = (n: ts.Node) => {
    if (ts.isJsxText(n)) add(n, n.text);
    else if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && !notWords(n)) add(n, n.text, true);
    else if (ts.isTemplateExpression(n) && !notWords(n)) {
      const parts = [n.head.text, ...n.templateSpans.map((s) => s.literal.text)];
      // A template with no space in its own text (`person:${email}`) builds a key, not a sentence.
      if (parts.some((t) => /\s/.test(t))) add(n, parts.join(" "));
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

const hits = (word: RegExp) =>
  sources(root).flatMap((file) => {
    const text = readFileSync(file, "utf8");
    // Parsing is slow: only a file that holds the word somewhere is worth it.
    if (!word.test(text)) return [];
    return visibleStrings(file, text)
      .filter((s) => word.test(s.text))
      .map((s) => `${relative(root, file)}:${s.line}: ${s.text.trim().slice(0, 120)}`);
  });

test("the words it reads are what is on screen, not comments, keys or comparisons", () => {
  const found = visibleStrings(
    "x.tsx",
    `// A person's comment
    import x from "people";
    const kind = a.type === "person" ? "Person" : b;
    const o = { people: 1, "person": 2 };
    type T = "person" | "agent";
    const el = <div className="people-list" title="Add people">One person here</div>;
    const s = \`\${n} people\`;
    const key = \`person:\${email}\`;`,
  ).map((s) => s.text.trim());
  expect(found).toEqual(["Person", "Add people", "One person here", "people"]);
});

test('console text says "user", never "person" or "people"', () => {
  expect(hits(WORD)).toEqual([]);
});

// A field that must be filled in has a star (`required` on its label), and nothing says "optional".
// One place is no field: the review of an MCP tool says of each of the tool's own parameters that it is Required or
// Optional.
const TOOL_PARAMETER = /^pages\/McpToolReview\.tsx:\d+: Optional$/;

test('no field says "optional"', () => {
  expect(hits(OPTIONAL).filter((h) => !TOOL_PARAMETER.test(h))).toEqual([]);
});
