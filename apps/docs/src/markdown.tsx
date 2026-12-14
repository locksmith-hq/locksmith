// A page's Markdown as React: headings with anchors, code blocks, code tabs and callouts are kit components; the rest
// (paragraphs, lists, tables) is Marked's HTML, styled by .doc-prose in docs.css.
import type { ReactNode } from "react";
import { Marked, type Token, type Tokens } from "marked";

import { CALLOUTS, frontMatter, langOf, plain, resolveLink, slugger, tabOf, titleOf } from "../lib/core.mjs";
import { Waitlist } from "./components/waitlist";
import { Callout, type CalloutKind } from "./components/callout";
import { Code, CodeTabs } from "./components/code";
import { href } from "./site";

const escape = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Marked set up for one page: links resolve from that page's file to site addresses. */
function markedFor(file: string) {
  return new Marked({
    gfm: true,
    renderer: {
      link({ href: target, title, tokens }) {
        const text = this.parser.parseInline(tokens);
        const resolved = resolveLink(target, file);
        const external = /^[a-z]+:/i.test(resolved);
        const url = resolved.startsWith("/") ? href(resolved) : resolved;
        return `<a href="${escape(url)}"${title ? ` title="${escape(title)}"` : ""}${
          external ? ' rel="noopener noreferrer"' : ""
        }>${text}</a>`;
      },
      table(token) {
        // Marked's own table, in a box that scrolls sideways on a narrow screen.
        const head = token.header.map((c) => `<th>${this.parser.parseInline(c.tokens)}</th>`).join("");
        const rows = token.rows
          .map(
            (r) =>
              `<tr>${r.map((c, i) => `<td>${i ? breakable(this.parser.parseInline(c.tokens)) : this.parser.parseInline(c.tokens)}</td>`).join("")}</tr>`,
          )
          .join("");
        const name = token.header.map((c) => plain(c.text)).join(", ");
        return `<div class="doc-table" tabindex="0" role="region" aria-label="Table: ${escape(name)}"><table><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
      },
      code({ text, lang }) {
        // A code block inside a list item: plain, with the same look as a top-level one.
        return `<pre class="doc-pre" data-language="${escape(langOf(lang))}"><code>${escape(text)}</code></pre>`;
      },
    },
  });
}

/** In table code past the first column, allow breaks after _ . / : - so long names wrap at a seam, not mid-word. */
const breakable = (html: string) =>
  html.replace(
    /<code>([^<]*)<\/code>/g,
    (_, s: string) => `<code>${s.replace(/([_./:-])(?=[^\s])/g, "$1<wbr>")}</code>`,
  );

interface Ctx {
  marked: Marked;
  nextId: (text: string) => string;
  skipTitle: boolean;
  key: number;
}

function HeadingWithAnchor({ depth, id, html }: { depth: number; id: string; html: string }) {
  const Tag = `h${Math.min(depth, 6)}` as "h2";
  // The heading text is the section link, so its name stays the text and the keyboard reaches it; `#` is drawn in
  // CSS. A heading that already holds a link cannot nest another, so it keeps a separate `#`.
  if (!html.includes("<a"))
    return (
      <Tag id={id} className="scroll-mt-24">
        <a href={`#${id}`} className="doc-heading-link" dangerouslySetInnerHTML={{ __html: html }} />
      </Tag>
    );
  return (
    <Tag id={id} className="scroll-mt-24">
      <span dangerouslySetInnerHTML={{ __html: html }} />
      <a href={`#${id}`} className="doc-anchor" aria-label="Link to this section">
        #
      </a>
    </Tag>
  );
}

function render(tokens: Token[], ctx: Ctx): ReactNode[] {
  const out: ReactNode[] = [];
  let buffer: Token[] = [];
  const flush = () => {
    if (!buffer.length) return;
    const html = ctx.marked.parser(buffer as Parameters<Marked["parser"]>[0]);
    out.push(<div key={ctx.key++} className="contents" dangerouslySetInnerHTML={{ __html: html }} />);
    buffer = [];
  };

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.type === "space") continue;
    if (t.type === "heading") {
      flush();
      const h = t as Tokens.Heading;
      if (h.depth === 1 && ctx.skipTitle) {
        ctx.skipTitle = false;
        continue;
      }
      const id = ctx.nextId(plain(h.text));
      out.push(
        <HeadingWithAnchor key={ctx.key++} depth={h.depth} id={id} html={ctx.marked.parseInline(h.text) as string} />,
      );
      continue;
    }
    if (t.type === "code") {
      flush();
      const c = t as Tokens.Code;
      if (tabOf(c.lang)) {
        const group: Tokens.Code[] = [c];
        while (i + 1 < tokens.length) {
          let j = i + 1;
          while (j < tokens.length && tokens[j]!.type === "space") j++;
          const n = tokens[j];
          if (n?.type !== "code" || !tabOf((n as Tokens.Code).lang)) break;
          group.push(n as Tokens.Code);
          i = j;
        }
        out.push(
          <CodeTabs
            key={ctx.key++}
            tabs={group.map((g) => ({
              label: tabOf(g.lang)!,
              code: g.text,
              language: langOf(g.lang),
              title: titleOf(g.lang),
            }))}
          />,
        );
      } else {
        out.push(<Code key={ctx.key++} code={c.text} language={langOf(c.lang)} title={titleOf(c.lang)} />);
      }
      continue;
    }
    if (t.type === "list") {
      // Lists are drawn here (not by Marked) so a code block inside a step gets its copy button too.
      flush();
      const l = t as Tokens.List;
      const items = l.items.map((item, n) => <li key={n}>{render(item.tokens, ctx)}</li>);
      out.push(
        l.ordered ? (
          <ol
            key={ctx.key++}
            start={l.start !== 1 && l.start !== "" ? Number(l.start) : undefined}
            data-tight={!l.loose || undefined}
          >
            {items}
          </ol>
        ) : (
          <ul key={ctx.key++} data-tight={!l.loose || undefined}>
            {items}
          </ul>
        ),
      );
      continue;
    }
    if (t.type === "blockquote") {
      const b = t as Tokens.Blockquote;
      const m = /^\[!([A-Z-]+)\][ \t]*\n?/.exec(b.text);
      if (m?.[1] === "WAITLIST") {
        // `> [!WAITLIST]`: the Locksmith Cloud notice with the waiting list form; the quote's text is the notice.
        flush();
        const inner = ctx.marked.lexer(b.text.slice(m[0].length));
        out.push(<Waitlist key={ctx.key++}>{render(inner, { ...ctx, skipTitle: false })}</Waitlist>);
        continue;
      }
      if (m && (CALLOUTS as readonly string[]).includes(m[1]!)) {
        flush();
        const inner = ctx.marked.lexer(b.text.slice(m[0].length));
        out.push(
          <Callout key={ctx.key++} kind={m[1] as CalloutKind}>
            {render(inner, { ...ctx, skipTitle: false })}
          </Callout>,
        );
        continue;
      }
    }
    buffer.push(t);
  }
  flush();
  return out;
}

/** The page's Markdown (front matter and the `# Title` line are drawn by the page frame, so they are left out). */
export function Markdown({ source, file }: { source: string; file: string }) {
  const { body } = frontMatter(source);
  const marked = markedFor(file);
  const tokens = marked.lexer(body);
  return <>{render(tokens, { marked, nextId: slugger(), skipTitle: true, key: 0 })}</>;
}
