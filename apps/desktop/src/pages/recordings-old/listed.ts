/** The names of files that a recording only counts, packed by the recorder (`listed.rs`). */
import type { Deed } from "./recordings-model";

const VERBS: Record<string, string> = { w: "Wrote", d: "Deleted", c: "Changed", f: "Renamed from", r: "Read" };

export interface Name {
  verb: string;
  path: string;
}

async function unpacked(names: string): Promise<string> {
  const bytes = Uint8Array.from(atob(names), (c) => c.charCodeAt(0));
  const { readable, writable } = new DecompressionStream("deflate-raw");
  const to = writable.getWriter();
  // What is wrong with it is said where it is read.
  to.write(bytes).catch(() => undefined);
  to.close().catch(() => undefined);
  const [from, words] = [readable.getReader(), new TextDecoder()];
  let text = "";
  for (;;) {
    const { done, value } = await from.read();
    if (done) return text + words.decode();
    text += words.decode(value, { stream: true });
  }
}

/** What an action was done with: those it read, or those it changed. */
export async function namesOf(deed: Pick<Deed, "kind" | "listed">): Promise<Name[]> {
  const all = await Promise.all((deed.listed ?? []).map(unpacked));
  const lines = new Set(all.flatMap((t) => t.split("\n")).filter(Boolean));
  return [...lines]
    .filter((l) => l.startsWith("r") === (deed.kind === "read"))
    .map((l) => ({ verb: VERBS[l[0]!] ?? "Changed", path: l.slice(1) }));
}
