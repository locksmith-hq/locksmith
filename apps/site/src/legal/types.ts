import type { ReactNode } from "react";

/** One legal page: its address (/<id>/), its title and its sections, in order. */
export type LegalDoc = {
  id: string;
  title: string;
  /** Number the sections, so a contract can refer to "section 7". */
  numbered?: boolean;
  sections: { title: string; body: ReactNode }[];
};

/** The number a numbered page shows before section `i` (0-based); annexes carry their own names and no number. */
export function sectionNumber(doc: LegalDoc, i: number): number | undefined {
  if (!doc.numbered || doc.sections[i]!.title.startsWith("Annex")) return undefined;
  return doc.sections.slice(0, i + 1).filter((s) => !s.title.startsWith("Annex")).length;
}
