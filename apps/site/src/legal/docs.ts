import { ACCEPTABLE_USE } from "./acceptable-use";
import { DPA } from "./dpa";
import { PRIVACY } from "./privacy";
import { SUBPROCESSORS_DOC } from "./subprocessors";
import { TERMS } from "./terms";
import type { LegalDoc } from "./types";

/** Every legal page, in the order the footer and each page's Legal list show them. */
export const LEGAL_DOCS: LegalDoc[] = [TERMS, PRIVACY, ACCEPTABLE_USE, DPA, SUBPROCESSORS_DOC];

/** The legal page at an address such as /terms/. */
export function legalDoc(route: string): LegalDoc {
  const id = route.split("/").filter(Boolean)[0];
  const doc = LEGAL_DOCS.find((d) => d.id === id);
  if (!doc) throw new Error(`no legal page at ${route}`);
  return doc;
}
