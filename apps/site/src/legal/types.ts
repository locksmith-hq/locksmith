import type { ReactNode } from "react";

/** One legal page: its address (/<id>/), its title and its sections, in order. */
export type LegalDoc = {
  id: string;
  title: string;
  /** Number the sections, so a contract can refer to "section 7". */
  numbered?: boolean;
  sections: { title: string; body: ReactNode }[];
};
