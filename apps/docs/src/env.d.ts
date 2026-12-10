declare module "virtual:docs-pages" {
  import type { PageMeta } from "./types";
  export const pages: PageMeta[];
}

interface ImportMetaEnv {
  /** Where the Locksmith Cloud waiting list form posts (set by the deploy, in the private repository). */
  readonly VITE_WAITLIST_URL?: string;
}
