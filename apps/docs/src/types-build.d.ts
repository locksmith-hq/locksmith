// Types for the build script's exports that the tests use.
declare module "*/build.mjs" {
  export function checkNav(pages: unknown[], sections: unknown[], order: string[]): string[];
  export function checkLinks(rendered: { route: string; html: string }[], base: string): string[];
  export function searchIndex(pages: unknown[], sectionOf: (route: string) => string): import("./search-index").Entry[];
}
