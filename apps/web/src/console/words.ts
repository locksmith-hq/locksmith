// Small text helpers the console's pages share.

/** What went wrong, in words, whatever was thrown. */
export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));
/** For a label in the middle of a sentence: "All secrets" reads "all secrets". */
export const lowerFirst = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);
