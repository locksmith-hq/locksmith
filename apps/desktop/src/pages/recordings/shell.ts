/** A shell command with each of its parts on a line of its own, to read. Nothing is taken out but the spaces around a
 * break, so it still says what ran. What is in quotes or brackets stays in one piece. */
export function inLines(command: string): string {
  // The text of a here-document ends at a word on a line of its own, and a comment at its line: nothing is moved there.
  if (/<<|(^|\s)#/.test(command)) return command.trim();
  let [out, quote, depth] = ["", "", 0];
  for (let i = 0; i < command.length; i++) {
    const c = command[i]!;
    if (c === "\\" && quote !== "'") {
      out += c + (command[++i] ?? "");
      continue;
    }
    if (quote) {
      if (c === quote) quote = "";
    } else if (c === "'" || c === '"' || c === "`") quote = c;
    else if ("({".includes(c)) depth++;
    else if (")}".includes(c)) depth--;
    else if (depth <= 0) {
      const two = command.slice(i, i + 2);
      // `;;` ends a case and is no end of a command.
      const end = two === ";;" ? "" : c === ";" ? c : two === "&&" || two === "||" ? two : "";
      if (end) {
        i += end.length - 1;
        while (/[ \t]/.test(command[i + 1] ?? "")) i++;
        out = `${out.trimEnd()}${end === ";" ? "" : " "}${end}${command[i + 1] === "\n" ? "" : "\n"}`;
        continue;
      }
      if (two === ";;") {
        out += two;
        i++;
        continue;
      }
    }
    out += c;
  }
  return out.trim();
}
