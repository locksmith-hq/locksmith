import { expect, test } from "vitest";
import { inLines } from "./shell";

test.each([
  ["ls -la", "ls -la"],
  ["cd /p; export A=1;  make test && git push || true;", "cd /p;\nexport A=1;\nmake test &&\ngit push ||\ntrue;"],
  // What is quoted or in brackets is one thing.
  [`echo "a; b" 'c && d' \`e; f\`; ls`, `echo "a; b" 'c && d' \`e; f\`;\nls`],
  ["X=$(cd /p; pwd) && (a; b)", "X=$(cd /p; pwd) &&\n(a; b)"],
  ["find . -exec rm {} \\; ; ls", "find . -exec rm {} \\;;\nls"],
  ['echo "a\\"; b"; ls', 'echo "a\\"; b";\nls'],
  ["case $a in b) c;; esac", "case $a in b) c;; esac"],
  ["a;\nb", "a;\nb"],
  // These depend on where their lines end.
  ["cat <<E > f; ls\na; b\nE", "cat <<E > f; ls\na; b\nE"],
  ["a # b; c\nd", "a # b; c\nd"],
])("the parts of a command are on lines of their own: %s", (command, lines) => {
  expect(inLines(command)).toBe(lines);
});
