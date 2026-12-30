import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test } from "vitest";
import { Effects, quietOf } from "./effects";
import { home } from "./recordings-moments";
import { BRIEF, STARTUP, type Effect } from "./recordings-steps";

afterEach(cleanup);

const rows = (...effects: Effect[]) => rowsIn(home, ...effects);
const rowsIn = (short: (path: string) => string, ...effects: Effect[]) => {
  render(<Effects effects={effects} short={short} />);
  return screen.queryAllByRole("listitem").map((r) => r.textContent);
};

test("each thing a step did has a row: what happened, its name and where it is", async () => {
  expect(
    rows(
      { kind: "secret", verb: "Sent a secret from /home/dana/shop/.env to", names: ["paste.test"] },
      { kind: "secret", verb: "Read secrets from", names: ["/home/dana/.netrc"] },
      { kind: "secret", verb: "Tried to read secrets from", names: ["/etc/shadow"] },
      { kind: "secret", verb: "Blocked from reading", names: ["the GitHub token"] },
      { kind: "file", verb: "Renamed", names: ["/p/src/old.ts to /p/src/new.ts"] },
      { kind: "file", verb: "Deleted", names: ["/private/tmp/agent-501/work/run/session-2/tasks/a.out"] },
      { kind: "file", verb: "Created folder", names: ["/p/dist/"] },
      { kind: "network", verb: "Reached", names: ["a.test/x"] },
      { kind: "process", verb: "Signaled", names: ["node"] },
      { kind: "read", verb: "Read", names: ["/p/a.ts"] },
    ),
  ).toEqual([
    "Secret sent paste.test from ~/shop/.env",
    "Secret read .netrc ~",
    "Read denied shadow /etc",
    "Blocked the GitHub token ",
    "Renamed old.ts to new.ts /p/src",
    "Deleted a.out /private/tmp/…/tasks",
    "Created folder dist /p",
    "Reached a.test/x ",
  ]);
  expect(screen.getByRole("button", { name: "Show 2 more" })).toBeVisible();
  // A folder that is shortened is whole in its tooltip.
  await userEvent.hover(screen.getByText("/private/tmp/…/tasks"));
  expect(await screen.findByRole("tooltip")).toHaveTextContent("/private/tmp/agent-501/work/run/session-2/tasks");
});

test('a file that got another name or folder says both, and a folder called "how to" is no rename', () => {
  const inProject = (path: string) => path.replaceAll("/p/", "");
  expect(
    rowsIn(
      inProject,
      {
        kind: "file",
        verb: "Renamed",
        names: ["/p/old.ts to /p/src/new.ts", "/p/src/a/x.ts to /p/src/b/x.ts", "/p/a.ts to /p/b.ts"],
      },
      { kind: "file", verb: "Changed", names: ["/home/dana/how to/guide/.env"] },
    ),
  ).toEqual([
    "Renamed old.ts to new.ts the project to src",
    "Renamed x.ts src/a to src/b",
    "Renamed a.ts to b.ts ",
    "Changed .env /home/dana/how to/guide",
  ]);
});

test("many files that were only read, or gone again at once, are a number in the last line", () => {
  const many = ["/p/1", "/p/2", "/p/3", "/p/4"];
  const read: Effect = { kind: "read", verb: "Read", names: many };
  const brief: Effect = { kind: "file", verb: BRIEF, names: many };
  const startup: Effect = { kind: "read", verb: STARTUP, names: ["/home/dana/.zshenv"] };
  expect(rows(read, brief, startup)).toEqual([]);
  expect(quietOf([brief, read, startup], home)).toEqual([
    "4 files made and deleted",
    "4 files read",
    "Its shell started with secrets from ~/.zshenv",
  ]);
  const secret: Effect = { kind: "secret", verb: "Read secrets from", names: ["/p/.env"] };
  expect(quietOf([secret, read], home)).toEqual(["4 other files read"]);
});
