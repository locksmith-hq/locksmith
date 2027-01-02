// Renaming a project in everything the console keeps by its name.
import { personGrants, sessions } from "./agents";
import { projects, secrets } from "./projects";
import { projectMembers, shares } from "./workspace";

/**
 * A project's new name everywhere the console keeps it by name: the project, its secrets, sessions, given keys,
 * shared links and who can open it. Objects change in place, so pages holding them see the new name.
 */
export function renameProject(from: string, to: string) {
  const p = projects.find((x) => x.id === from);
  if (p) p.id = to;
  for (const list of [secrets, sessions, personGrants, shares] as {
    project?: string;
  }[][])
    for (const x of list) if (x.project === from) x.project = to;
  for (const x of shares) if (x.secret?.project === from) x.secret.project = to;
  if (projectMembers[from]) {
    projectMembers[to] = projectMembers[from]!;
    delete projectMembers[from];
  }
}
