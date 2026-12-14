#!/usr/bin/env python3
"""Conventional Commit pull request titles: the check, the release bump and the changelog.

Pull request titles are the unit (main has squash and merge commits, so commit subjects are not reliable):

  type(scope)!: subject      e.g.  feat(api): sign-in codes by email
                                   fix(console)!: the secrets page drops the old ?env= links

  scripts/conventional.py check-title "<title>"   exits 1, with the reason, when a title does not follow it
  scripts/conventional.py bump < notes.md         prints breaking, feature, fix or none
  scripts/conventional.py changelog < notes.md    prints the changelog entry's body

notes.md is GitHub's generated release notes (releases/generate-notes): one line per merged pull request,
"* <title> by @<author> in <url>", under the category headings of .github/release.yml. A pull request is breaking
when its title has a `!` or it carries a breaking label (the "Breaking changes" heading). `feat` is a feature;
`fix` and `perf` are fixes; docs, test, ci, build, chore, style and refactor release nothing on their own. A title
from before the convention counts as a fix, so nothing merged is ever left out of a release.
Changes for the paid plans get their own section, so Team and Enterprise customers see what is new for them: a pull
request with the scope `ee` (`feat(ee): ...`) or the label `enterprise` (the "Team and Enterprise" heading).
scripts/next-version.sh turns the bump into a version (a breaking change bumps the minor while below 1.0).
"""

import re
import sys

TYPES = {
    "feat": "A new feature",
    "fix": "A bug fix",
    "perf": "A change that makes something faster",
    "refactor": "A change that neither fixes a bug nor adds a feature",
    "docs": "Documentation only",
    "test": "Tests only",
    "ci": "CI workflows",
    "build": "The build, packaging or dependencies",
    "chore": "Anything else that ships nothing (tooling, housekeeping)",
    "style": "Formatting only",
    "revert": "Reverts an earlier change",
}
RELEASES = {"feat": "feature", "fix": "fix", "perf": "fix", "revert": "fix"}
RANK = {"none": 0, "fix": 1, "feature": 2, "breaking": 3}

TITLE = re.compile(
    r"^(?P<type>[a-z]+)(?:\((?P<scope>[^()\s]+)\))?(?P<bang>!)?: (?P<subject>\S.*)$"
)
# GitHub's Revert button titles the pull request this way.
REVERT = re.compile(r'^Revert ".+"$')
ENTRY = re.compile(
    r"^\* (?P<title>.+?) by @(?P<author>\S+?)(?:, @\S+)*(?: and @\S+)? in (?P<url>https://\S+/pull/(?P<num>\d+))$"
)
HEADING = re.compile(r"^#{2,3} (?P<name>.+?)\s*$")

# Changelog sections, in order.
SECTIONS = [
    ("breaking", "Breaking changes"),
    ("security", "Security"),
    ("ee", "Team and Enterprise"),
    ("feat", "Features"),
    ("fix", "Fixes"),
    ("docs", "Documentation"),
    ("other", "Other changes"),
    ("chore", "Maintenance"),
]
SECTION_OF = {
    "feat": "feat",
    "fix": "fix",
    "perf": "fix",
    "revert": "fix",
    "docs": "docs",
    "refactor": "chore",
    "test": "chore",
    "ci": "chore",
    "build": "chore",
    "chore": "chore",
    "style": "chore",
}


def problem(title):
    """Why a title is not a Conventional Commit, or None when it is."""
    if REVERT.match(title):
        return None
    m = TITLE.match(title)
    if not m:
        return 'it should read "type(scope): subject" or "type: subject", e.g. "fix(console): keep the filter on reload"'
    if m["type"] not in TYPES:
        return f'"{m["type"]}" is not a type; use one of {", ".join(TYPES)}'
    return None


def entries(notes):
    """(title, url, number, heading) for each pull request in GitHub's generated notes."""
    heading = ""
    for line in notes.splitlines():
        h = HEADING.match(line)
        if h:
            heading = h["name"]
            continue
        e = ENTRY.match(line.strip())
        # The design system's version pull requests (changesets, by GitHub Actions): the kit has its own changelog.
        if e and e["author"] != "github-actions[bot]":
            yield e["title"], e["url"], e["num"], heading


def classify(title, heading):
    """(type or None, scope, subject, breaking) for one pull request."""
    if REVERT.match(title):
        return "revert", None, title, heading == "Breaking changes"
    m = TITLE.match(title)
    if not m or m["type"] not in TYPES:
        return None, None, title, heading == "Breaking changes"
    return (
        m["type"],
        m["scope"],
        m["subject"],
        bool(m["bang"]) or heading == "Breaking changes",
    )


def bump_of(notes):
    best = "none"
    for title, _, _, heading in entries(notes):
        kind, _, _, breaking = classify(title, heading)
        b = (
            "breaking"
            if breaking
            else RELEASES.get(kind, "fix" if kind is None else "none")
        )
        if RANK[b] > RANK[best]:
            best = b
    return best


def changelog(notes):
    groups = {key: [] for key, _ in SECTIONS}
    for title, url, num, heading in entries(notes):
        kind, scope, subject, breaking = classify(title, heading)
        if breaking:
            key = "breaking"
        elif heading == "Security":
            key = "security"
        elif heading == "Team and Enterprise" or scope == "ee":
            key = "ee"
        else:
            key = SECTION_OF.get(kind, "other") if kind else "other"
        groups[key].append(
            f"* {f'**{scope}:** ' if scope else ''}{subject} ([#{num}]({url}))"
        )
    out = []
    for key, name in SECTIONS:
        if groups[key]:
            out += [f"### {name}", "", *groups[key], ""]
    full = re.search(r"^\*\*Full Changelog\*\*: \S+$", notes, re.MULTILINE)
    if full:
        out.append(full.group(0))
    return "\n".join(out).rstrip() + "\n"


def main(argv):
    if len(argv) == 3 and argv[1] == "check-title":
        why = problem(argv[2])
        if why:
            print(
                f"Pull request title is not a Conventional Commit: {why}.",
                file=sys.stderr,
            )
            print(
                "Types: " + "; ".join(f"{t}: {d}" for t, d in TYPES.items()) + ".",
                file=sys.stderr,
            )
            print(
                'A breaking change adds "!" after the type or scope: "feat(api)!: ...".',
                file=sys.stderr,
            )
            return 1
        return 0
    if len(argv) == 2 and argv[1] == "bump":
        print(bump_of(sys.stdin.read()))
        return 0
    if len(argv) == 2 and argv[1] == "changelog":
        sys.stdout.write(changelog(sys.stdin.read()))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
