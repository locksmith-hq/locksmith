# Locksmith secret scan for GitHub Actions

Scans a repository for keys inside its own job. Locksmith gets no access to the code: the job reports the rule, the file,
the line, the commit and a fingerprint for each key it finds, never the code around it. There is no stored secret either:
the job proves which repository it is with its GitHub OIDC identity.

To tell you which of your stored secrets leaked, the job can also send the keys it found, sealed in the job to your
workspace's public key. The server that takes the report cannot open them; only the gateway can, which compares them and
keeps none. The job does this only when the workflow names that key (`seal-key-sha256`) and the server answers with the
same one, so a server cannot put a key of its own in its place. Without `seal-key-sha256`, or when the workspace turned
this off, no key leaves the job in any form.

The job fails when it is sure of a key that nobody closed in the console, so with a required check it stops the merge.
What only looks like a secret does not fail it. In a pull request, GitHub shows each finding on its line.

## Set up

1. In the console, open Security > Sources and add the repository. It gives you the handle (`lscan_...`, not a secret).
2. Commit this workflow, then run it once from the Actions tab: the first run reads every commit.

```yaml
name: secret-scan
on:
  push:
  pull_request:
  schedule:
    - cron: "17 4 * * 1"   # every commit once a week, with the rules of that day
  workflow_dispatch:

permissions:
  contents: read
  id-token: write   # required: lets the job prove which repository it is

jobs:
  secret-scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<commit-sha>   # pin a commit
        with:
          fetch-depth: 0   # required: a key that was removed is still in the history
      - uses: locksmith-hq/locksmith/integrations/github-scan@<commit-sha>   # pin a commit
        with:
          smith-version: "0.1.0"
          source: lscan_REPLACE_WITH_THE_HANDLE
          control-plane-url: https://api.locksmith.example.com
```

3. To stop merges, make `secret-scan` a required check: in the repository on GitHub, open Settings > Rules > Rulesets,
   add a branch ruleset for the default branch, turn on "Require status checks to pass", add `secret-scan` and pick
   GitHub Actions as its source, so nothing else can report that check.

## What each run does

| Event | Reads | Reports |
|---|---|---|
| Pull request, push | only the new commits | only when it finds a key |
| Schedule, by hand, first push of the default branch | every commit on every branch | always, so the console knows the scan runs |

- **A pull request from a fork** gets no identity from GitHub. The scan still fails on a key; nothing is reported.
- **Locksmith cannot be reached:** the scan still fails on a key and says that it was not reported.
- **A finding closed in the console**, or a path or rule turned off there, does not fail the job. `.locksmithignore` in
  the repository leaves places out too.
- **A key that was found has to be replaced.** Deleting the line does not help: it is still in the history.

## Scan the logs too

GitHub hides only the secrets it knows about in a job's log. To scan what a workflow printed, give it a last job that
waits for the others. It reads their logs with the job's own token and scans them the same way.

```yaml
  secret-scan-logs:
    needs: [build, test]   # every job whose log to read
    if: always()   # required: a job that failed has a log too
    runs-on: ubuntu-24.04
    permissions:
      actions: read   # required: reads the logs of this run
      id-token: write
    steps:
      - uses: locksmith-hq/locksmith/integrations/github-scan@<commit-sha>   # pin a commit
        with:
          job-logs: "true"
          smith-version: "0.1.0"
          source: lscan_REPLACE_WITH_THE_HANDLE
          control-plane-url: https://api.locksmith.example.com
```

The job also fails when a log could not be read. The paths a workspace ignores are folders of the repository, so they
do not apply to logs, except one that starts with `job-log/` (`job-log/build` leaves out the log of `build`).

A finding shows the job and the line in its log. The key was already printed when this job runs: replace it, and delete
the run's log on GitHub.

## Inputs

| Input | Required | Description |
|---|---|---|
| `source` | yes | The repository's handle, `lscan_...`. |
| `control-plane-url` | yes | Control plane base URL (https). |
| `smith-version` | yes | Release to install; pin it. |
| `fail-on` | no | The least sure finding that fails the job: `high` (the default, a known key format), `medium` or `low`. |
| `seal-key-sha256` | no | The SHA-256 of the workspace's public key, from the workflow the console shows. Turns on comparing found keys with stored secrets. |
| `job-logs` | no | `"true"`: scan the logs of this run's finished jobs instead of the repository. |

Runners: Linux and macOS (x86_64 and arm64).
