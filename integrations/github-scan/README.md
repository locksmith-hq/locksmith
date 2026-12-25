# Locksmith secret scan for GitHub Actions

Scans a repository for keys inside its own job. Locksmith gets no access to the code: the job reports the rule, the file,
the line, the commit and a fingerprint for each key it finds, never the key or the code around it. There is no stored
secret either: the job proves which repository it is with its GitHub OIDC identity.

The job fails when it finds a key that nobody closed in the console, so with a required check it stops the merge.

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

3. To stop merges, make `secret-scan` a required check in the repository's rules on GitHub.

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

## Inputs

| Input | Required | Description |
|---|---|---|
| `source` | yes | The repository's handle, `lscan_...`. |
| `control-plane-url` | yes | Control plane base URL (https). |
| `smith-version` | yes | Release to install; pin it. |

Runners: Linux and macOS (x86_64 and arm64).
