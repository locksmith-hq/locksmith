---
description: Find keys left in repositories, CI logs and agent transcripts, and see which stored secret leaked.
nav: Secret scanning
since: 0.2.0
---

# Secret scanning

Secret scanning finds keys that ended up in code, in Git history, in CI logs or in what coding agents wrote down. The
scan runs in your repository's own CI job, so Locksmith gets no access to the code. It knows more than 700 key
formats, and finds passwords and keys known only by the name beside them.

Scanning is in every plan. Replacing a leaked secret by itself needs Team, Business or Enterprise.

In the console it is under **Security**, on the pages **Findings**, **Sources** and **Rules**. Workspace owners and
admins open them.

## Scan a repository

The repository has to be on GitHub and use GitHub Actions.

1. Open **Security > Sources**, choose **Add repository** and enter it as `owner/name`.
2. Copy the workflow you get into `.github/workflows/secret-scan.yml` on the default branch. It holds no secret: the job
   proves which repository it runs in with its GitHub identity.
3. Run it once from the repository's **Actions** tab. The first run reads every commit.

After that, each push and pull request scans its new commits, and a weekly run reads the whole history again. The job
fails when it finds a high confidence key that nobody closed. To stop a merge, make `secret-scan` a required check in
the repository's rules on GitHub.

The workflow runs `smith scan --report` through the
[`github-scan` action](https://github.com/locksmith-hq/locksmith/tree/main/integrations/github-scan). A report holds the
rule, the file, the line, the commit and a fingerprint of each key, never the key or the code around it. A pull request
from a fork is scanned, but reports nothing, because GitHub gives it no identity.

### Scan CI logs

A key that a job prints stays in its log. Give the workflow whose logs you want to scan a last job that uses the same
action with `job-logs: "true"`. The action's README has the job to copy.

## Work with findings

**Security > Findings** lists what scans found. Owners are alerted when a scan finds a new high confidence
key.

| Confidence | What it means |
|---|---|
| **High** | Only a real key has this format |
| **Medium** | It looks random and sits beside a name such as password or token |
| **Low** | Likely a sample: a weak password, or a file of tests or documentation |

A finding's page says where the key is and what to do. Create a new key where the old one was issued, save it in
Locksmith, and turn the old one off. Deleting the line is not enough, because the key is still in the history. Then
choose **Mark as resolved**, or **Not a secret** for test data, an example or a wrong match. A closed finding no
longer fails the job.

## Compare found keys with stored secrets

A finding can name the stored secret that leaked, and say whether that value is still in use. The job encrypts the
keys it found to your workspace's key. Only the gateway can open them; it compares them with your stored secrets and
keeps none. Values shorter than 16 characters are not compared, and you see only the names of secrets you have access
to.

This is on by default. To turn it off, use **Compare found keys with stored secrets** in **Security > Rules**. When you
turn it on again, copy each workflow from **Sources** again.

## Rotate a leaked secret

On Team, Business and Enterprise, **Rotate a leaked secret automatically** in **Security > Rules** starts a
[rotation](secret-rotation.md) as soon as a scan finds the current value of a secret whose rotation is on. The old
value ends about two minutes after every sync has the new one, even if something still uses it. It is off until you
turn it on, and then also rotates secrets that were found earlier.

## Rules and ignored paths

In **Security > Rules** you turn single rules off and add **Ignored paths**, written as in `.gitignore`. Both take
effect at the next scan. A `.locksmithignore` file in the repository leaves places out too.

## Scan on your computer

These print where a key is, never the key, and send nothing:

```sh
smith scan                 # the current folder
smith scan --history       # every commit on every branch
smith scan --transcripts   # what Claude Code and Codex wrote down of their sessions
```

See the [CLI reference](../reference/cli.md#secrets) for every option.
