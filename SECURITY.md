# Security Policy

## Reporting a vulnerability
Report vulnerabilities privately through GitHub Security Advisories on this repository (Security tab, "Report a vulnerability"). Do not open public issues, pull requests or discussions for security problems, and never include real secrets in a report.

Please include affected component and version or commit, steps to reproduce, and the impact you see. We aim to acknowledge a report within 3 working days; the timeline below says what follows.

## Supported versions
Locksmith is in beta (releases below 1.0). Until 1.0, only the latest published release is supported: the newest `v0.x.y` on the [releases page](https://github.com/locksmith-hq/locksmith/releases) and its images. Older betas get no fixes, so when you can, check that a problem still occurs on the latest release (or on `main`).

From 1.0, the latest minor release of the current major version gets security fixes. When a new major version ships, the last minor of the previous major also gets security fixes for [N] months.

| Version | Supported |
|---|---|
| Latest release (below 1.0: the latest beta) | Yes |
| From 1.0: the last minor of the previous major, for [N] months after a new major | Security fixes only |
| Older releases and betas | No |
| Unreleased commits on `main` | Not a release, but reports are welcome: fixes land there first and ship in the next release |

## What happens after you report
These are targets, not guarantees, while the project is small:

| Step | Target |
|---|---|
| Acknowledge the report | 3 working days |
| Confirm the problem and its severity, or explain why it is not a vulnerability | 10 working days |
| Release a fix | 30 days for critical and high severity, 90 days for the rest |
| Publish the advisory | When the fix is released, and within 90 days of the report unless we agree a later date with you |

We keep you updated in the advisory, credit you in it unless you ask us not to, and request a CVE where one applies.

## Safe harbor
We will not pursue or support legal action against you for security research done in good faith under this policy. Good faith means you:

- test only against your own install or accounts, or accounts you have permission to use;
- do not access, change or keep data that is not yours beyond what you need to show the problem, and delete it afterwards;
- do not degrade the service for others, and do no social engineering or physical testing;
- report the problem to us privately and give us reasonable time to fix it before you disclose it.

If a third party takes legal action over research that followed this policy, we will make it known that your work was authorized.

For research that follows this policy, we:

- consider it authorized under computer misuse laws (such as the U.S. Computer Fraud and Abuse Act and similar laws elsewhere), and will not bring a claim against you under them;
- will not bring a claim for getting around our security controls in the course of it (for example under the U.S. Digital Millennium Copyright Act);
- waive the parts of our terms of service and acceptable use policy that would otherwise forbid it, for that research only.

This covers only what we can authorize: it cannot bind other people, such as the services your agents reach. If you are not sure whether something you plan is in good faith, ask us first through a private advisory.

## Scope
In scope: the vault and crypto code, `locksmithd`, the `smith` CLI, relays and proxies, the audit ledger, the control plane and gateway services, the desktop and web apps, and the agent plugins.

Out of scope: vulnerabilities in third-party dependencies with no Locksmith-specific impact (report upstream), social engineering, denial of service through unrealistic resource use, and issues that need a machine you already fully control.

## What counts as a security bug
Any way for an agent, plugin or remote party to obtain a plaintext secret, bypass session scopes or revocation, tamper with the audit ledger undetected, or make unlock or export fail through licensing, billing or update paths.
