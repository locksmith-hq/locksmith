# Changelog

Every release, newest first. The Cut release workflow (.github/workflows/cut-release.yml) writes each entry from
the pull requests merged since the previous release.

## v0.1.1 (2026-12-13)

### Breaking changes

* **audit:** ledger codes and a failing notice for audit streams ([#1058](https://github.com/locksmith-hq/locksmith/pull/1058))

### Features

* **release:** versions and changelog from Conventional Commit PR titles ([#1051](https://github.com/locksmith-hq/locksmith/pull/1051))
* **api:** a paid build can refuse invites to addresses a directory manages ([#1052](https://github.com/locksmith-hq/locksmith/pull/1052))
* **self-host:** console update notice and a published Helm chart ([#1056](https://github.com/locksmith-hq/locksmith/pull/1056))
* **api:** mark decoy secrets in the secret list ([#1063](https://github.com/locksmith-hq/locksmith/pull/1063))
* **gateway:** send a body to a saved destination with its sealed credential ([#1059](https://github.com/locksmith-hq/locksmith/pull/1059))
* **mcp:** keep each tool's description and show it in review ([#1070](https://github.com/locksmith-hq/locksmith/pull/1070))
* **console:** setup checklist on Home for owners and admins ([#1080](https://github.com/locksmith-hq/locksmith/pull/1080))
* **console:** folded sidebar shows tooltips and each product's pages ([#1086](https://github.com/locksmith-hq/locksmith/pull/1086))
* **console:** Settings tabs and a ⌘K page search ([#1089](https://github.com/locksmith-hq/locksmith/pull/1089))
* **console:** Integrations gets its own sidebar item under Notifications ([#1091](https://github.com/locksmith-hq/locksmith/pull/1091))

### Fixes

* **docs:** send section addresses with no page to the section's first page ([#1055](https://github.com/locksmith-hq/locksmith/pull/1055))
* **gateway:** close on-prem gaps from self-host trial 5 and record each synced secret ([#1057](https://github.com/locksmith-hq/locksmith/pull/1057))
* **console:** say why certificate cards are empty and Issue certificate is off ([#1065](https://github.com/locksmith-hq/locksmith/pull/1065))
* **design-system:** picture tile shows an image mark before a name is typed ([#1062](https://github.com/locksmith-hq/locksmith/pull/1062))
* **console:** real hold state, admin holds and trial-6 page fixes ([#1064](https://github.com/locksmith-hq/locksmith/pull/1064))
* **console:** readable MCP tool calls, activity labels and session results ([#1061](https://github.com/locksmith-hq/locksmith/pull/1061))
* **ui:** compact empty states show an icon, not the loader's dial ([#1068](https://github.com/locksmith-hq/locksmith/pull/1068))
* **api:** let single sign-on users into invite-only installs and through invites ([#1067](https://github.com/locksmith-hq/locksmith/pull/1067))
* **gateway:** KMS by public key ids, smith login --user against the bundled sign-in ([#1069](https://github.com/locksmith-hq/locksmith/pull/1069))
* **console:** label the project.created event in Activity ([#1073](https://github.com/locksmith-hq/locksmith/pull/1073))
* **api:** close self-host trial 6 permission and audit gaps ([#1071](https://github.com/locksmith-hq/locksmith/pull/1071))
* **console:** Resume lifts any admin hold's agent stop ([#1075](https://github.com/locksmith-hq/locksmith/pull/1075))
* **console:** open projects whose names have spaces ([#1079](https://github.com/locksmith-hq/locksmith/pull/1079))
* **console:** empty Sessions page shows one action ([#1076](https://github.com/locksmith-hq/locksmith/pull/1076))
* **console:** invite-only sign-in copy, require-SSO page and self-host roles ([#1078](https://github.com/locksmith-hq/locksmith/pull/1078))
* **console:** Activity rows name the environment, project or user ([#1082](https://github.com/locksmith-hq/locksmith/pull/1082))
* **security:** count every decoy touch and link a password account at its first single sign-on ([#1087](https://github.com/locksmith-hq/locksmith/pull/1087))
* **console:** tell held changed MCP tools apart, show the old description, fit tabs on a phone ([#1084](https://github.com/locksmith-hq/locksmith/pull/1084))
* **gateway:** public key ids in MCP tools and clearer agent refusals ([#1085](https://github.com/locksmith-hq/locksmith/pull/1085))
* **api:** leave a removed member's agents out of the agent, session and client lists ([#1083](https://github.com/locksmith-hq/locksmith/pull/1083))
* **self-host:** MCP behind a proxy, ship locksmith-audit, release names and upgrade notes ([#1081](https://github.com/locksmith-hq/locksmith/pull/1081))
* **console:** empty Agents page shows one New agent action ([#1088](https://github.com/locksmith-hq/locksmith/pull/1088))
* **console:** trial 7 and UX review fixes ([#1090](https://github.com/locksmith-hq/locksmith/pull/1090))

### Documentation

* **licensing:** cover apps, design system and infra ([#1054](https://github.com/locksmith-hq/locksmith/pull/1054))
* **self-host:** set up single sign-on, KMS, certificates and smith login --user ([#1060](https://github.com/locksmith-hq/locksmith/pull/1060))
* **kms:** use a key with smith kms ([#1072](https://github.com/locksmith-hq/locksmith/pull/1072))
* audit streaming, signing seed and locksmith-audit downloads ([#1077](https://github.com/locksmith-hq/locksmith/pull/1077))

### Maintenance

* require the pr-title check and keep Renovate titles conventional ([#1053](https://github.com/locksmith-hq/locksmith/pull/1053))
* **e2e:** match the invite heading that now names the workspace ([#1074](https://github.com/locksmith-hq/locksmith/pull/1074))

**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.7...v0.1.1

## v0.1.0 (2026-12-12)

### Breaking changes

* **audit:** ledger codes and a failing notice for audit streams ([#1058](https://github.com/locksmith-hq/locksmith/pull/1058))

### Features

* **release:** versions and changelog from Conventional Commit PR titles ([#1051](https://github.com/locksmith-hq/locksmith/pull/1051))
* **api:** a paid build can refuse invites to addresses a directory manages ([#1052](https://github.com/locksmith-hq/locksmith/pull/1052))
* **self-host:** console update notice and a published Helm chart ([#1056](https://github.com/locksmith-hq/locksmith/pull/1056))
* **api:** mark decoy secrets in the secret list ([#1063](https://github.com/locksmith-hq/locksmith/pull/1063))
* **gateway:** send a body to a saved destination with its sealed credential ([#1059](https://github.com/locksmith-hq/locksmith/pull/1059))
* **mcp:** keep each tool's description and show it in review ([#1070](https://github.com/locksmith-hq/locksmith/pull/1070))

### Fixes

* **docs:** send section addresses with no page to the section's first page ([#1055](https://github.com/locksmith-hq/locksmith/pull/1055))
* **gateway:** close on-prem gaps from self-host trial 5 and record each synced secret ([#1057](https://github.com/locksmith-hq/locksmith/pull/1057))
* **console:** say why certificate cards are empty and Issue certificate is off ([#1065](https://github.com/locksmith-hq/locksmith/pull/1065))
* **design-system:** picture tile shows an image mark before a name is typed ([#1062](https://github.com/locksmith-hq/locksmith/pull/1062))
* **console:** real hold state, admin holds and trial-6 page fixes ([#1064](https://github.com/locksmith-hq/locksmith/pull/1064))
* **console:** readable MCP tool calls, activity labels and session results ([#1061](https://github.com/locksmith-hq/locksmith/pull/1061))
* **ui:** compact empty states show an icon, not the loader's dial ([#1068](https://github.com/locksmith-hq/locksmith/pull/1068))
* **api:** let single sign-on users into invite-only installs and through invites ([#1067](https://github.com/locksmith-hq/locksmith/pull/1067))
* **gateway:** KMS by public key ids, smith login --user against the bundled sign-in ([#1069](https://github.com/locksmith-hq/locksmith/pull/1069))
* **console:** label the project.created event in Activity ([#1073](https://github.com/locksmith-hq/locksmith/pull/1073))
* **api:** close self-host trial 6 permission and audit gaps ([#1071](https://github.com/locksmith-hq/locksmith/pull/1071))
* **console:** Resume lifts any admin hold's agent stop ([#1075](https://github.com/locksmith-hq/locksmith/pull/1075))

### Documentation

* **licensing:** cover apps, design system and infra ([#1054](https://github.com/locksmith-hq/locksmith/pull/1054))
* **self-host:** set up single sign-on, KMS, certificates and smith login --user ([#1060](https://github.com/locksmith-hq/locksmith/pull/1060))
* **kms:** use a key with smith kms ([#1072](https://github.com/locksmith-hq/locksmith/pull/1072))

### Maintenance

* require the pr-title check and keep Renovate titles conventional ([#1053](https://github.com/locksmith-hq/locksmith/pull/1053))
* **e2e:** match the invite heading that now names the workspace ([#1074](https://github.com/locksmith-hq/locksmith/pull/1074))

**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.7...v0.1.0

## v0.1.0-beta.7 (2026-12-12)

<!-- Release notes generated using configuration in .github/release.yml at 34a13021560e096e00daeb514435dcbe32d281f6 -->

### Before you upgrade
* Production secrets are no longer bound on their first use (#1050). On upgrade, a production secret that an earlier version bound on its first use loses that binding, and agents get `binding_required` for it until an owner or admin binds it on the Bindings page. After upgrading, check that each production secret your agents use has a binding. See [Upgrade](https://docs.withlocksmith.com/self-hosting/upgrade/#to-010-beta7-or-later).

### Breaking changes
* Workspace holds: one way to stop a whole workspace by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1042
* Add the Locksmith KMS: post-quantum keys agents use but never hold by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1040
* feat(security): decoy guard and security alert notifications (open seams) by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1039
* Describe how SDKs sign in, and add an agent-side gateway spec by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1032
### Everything else
* feat(api): seams for single sign-on and paid migrations (E0) by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1035
* feat(keycloak): a single sign-on admin client for self-hosted Enterprise by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1037
* feat(integrations): syncs run by themselves after a secret changes, provider tests and logos by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1033
* feat(flags): ls-flags crate for release toggles by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1044
* MCP gateway: a held workspace answers 403 workspace_held by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1043
* feat(flags): GET /v1/flags and the console's release toggles by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1045
* MCP gateway access model: connected servers and per-tool access rules by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1036
* feat(certificates): post-quantum certificate authorities (free tier) by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1041
* fix(console): Syncs page polls only while the console is in use by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1047
* design-system: version packages by @github-actions[bot] in https://github.com/locksmith-hq/locksmith/pull/933
* fix(api): a removed member's agents stop working by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1046
* fix(api): sign-in attempts from outside no longer wake the database by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1049
* feat(api): seats a paid build holds count toward the user limit by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1048
* fix(api): production keys never keep a first-use pin by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1050


**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.6...v0.1.0-beta.7

## v0.1.0-beta.6 (2026-12-11)

<!-- Release notes generated using configuration in .github/release.yml at 855f49c8cfc8d8327769e76cefb55e3e5beebe9b -->

### Breaking changes
* Fix self-host trial 4 findings and UI review by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1034
### Everything else
* test(e2e-web): find the member row by email so the team test passes again by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1028
* docs: support the latest beta release in SECURITY.md by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1029
* fix(api): reset links and sign-in passes end with their giver's rights; only owners loosen sign-in rules by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1030
* fix(api): production tagged later ends agent grants only a manager could give by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1031


**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.5...v0.1.0-beta.6

## v0.1.0-beta.5 (2026-12-11)

<!-- Release notes generated using configuration in .github/release.yml at a91bae50b533e07131248038be6c8176cf202494 -->

### Everything else
* feat(ls-providers): framework for secrets-provider integrations by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1011
* feat(console): import secrets from .env, JSON or YAML (IN0) by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1014
* Fix self-host trial 3 findings: 2FA pass, takeover, CSP, password policy, signed bundle, invite email by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1012
* Let a self-hosted gateway reach internal hosts by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1013
* Link the landing page and docs on withlocksmith.com; canonical, og:url, robots, sitemap by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1016
* feat(integrations): connections, syncs run by the gateway, console Syncs page, 9 destinations by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1015
* Site and docs: Cloud is in development, docs show the latest release by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1017
* fix(console): rename the import parser (case clash on macOS) by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1018
* feat(timeline): key-tag rail, TimelineSubject and plan states by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1019
* ci: deploy the landing page and docs when they change by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1020
* fix(agents): make the gateway work in Gemini CLI, OpenCode, Cline and Codex by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1021
* docs(integrations): mark Codex, Gemini CLI and Cline hooks as confirmed live by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1022
* feat(hooks): OpenCode prevention from recorded payloads (edit, write, grep) by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1023
* site: self-hosting before the team product on the roadmap by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1025
* fix(hooks): block secret reads in Devin Desktop, Kiro's shell, Cursor's Grep and on hook timeouts by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1024
* feat(design-system): one logo animation everywhere by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1026
* fix(design-system): keep loader and hover logo motion; loop only for big animated marks by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1027


**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.4...v0.1.0-beta.5

## v0.1.0-beta.4 (2026-12-10)

<!-- Release notes generated using configuration in .github/release.yml at 6fbd34dd2363c8aecadc104b5289537e0d2fad71 -->

### Breaking changes
* WAG: every platform agent is its own agent, starting access on the trusted platform by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1003
### Everything else
* One-button release: Cut release workflow, changelog, cloud follow-up by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/991
* Release: one Mac runner, automatic retry when no runner comes by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/992
* docs: branded docs site built from the design system by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/993
* fix(security): self-host admits only through the workspace; production tag needs a production manager by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/994
* Self-host trial fixes: real Last used, public ids in smith, no Upgrade on self-host by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/995
* fix(self-host): smaller trial 2 findings in the console and docs by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/996
* docs(readme): refresh for the beta releases, with install entry points by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/997
* docs(readme): lead with the pitch and post-quantum security by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/998
* docs(readme): product demo, one-line installer, shorter page by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1000
* docs(readme): the problem is handing agents the real value by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1001
* Docs: Locksmith Cloud waiting list; landing form knows about confirmation by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1002
* feat(self-host): password reset links by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/999
* Password reset on self-hosted installs + invite address prefill by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1004
* Console: Agent platforms tab for trusted agent platforms (WAG W2) by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1005
* Agent platforms: provider logos, Default access with the Grants picker by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1006
* test(selfhost): reload the owner's page before making a reset link by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1007
* build(keycloak): fetch Maven artifacts through Google's mirror of Central by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1008
* emails: logo on a dark header bar that stays dark in every client by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1010
* test(selfhost): fix the password reset e2e locators by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1009


**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.3...v0.1.0-beta.4

