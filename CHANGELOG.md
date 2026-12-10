# Changelog

Every release, newest first. The Cut release workflow (.github/workflows/cut-release.yml) writes each entry from
the pull requests merged since the previous release.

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

