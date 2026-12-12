## What and why
<!-- What does this change, and why? Link the issue: Fixes #123 -->

## How it was tested
<!-- Commands you ran and what you checked. -->

## Upgrade notes
<!-- Only for a breaking change (a `!` in the title): what someone running Locksmith must do when they upgrade.
     The release notes copy this section. Leave it out otherwise. -->

## Checklist
- [ ] `just ci` passes locally.
- [ ] Tests cover the change.
- [ ] No plaintext secret is printed, logged or serialised; secrets stay in `secrecy`/`zeroize` types.
- [ ] No new dependency, or each one is justified with its licence below.
- [ ] No changes to `.github/`, CI, release, signing or update scripts, or an issue asked for them.
- [ ] AI-generated parts (if any) are named below, and I have reviewed every line.
- [ ] I have read [CONTRIBUTING.md](https://github.com/locksmith-hq/locksmith/blob/main/CONTRIBUTING.md) and agree to license this contribution under the component's licence.

## Notes for reviewers
<!-- New dependencies and licences, AI use, risky areas, follow-ups. -->
