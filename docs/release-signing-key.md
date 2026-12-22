# Release signing key: rotation and compromise

Every release's `manifest.json` is signed with one minisign key. The manifest lists each binary's SHA-256, so the
signature covers every file a user installs. Images and the manifest are also signed keyless with cosign. That
signature is tied to the release workflow's identity and holds no key that can leak.

| What | Where |
|---|---|
| Secret key | Repository secret `MINISIGN_SECRET_KEY`, used only by the `sign` job of `.github/workflows/release.yml` |
| Public key, trusted by `smith self-update` | `crates/ls-update/update-pubkey.txt` (compiled in as `EMBEDDED_PUBKEY`) |
| Public key, trusted by `install.sh` | `PUBKEY=` in `install.sh` |
| Public key, trusted by `scripts/verify-release.sh` | reads `crates/ls-update/update-pubkey.txt` |
| Public key, shown to users | `apps/docs/content/reference/releases.md`, `get-started/install-the-cli.md`, `self-hosting/quick-start.md` |

Every one of these paths is in `.github/CODEOWNERS`, so a change to any of them waits for the owner.

`smith` trusts exactly one key, the one built into it. A rotation therefore needs one release signed with the old key
that carries the new key. A copy of smith that skips that release has to be reinstalled with `install.sh`.

## Planned rotation

1. On an offline machine, run `minisign -G -p new.pub -s new.key`. Keep `new.key` and its password in the owner's
   password manager. Never commit it or paste it into a chat or an issue.
2. Open a pull request that puts the new public key in every place in the table. The owner reviews it. Merge it.
3. Cut the next release **with the old key still in `MINISIGN_SECRET_KEY`**. Copies of smith that update to it check
   it with the old key and, from then on, trust the new one.
4. Replace `MINISIGN_SECRET_KEY` with the new secret key (Settings > Secrets and variables > Actions).
5. Cut a release candidate and run `scripts/verify-release.sh` against it. Then `smith self-update` from the release
   made in step 3 must pass, and `install.sh` must install it with `LOCKSMITH_REQUIRE_SIGNATURE=1`.
6. Write the change in the release notes, with both keys and the version from which the new key is trusted.

## Compromise (the secret key leaked, or may have)

The old key can't be trusted to hand over to a new one, so there is no transition release.

1. Delete `MINISIGN_SECRET_KEY` right away. Releases fail at the `sign` job until step 3.
2. Check the releases published since the earliest possible exposure. Compare each `manifest.json` with its cosign
   signature and build provenance (`gh attestation verify`). Delete any release whose files don't match, and say so
   in a security advisory.
3. Make a new key (as in step 1 above). Change every place in the table in one pull request. Set the new secret.
   Cut a release.
4. Publish a GitHub security advisory. Tell users that `smith self-update` will refuse the new release, and that
   they must reinstall with `install.sh` (fetched over HTTPS from this repository) and check the new key against
   this repository and the docs.
5. Rotate whatever let the key leak (a workflow, a runner, an account), and write down what happened.
