# Provider manifests

One TOML file per provider, named `<id>.toml`, listed in `src/registry.rs`. The schema is `src/manifest.rs`; the
design is locksmith-roadmap `docs/design/secrets-provider-integrations.md`.

A REST provider needs nothing but its manifest: `[ops]` describes its check (one read-only call that proves the sign-in, run before a connection is saved), list, get, put (or create and update) and
delete calls with `{{ placeholders }}` (`scope.*`, `config.*`, `auth.*`, `key`, `value`, `remote_id`, `basic_auth`).
Placeholders are checked where they appear: a value only in a request body, a credential only in a header or body.
A write op's `failed` is a JSONPath to errors a provider reports inside a 2xx answer; any match counts as a refusal.

Write a manifest from the provider's own public API documentation. Every manifest runs the conformance suite in
`tests/`; add a recorded answer for each of its calls there.
