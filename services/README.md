# services/

Backend services built with Rust and axum. Each service is a Cargo crate in this directory.

Language rule: Rust only. No `package.json` here (enforced by `scripts/tree-check.sh`). Anything that touches secrets lives in Rust.

| Crate | Binary | What it is |
|---|---|---|
| `control-plane` | `locksmith-api`, `locksmith-migrate` | The public HTTP API. Its process is `ls_control_plane::server::run(build)`; a private build passes its own `build`. |
| `core` | `locksmith-core` | Holds the keys (seal signing key, agent signing key, KMS access). Internal routes behind a service token. Also a library: `server::state`, `server::serve`, `AppState::seal_keys`. |
| `server` | `locksmith-server` | The API and the core in one process. The API gets its seal keys from the core without HTTP. Reads the API's variables and the core's `LOCKSMITH_CORE_*`; the core's routes are served only when `LOCKSMITH_CORE_BIND` (loopback) is set. See `server/src/config.rs`. Also `locksmith`, the self-hosted command: `serve api` (API, core and the web console from `LOCKSMITH_CONSOLE_DIR` with its `/config.json`), `serve gateway`, `serve all` (both, for trying it out), `migrate` (refuses a database a newer version migrated), `keys export <file>` and `keys import <file>` (a 0600 JSON backup of the key directory; `serve` warns until the first export), `healthcheck` (decision SH-3). With `LOCKSMITH_DATA_DIR` set it makes every key and token it needs in `<dir>/keys` on first start (`server/src/keys.rs`, decision SH-1); `LOCKSMITH_LOCAL_KEK` is then the key store the API, the core and the gateway use when neither OpenBao nor AWS KMS is set. |
| `gateway` | `locksmith-gateway` | The credential gateway. Its process is the library's `server::run`; `server::prepare` builds it for a binary that runs it next to the API. |

The API and the core do not depend on each other. Only `server` sees both, and it passes the API a trait object (`SealKeySource`), never a key type.

Test commands for each service: [docs/testing.md](../docs/testing.md).
