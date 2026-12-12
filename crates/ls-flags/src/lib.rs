//! Release toggles: turn unfinished code paths on or off without a deploy.
//!
//! A flag is a small document (see [`Flag`]): whether it is on, its named variants and which variant it
//! serves. A [`FlagSource`] hands out the whole set of flags with one version number. [`Flags`] keeps the
//! last good copy in memory, asks the source only when the version changes, and answers every lookup from
//! memory, so a lookup never waits on the network.
//!
//! Every lookup returns an [`Evaluation`]: the value, the variant, a [`Reason`] and, when something went
//! wrong, an [`ErrorCode`]. The shape follows the OpenFeature evaluation result, so a provider for that
//! standard can be added later without changing callers. When anything goes wrong the caller gets the
//! default it passed in, never a panic and never an error to handle.
//!
//! The open build uses [`CodeDefaults`]: no store, every flag answers with the default written at the call
//! site. A hosted build plugs in its own source through the same trait.
//!
//! # Adding a release toggle
//!
//! 1. Pick a key: lowercase letters, digits, `.`, `_` and `-`, up to 64 characters, such as
//!    `console.new-billing-page`.
//! 2. Guard the new path with the default you want everywhere the flag is not set (usually off):
//!    - in the console, `flagOn("console.new-billing-page")` from `apps/web/src/console/flags.ts`
//!      (`flagValue(key, fallback)` for other types); the console reads `GET /v1/flags` once when it
//!      opens a workspace;
//!    - in the control plane, `state.flags().get_value("…", serde_json::Value::Bool(false))`, after
//!      `state.flags().refresh_if_due().await` on that request.
//! 3. Ship with the default. A build with a store turns the flag on there; every other build keeps the
//!    default, so self-hosted installs never depend on a flag.
//! 4. Once the work is out for good, delete the check and the old path, then the flag.

mod cache;
mod eval;
mod flag;
mod source;

pub use cache::{DEFAULT_REFRESH, DEFAULT_TIMEOUT, FlagReader, Flags};
pub use eval::{ErrorCode, Evaluation, FlagType, Reason, evaluate};
pub use flag::{Flag, FlagError, FlagKind, FlagSet, FlagState, validate_key};
pub use source::{CodeDefaults, FlagSource, SourceError, StaticSource};
