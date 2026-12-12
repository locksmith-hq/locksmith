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

mod cache;
mod eval;
mod flag;
mod source;

pub use cache::{DEFAULT_REFRESH, DEFAULT_TIMEOUT, FlagReader, Flags};
pub use eval::{ErrorCode, Evaluation, FlagType, Reason, evaluate};
pub use flag::{Flag, FlagError, FlagKind, FlagSet, FlagState, validate_key};
pub use source::{CodeDefaults, FlagSource, SourceError, StaticSource};
