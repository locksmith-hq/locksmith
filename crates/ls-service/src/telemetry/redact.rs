//! The secret scanner every telemetry exit runs. It lives in `ls_redact::shapes` (Apache-2.0),
//! so the `smith` CLI scans a support bundle with the very same rules; this module re-exports it
//! for the services.

pub use ls_redact::shapes::*;
