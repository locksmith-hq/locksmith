//! The part of Agent Audit that is the same on every computer.
//!
//! A platform backend (Linux, macOS, Windows) or an agent's hook turns what it sees into [`Act`]s. This crate takes
//! secrets out ([`clean`]), writes them as a chained file ([`store`]), and reads a file back to answer "why did this
//! happen" ([`story`]). It has no unsafe code and no platform code, so all of it is tested on any computer.
#![forbid(unsafe_code)]

pub mod aead;
mod again;
pub mod agents;
pub mod antigravity;
pub mod boring;
pub mod built_in;
pub mod clean;
pub mod content;
mod errors;
pub mod exposed;
pub mod follow;
pub mod go;
pub mod hooks;
pub mod http2;
pub mod keep;
pub mod kinds;
pub mod linux;
pub mod listed;
pub mod logs;
pub mod macos;
pub mod maybe;
pub mod model;
pub mod names;
pub mod row;
pub mod secret;
pub mod shared;
pub mod sqlite;
pub mod store;
pub mod story;
mod sub;
pub mod websocket;
pub mod windows;
pub mod wire;

pub use row::{Act, Left, Row, Source, Sub};
