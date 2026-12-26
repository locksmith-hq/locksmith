//! The seam for the Rust side of paid pages (the Agent Audit recordings). The desktop app in this repository is the free
//! product and has none of them, so this is a no-op here. A private build names its parts in `src/paid/parts.txt` and
//! drops a `src/paid/<name>/` folder (both git-ignored, absent here) with a `commands.txt` and a `mod.rs` exposing
//! `pub fn init() -> tauri::plugin::TauriPlugin<R>`; `build.rs` then generates a `mod` for each and the body of
//! `paid_plugins` into `OUT_DIR`, included below. No committed file names a part, so the open build never follows a
//! `mod` into a file it does not have, mirroring `apps/web`'s committed `console/paid.ts` seam.
include!(concat!(env!("OUT_DIR"), "/paid_mods.rs"));

/// Adds every paid part's Tauri plugin to the app, in `parts.txt` order. Empty in the open build.
pub fn plugins<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    paid_plugins(builder)
}
