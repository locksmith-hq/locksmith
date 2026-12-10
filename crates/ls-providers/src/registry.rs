//! The built-in provider manifests, compiled into the binary (`manifests/<id>.toml`). Adding a REST provider is
//! adding a file here and a line below; the console, the CLI and the conformance test read this list.

use std::sync::{Arc, OnceLock};

use crate::error::ManifestError;
use crate::manifest::Manifest;

/// `(id, manifest source)`. Kept sorted by id.
pub const BUILTIN: &[(&str, &str)] = &[("render", include_str!("../manifests/render.toml"))];

/// Every built-in manifest, parsed and checked once.
pub fn builtin() -> Result<&'static [Arc<Manifest>], ManifestError> {
    static CELL: OnceLock<Result<Vec<Arc<Manifest>>, ManifestError>> = OnceLock::new();
    CELL.get_or_init(|| {
        BUILTIN
            .iter()
            .map(|(id, src)| {
                let m =
                    Manifest::parse(src).map_err(|e| ManifestError(format!("{id}: {}", e.0)))?;
                if m.id != *id {
                    return Err(ManifestError(format!("{id}: id in file is {}", m.id)));
                }
                Ok(Arc::new(m))
            })
            .collect()
    })
    .as_ref()
    .map(Vec::as_slice)
    .map_err(Clone::clone)
}

/// One built-in manifest by id.
pub fn find(id: &str) -> Option<Arc<Manifest>> {
    builtin().ok()?.iter().find(|m| m.id == id).cloned()
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_builtin_manifest_parses_and_is_sorted() {
        super::builtin().unwrap();
        let ids: Vec<&str> = super::BUILTIN.iter().map(|(id, _)| *id).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ids, sorted);
    }
}
