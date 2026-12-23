//! The built-in provider manifests, compiled into the binary (`manifests/<id>.toml`). Adding a REST provider is
//! adding a file here and a line below; the console, the CLI and the conformance test read this list.

use std::sync::{Arc, OnceLock};

use crate::error::ManifestError;
use crate::manifest::Manifest;

/// `(id, manifest source)`. Kept sorted by id.
pub const BUILTIN: &[(&str, &str)] = &[
    (
        "aws-parameter-store",
        include_str!("../manifests/aws-parameter-store.toml"),
    ),
    (
        "aws-secrets-manager",
        include_str!("../manifests/aws-secrets-manager.toml"),
    ),
    (
        "azure-key-vault",
        include_str!("../manifests/azure-key-vault.toml"),
    ),
    ("bitbucket", include_str!("../manifests/bitbucket.toml")),
    ("circleci", include_str!("../manifests/circleci.toml")),
    (
        "cloudflare-workers",
        include_str!("../manifests/cloudflare-workers.toml"),
    ),
    ("databricks", include_str!("../manifests/databricks.toml")),
    (
        "gcp-secret-manager",
        include_str!("../manifests/gcp-secret-manager.toml"),
    ),
    ("github", include_str!("../manifests/github.toml")),
    ("gitlab", include_str!("../manifests/gitlab.toml")),
    ("netlify", include_str!("../manifests/netlify.toml")),
    ("render", include_str!("../manifests/render.toml")),
    ("supabase", include_str!("../manifests/supabase.toml")),
    (
        "terraform-cloud",
        include_str!("../manifests/terraform-cloud.toml"),
    ),
    ("vercel", include_str!("../manifests/vercel.toml")),
];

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
