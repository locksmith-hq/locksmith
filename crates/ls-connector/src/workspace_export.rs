//! The values of a workspace that a user exports (`smith export --workspace`).
//!
//! They come sealed to a key pair made here for this one export. Its private half never leaves this process's memory, so
//! neither the server's API nor anything between can open them. Nothing here is written to disk, and no value is part of
//! an error.

use ls_envelope::{SecretKey32, link_public_key};

use super::service_account::{Item, ServerSecret, copy, open, ref_bytes};
use super::*;

/// The key pair of one export. No `Debug`.
pub struct ExportKey(SecretKey32);

/// One secret of a page.
pub struct Exported {
    pub project: String,
    pub environment: String,
    pub secret: ServerSecret,
}

/// Where a secret is that has no value to export, and why.
#[derive(Debug, Deserialize)]
pub struct LeftOut {
    pub project: String,
    pub environment: String,
    pub name: String,
    pub reason: String,
}

pub struct Page {
    pub items: Vec<Exported>,
    pub left_out: Vec<LeftOut>,
    /// What to ask the next page with; none on the last one.
    pub next: Option<String>,
}

#[derive(Deserialize)]
struct Placed {
    project: String,
    environment: String,
    #[serde(flatten)]
    item: Item,
}

#[derive(Deserialize)]
struct Answer {
    org_ref: String,
    items: Vec<Placed>,
    left_out: Vec<LeftOut>,
    next: Option<String>,
}

impl ExportKey {
    pub fn new() -> Result<Self> {
        SecretKey32::random()
            .map(Self)
            .map_err(|_| fail("cannot make a key"))
    }

    /// What the server seals to, in base64.
    pub fn public(&self) -> String {
        B64.encode(link_public_key(copy(&self.0)).to_bytes())
    }

    /// Opens every value of the server's answer, or none.
    pub fn open(&self, page: &[u8]) -> Result<Page> {
        let page: Answer = serde_json::from_slice(page)
            .map_err(|_| fail("the server's answer to the export could not be read"))?;
        let org_id = ref_bytes(&page.org_ref)?;
        let items = page
            .items
            .into_iter()
            .map(|p| {
                Ok(Exported {
                    project: p.project,
                    environment: p.environment,
                    secret: open(&self.0, org_id, p.item)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Page {
            items,
            left_out: page.left_out,
            next: page.next,
        })
    }
}
