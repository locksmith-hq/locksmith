//! The browser's only sealing code: `ls-envelope` compiled to WebAssembly (t7 design decision 4).
//!
//! [`seal`] verifies the environment seal key's hybrid (Ed25519 and ML-DSA-65) signature against the pinned verifying
//! key, seals the value under a fresh data key and seals that key to the environment's X-Wing key with HPKE (hybrid
//! post-quantum), then returns the two blobs the API stores.
//! The value is copied once into `SecretBytes` (zeroized on drop when this returns). The JavaScript string it came
//! from cannot be zeroized; the console reads it from the input, passes it here and clears the input.
//!
//! The share-link functions ([`share_public_key`], [`share_seal`], [`share_open`]) take the link key: 32 random
//! bytes the console makes and puts only after `#` in the link.
//!
//! The SSH key functions ([`ssh_key_new`], [`ssh_key_read`]) make or read the key agents log in to a server with. Its
//! private half goes straight into [`seal`].
//!
//! Nothing here logs, and errors are fixed strings that never carry the value or key bytes.

use ls_envelope::{
    KeyId, SealKey, SealTarget, SecretBytes, SecretKey32, ShareBinding, link_public_key,
    open_share, seal_for_environment, seal_share,
};
use ls_ssh::PrivateKey;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// The sealed write: `ciphertext` and `wrapped_dek`, both safe to send.
#[wasm_bindgen]
pub struct Sealed {
    ciphertext: Vec<u8>,
    wrapped_dek: Vec<u8>,
}

#[wasm_bindgen]
impl Sealed {
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
    #[wasm_bindgen(getter, js_name = wrappedDek)]
    pub fn wrapped_dek(&self) -> Vec<u8> {
        self.wrapped_dek.clone()
    }
}

fn arr<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], JsError> {
    b.try_into()
        .map_err(|_| JsError::new(&format!("{what} must be {N} bytes")))
}

/// Seal `value` for one secret version. Ids are the 16 raw bytes of each UUID. Refuses (and seals nothing) when
/// the seal key is not an X-Wing key or its signature does not verify under `verifying_key`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn seal(
    value: &str,
    verifying_key: &[u8],
    org_id: &[u8],
    environment_id: &[u8],
    secret_id: &[u8],
    version: u32,
    key_id: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<Sealed, JsError> {
    if value.is_empty() {
        return Err(JsError::new("the value is empty"));
    }
    let key = SealKey {
        key_id: KeyId(arr(key_id, "key_id")?),
        public_key: public_key.to_vec(),
        signature: signature.to_vec(),
    };
    let target = SealTarget {
        org_id: arr(org_id, "org_id")?,
        environment_id: arr(environment_id, "environment_id")?,
        secret_id: arr(secret_id, "secret_id")?,
        version,
    };
    let value = SecretBytes::new(value.as_bytes().to_vec());
    let w = seal_for_environment(verifying_key, &key, &target, &value).map_err(|e| match e {
        ls_envelope::EnvelopeError::Integrity => {
            JsError::new("the environment key is not signed by this workspace's gateway")
        }
        _ => JsError::new("sealing failed"),
    })?;
    drop(value);
    Ok(Sealed {
        ciphertext: w.ciphertext,
        wrapped_dek: w.wrapped_dek,
    })
}

fn link_key(b: &[u8]) -> Result<SecretKey32, JsError> {
    Ok(SecretKey32::from_bytes(arr(b, "link_key")?))
}

/// The public half of a link key: what the API stores so the gateway can seal a saved secret's data key to it.
#[wasm_bindgen]
pub fn share_public_key(link: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(link_public_key(link_key(link)?).to_bytes().to_vec())
}

/// Seal a pasted `value` for a share link: version 1, bound to `(org, share id)`, its data key sealed to the link
/// key's public half.
#[wasm_bindgen]
pub fn share_seal(
    value: &str,
    link: &[u8],
    org_id: &[u8],
    share_id: &[u8],
) -> Result<Sealed, JsError> {
    if value.is_empty() {
        return Err(JsError::new("the value is empty"));
    }
    let binding = ShareBinding {
        org_id: arr(org_id, "org_id")?,
        bind_id: arr(share_id, "share_id")?,
        version: 1,
    };
    let public = link_public_key(link_key(link)?);
    let value = SecretBytes::new(value.as_bytes().to_vec());
    let s = seal_share(&binding, &public, &value).map_err(|_| JsError::new("sealing failed"))?;
    drop(value);
    Ok(Sealed {
        ciphertext: s.ciphertext,
        wrapped_dek: s.wrapped_dek,
    })
}

/// Open a share with its link key. The value's bytes are returned to show to the person who opened the link.
#[wasm_bindgen]
pub fn share_open(
    link: &[u8],
    org_id: &[u8],
    bind_id: &[u8],
    version: u32,
    ciphertext: &[u8],
    wrapped_dek: &[u8],
) -> Result<Vec<u8>, JsError> {
    let binding = ShareBinding {
        org_id: arr(org_id, "org_id")?,
        bind_id: arr(bind_id, "bind_id")?,
        version,
    };
    let v = open_share(link_key(link)?, &binding, ciphertext, wrapped_dek)
        .map_err(|_| JsError::new("this link does not open: it is wrong or was changed"))?;
    Ok(v.expose().to_vec())
}

/// An SSH key: the file to seal and the line for the server's `authorized_keys`.
#[wasm_bindgen]
pub struct SshKey {
    file: Zeroizing<String>,
    public: String,
}

#[wasm_bindgen]
impl SshKey {
    /// The private key in OpenSSH's format. Only to be sealed.
    #[wasm_bindgen(getter)]
    pub fn file(&self) -> String {
        self.file.as_str().to_owned()
    }
    /// `ssh-ed25519 AAAA…`, with no comment. Not secret.
    #[wasm_bindgen(getter)]
    pub fn public(&self) -> String {
        self.public.clone()
    }
}

/// A new Ed25519 key from 36 random bytes: the seed, and the number OpenSSH's format repeats to check itself.
#[wasm_bindgen]
pub fn ssh_key_new(random: &[u8]) -> Result<SshKey, JsError> {
    let random: Zeroizing<[u8; 36]> = Zeroizing::new(arr(random, "random")?);
    let (seed, check) = random.split_at(32);
    let mut own = Zeroizing::new([0; 32]);
    own.copy_from_slice(seed);
    let check = u32::from_be_bytes(arr(check, "check")?);
    let key = PrivateKey::from_seed(&own);
    Ok(SshKey {
        file: key.to_openssh("locksmith", check),
        public: key.public().to_string(),
    })
}

/// Reads an Ed25519 key `ssh-keygen` wrote without a passphrase. The error says which of those it is not.
#[wasm_bindgen]
pub fn ssh_key_read(file: &str) -> Result<SshKey, JsError> {
    let key =
        PrivateKey::from_openssh(file.as_bytes()).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(SshKey {
        file: Zeroizing::new(file.trim().to_owned() + "\n"),
        public: key.public().to_string(),
    })
}
