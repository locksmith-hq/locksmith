//! A stand-in for the core where an environment gets its seal key.

use ls_control_plane::seal_keys::{ProvisionedSealKey, SealKeyFuture, SealKeySource};
use uuid::Uuid;

/// A seal key as the core would make it; its bytes only have the right lengths.
pub fn seal_key(key_id: Uuid) -> ProvisionedSealKey {
    ProvisionedSealKey {
        key_id,
        public_key: vec![7; 1216],
        wrapped_private_key: vec![8; 80],
        wrap_key_id: "gateway:v1".to_owned(),
        signature: vec![9; 64 + 3309],
        signing_key_id: "seal-sign:0102030405060708".to_owned(),
    }
}

/// Makes a new seal key each time it is asked.
pub struct FakeCore;

impl SealKeySource for FakeCore {
    fn provision(&self, _org_id: Uuid, _environment_id: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async { Ok(seal_key(Uuid::now_v7())) })
    }
}
