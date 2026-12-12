//! HPKE's randomness for one X-Wing seal: exactly the bytes given, so the caller draws them from
//! the OS (fallible, no panic) and the seal refuses output when the library asked for more.

use hpke::rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;

pub(crate) struct FixedRng<'a> {
    bytes: &'a [u8],
    used: usize,
    overdrawn: bool,
}

impl<'a> FixedRng<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            used: 0,
            overdrawn: false,
        }
    }

    pub(crate) fn exactly_consumed(&self) -> bool {
        !self.overdrawn && self.used == self.bytes.len()
    }
}

impl TryRng for FixedRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.used + dst.len();
        if end > self.bytes.len() {
            self.overdrawn = true;
            dst.fill(0);
        } else {
            dst.copy_from_slice(&self.bytes[self.used..end]);
            self.used = end;
        }
        Ok(())
    }
}

// Sound only because every caller passes fresh OS randomness and refuses the output when the
// library asked for more than it got ([`FixedRng::exactly_consumed`]).
impl TryCryptoRng for FixedRng<'_> {}
