//! How often the same thing is told.

/// When a program's read of a file was last told. An agent works for hours and reads a file again for another tool call,
/// which must be seen, but a program that looks at a file all the time must not fill the recording: each time that it is
/// told, the wait for the next one doubles, up to a minute.
#[derive(Default)]
pub struct Told {
    last: u64,
    wait: u64,
}

impl Told {
    pub fn again(&mut self, t: u64) -> bool {
        const FIRST: u64 = 100_000_000;
        const LAST: u64 = 60_000_000_000;
        if self.wait != 0 && t.saturating_sub(self.last) < self.wait {
            return false;
        }
        self.wait = (self.wait * 2).clamp(FIRST, LAST);
        self.last = t;
        true
    }
}
