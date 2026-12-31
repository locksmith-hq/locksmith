//! How late the system tells what happened. A Mac with too much to do hands its events over minutes after they happened, and
//! the app says so while that is the case. Asked with `late` over the socket (`src/local.rs`), in whole minutes.
#[cfg(any(test, target_os = "macos"))]
pub use follow::Late;
use std::sync::atomic::{AtomicU64, Ordering};

/// What was told last.
static MINUTES: AtomicU64 = AtomicU64::new(0);

/// In minutes, at least one while it is late; 0 when it is not, or when the system does not tell its events in order.
pub fn minutes() -> u64 {
    MINUTES.load(Ordering::Relaxed)
}

#[cfg(any(test, target_os = "macos"))]
mod follow {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    /// Later than this is late, and once it is, only less than `OVER` is on time again.
    const LATE: Duration = Duration::from_secs(30);
    const OVER: Duration = Duration::from_secs(10);
    /// How long it must stay so. After a sleep the first events are from before it.
    const STAYS: Duration = Duration::from_secs(5);
    /// Another number of minutes is told when it is off by more than this, so that it does not go back and forth.
    const OFF: Duration = Duration::from_secs(40);

    /// Follows how late one source is.
    #[derive(Default)]
    pub struct Late {
        /// How old the newest event was when it came, and when that was. `Instant` stands still while a Mac sleeps.
        newest: Option<(Duration, Instant)>,
        /// Since when something else is right than what was told.
        since: Option<Instant>,
        told: u64,
    }

    impl Late {
        /// An event came, this old.
        pub fn came(&mut self, old: Duration, at: Instant) {
            self.newest = Some((old, at));
        }

        /// The minutes, when others are right now than before.
        fn turned(&mut self, now: Instant) -> Option<u64> {
            let (old, at) = self.newest?;
            // While nothing comes it gets later still.
            let late = old + now.saturating_duration_since(at);
            let right = if self.told == 0 {
                late < LATE
            } else {
                late >= OVER && late.abs_diff(Duration::from_secs(self.told * 60)) <= OFF
            };
            if right {
                self.since = None;
                return None;
            }
            if now.saturating_duration_since(*self.since.get_or_insert(now)) < STAYS {
                return None;
            }
            self.since = None;
            let minutes = if late < OVER {
                0
            } else {
                ((late.as_secs() + 30) / 60).max(1)
            };
            (minutes != self.told).then(|| {
                self.told = minutes;
                minutes
            })
        }

        /// Keeps it for who asks. True when it changed, which who follows wants to hear.
        pub fn keep(&mut self) -> bool {
            let turned = self.turned(Instant::now());
            if let Some(minutes) = turned {
                super::MINUTES.store(minutes, Ordering::Relaxed);
            }
            turned.is_some()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const fn s(n: u64) -> Duration {
            Duration::from_secs(n)
        }

        #[test]
        fn it_is_late_after_half_a_minute_and_until_it_caught_up() {
            let (mut l, t) = (Late::default(), Instant::now());
            // Nothing came yet: nobody knows.
            assert_eq!(l.turned(t + s(900)), None);
            l.came(s(2), t);
            assert_eq!(l.turned(t + s(20)), None);
            // Nothing comes any more.
            assert_eq!(l.turned(t + s(29)), None);
            assert_eq!(l.turned(t + s(34)), Some(1));
            assert_eq!(l.turned(t + s(40)), None);
            l.came(s(245), t + s(50));
            assert_eq!(l.turned(t + s(50)), None);
            assert_eq!(l.turned(t + s(55)), Some(4));
            // Catching up, but not there yet.
            l.came(s(15), t + s(60));
            assert_eq!(l.turned(t + s(60)), None);
            l.came(s(12), t + s(65));
            assert_eq!(l.turned(t + s(65)), Some(1));
            l.came(s(1), t + s(70));
            assert_eq!(l.turned(t + s(70)), None);
            l.came(s(1), t + s(75));
            assert_eq!(l.turned(t + s(75)), Some(0));
        }

        #[test]
        fn what_was_still_told_after_a_sleep_is_not_late() {
            let (mut l, t) = (Late::default(), Instant::now());
            l.came(s(8 * 3600), t);
            assert_eq!(l.turned(t), None);
            l.came(s(1), t + s(1));
            assert_eq!(l.turned(t + s(1)), None);
            assert_eq!(l.turned(t + s(7)), None);
        }
    }
}
