//! Reads the lines of a tool as fast as it writes them. A tool that has to wait for room in its pipe loses events, so one
//! thread only takes them out, some more make sense of them, and they are handed over in the order they came.
use std::io::Read;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

/// How much is taken out at once.
const AT_ONCE: usize = 256 * 1024;
/// So many of those may wait for each thread. When even that is full, the tool has to wait after all.
const WAITING: usize = 256;
const THREADS: usize = 4;

/// Hands over what `read` makes of each line, until the tool ends or nobody listens any more (`each` says `false`).
/// `begun` was read from it before.
pub fn in_order<T: Send + 'static>(
    begun: Vec<u8>,
    from: impl Read + Send + 'static,
    read: fn(&str) -> T,
    mut each: impl FnMut(T) -> bool,
) {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().clamp(1, THREADS));
    let (mut to, mut out) = (vec![], vec![]);
    for _ in 0..threads {
        let (some, lines) = sync_channel::<Vec<u8>>(WAITING);
        let (done, ready) = sync_channel::<Vec<T>>(WAITING);
        std::thread::spawn(move || make_sense(&lines, &done, read));
        to.push(some);
        out.push(ready);
    }
    std::thread::spawn(move || take_out(begun, from, &to));
    // Each thread gets every so many-th part, so the parts are in order when the threads are asked in turn.
    for ready in out.iter().cycle() {
        let Ok(some) = ready.recv() else {
            return;
        };
        for one in some {
            if !each(one) {
                return;
            }
        }
    }
}

fn make_sense<T>(lines: &Receiver<Vec<u8>>, done: &SyncSender<Vec<T>>, read: fn(&str) -> T) {
    for some in lines {
        let some = String::from_utf8_lossy(&some);
        if done.send(some.lines().map(read).collect()).is_err() {
            return;
        }
    }
}

/// Whole lines only: the beginning of one waits for its end.
fn take_out(mut have: Vec<u8>, mut from: impl Read, to: &[SyncSender<Vec<u8>>]) {
    let mut buffer = vec![0; AT_ONCE];
    let mut next = to.iter().cycle();
    let mut hand_over =
        |some: Vec<u8>| some.is_empty() || next.next().is_some_and(|t| t.send(some).is_ok());
    loop {
        let end = have.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let rest = have.split_off(end);
        if !hand_over(std::mem::replace(&mut have, rest)) {
            return;
        }
        // A line can be longer than what is taken out at once.
        loop {
            let n = match from.read(&mut buffer) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => 0,
            };
            if n == 0 {
                hand_over(have);
                return;
            }
            have.extend_from_slice(&buffer[..n]);
            if buffer[..n].contains(&b'\n') {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    /// Gives a few bytes at a time, as a pipe does.
    struct Few(Vec<u8>, usize);
    impl Read for Few {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.1 = self.1 % 97 + 13;
            let n = self.1.min(self.0.len()).min(b.len());
            b[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(n)
        }
    }

    #[test]
    fn every_line_comes_once_and_in_order() {
        let all: String = (1..5000)
            .map(|n| format!("{n}{}\n", " ".repeat(n % 300)))
            .collect();
        // The last one has no end.
        let from = Few(format!("{all}5000").into_bytes(), 0);
        let mut got = vec![];
        let number = |l: &str| l.trim().parse::<u32>().ok();
        in_order(b"0\n".to_vec(), from, number, |n| {
            got.push(n);
            true
        });
        assert_eq!(got, (0..=5000).map(Some).collect::<Vec<_>>());
    }

    #[test]
    fn a_line_that_is_no_text_does_not_end_it() {
        let from = Few(b"a\n\xff\xfe\nb\n".to_vec(), 0);
        let mut got = vec![];
        in_order(vec![], from, str::to_owned, |l| {
            got.push(l);
            true
        });
        assert_eq!(got, ["a", "\u{fffd}\u{fffd}", "b"]);
    }

    #[test]
    fn a_line_is_handed_over_when_it_comes() {
        let (from, mut to) = std::io::pipe().unwrap();
        let (say, heard) = channel();
        let all = std::thread::spawn(move || {
            in_order(vec![], from, str::to_owned, |l| say.send(l).is_ok());
        });
        for l in ["one", "two", "three"] {
            std::io::Write::write_all(&mut to, format!("{l}\n").as_bytes()).unwrap();
            assert_eq!(heard.recv_timeout(Duration::from_secs(5)).unwrap(), l);
        }
        // The tool ended.
        drop(to);
        all.join().unwrap();
        assert!(heard.recv().is_err());
    }

    #[test]
    fn nobody_listens_any_more() {
        let mut got = 0;
        in_order(
            b"1\n2\n3\n".to_vec(),
            std::io::repeat(b'\n'),
            str::len,
            |_| {
                got += 1;
                got < 2
            },
        );
        assert_eq!(got, 2);
    }
}
