//! Where programs and libraries encrypt, so that what they send can be read before that.
use crate::safe;
use agent_audit_core::Act;
use agent_audit_core::built_in;
use aya::Ebpf;
use aya::programs::UProbe;
use aya::programs::uprobe::{UProbeAttachLocation, UProbeLinkId, UProbeScope};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

/// Functions that take or give the text of an encrypted connection: OpenSSL and what is built like it, and GnuTLS.
const SEALING: &[(&str, &str)] = &[
    ("tls_write", "SSL_write"),
    ("tls_write", "SSL_write_ex"),
    ("tls_write", "gnutls_record_send"),
    ("tls_read", "SSL_read"),
    ("tls_read_done", "SSL_read"),
    ("tls_read_ex", "SSL_read_ex"),
    ("tls_read_done", "SSL_read_ex"),
    ("tls_read", "gnutls_record_recv"),
    ("tls_read_done", "gnutls_record_recv"),
    ("tls_over", "SSL_free"),
    ("tls_over", "gnutls_deinit"),
];
/// So many files are watched at once, and so much of one is read to find its functions. An agent can make any number of
/// files that look like such a library, and of any size.
const WATCHED: usize = 200;
const READ: u64 = 128 << 20;
/// The code of a large agent, which is looked through once.
const READ_CODE: u64 = 1 << 30;

/// Programs and libraries that encrypt, each looked at once.
#[derive(Default)]
pub struct Sealing {
    /// One message is enough: an agent can make any number of files that fail.
    said: bool,
    seen: HashSet<(u64, u64, i64)>,
    /// What is attached, the oldest first.
    watched: VecDeque<Watched>,
}

struct Watched {
    file: (u64, u64, i64),
    /// Only an administrator can have put it there: the system's own.
    system: bool,
    links: Vec<(&'static str, UProbeLinkId)>,
}

/// Reads parts of a file, up to a limit for all of them.
fn reader(file: &File, size: u64, mut left: u64) -> impl FnMut(u64, u64) -> Option<Vec<u8>> {
    move |at, long| {
        left = left.checked_sub(long)?;
        at.checked_add(long).filter(|end| *end <= size)?;
        let mut b = vec![0; usize::try_from(long).ok()?];
        file.read_exact_at(&mut b, at).ok()?;
        Some(b)
    }
}

/// Where these functions are in a program's file, with only as much memory as is read. The names in the file itself
/// count: no other file it points to is opened. A file that is no such program, or lies about itself, has none.
pub fn places(file: &File, functions: &[&'static str]) -> HashMap<&'static str, u64> {
    fn number(b: &[u8], at: usize, bytes: usize) -> Option<u64> {
        let b = b.get(at..at + bytes)?;
        Some(b.iter().rev().fold(0, |n, x| n << 8 | u64::from(*x)))
    }
    let size = file.metadata().map_or(0, |m| m.len());
    let mut read = reader(file, size, READ);
    let mut out = HashMap::new();
    let mut look = || -> Option<()> {
        let head = read(0, 64)?;
        // 64 bits, the lowest byte first: all that the kernel part is built for.
        if !head.starts_with(b"\x7fELF\x02\x01") {
            return None;
        }
        let half = |at| number(&head, at, 2);
        if (half(54)?, half(58)?) != (56, 64) {
            return None;
        }
        let parts = read(number(&head, 32, 8)?, half(56)? * 56)?;
        let sections = read(number(&head, 40, 8)?, half(60)? * 64)?;
        let sections: Vec<&[u8]> = sections
            .as_chunks::<64>()
            .0
            .iter()
            .map(|s| &s[..])
            .collect();
        let place = |s: &[u8]| Some((number(s, 24, 8)?, number(s, 32, 8)?));
        // The names other programs use, then all of them.
        for kind in [11, 2] {
            for s in sections.iter().filter(|s| number(s, 4, 4) == Some(kind)) {
                let names = sections.get(number(s, 40, 4)? as usize)?;
                let ((at, long), (names_at, names_long)) = (place(s)?, place(names)?);
                let (symbols, names) = (read(at, long)?, read(names_at, names_long)?);
                for symbol in symbols.as_chunks::<24>().0 {
                    let name = names.get(number(symbol, 0, 4)? as usize..).unwrap_or(&[]);
                    let is = |f: &&&str| {
                        name.strip_prefix(f.as_bytes())
                            .is_some_and(|r| r.first() == Some(&0))
                    };
                    let address = number(symbol, 8, 8)?;
                    let Some(f) = functions.iter().find(is).filter(|_| address > 0) else {
                        continue;
                    };
                    let at = parts.as_chunks::<56>().0.iter().find_map(|p| {
                        let inside = address.checked_sub(number(p, 16, 8)?)?;
                        let loaded = number(p, 0, 4)? == 1 && inside < number(p, 32, 8)?;
                        loaded
                            .then(|| number(p, 8, 8)?.checked_add(inside))
                            .flatten()
                    });
                    if let Some(at) = at.filter(|a| *a < size) {
                        out.entry(*f).or_insert(at);
                    }
                }
            }
        }
        Some(())
    };
    look();
    out
}

impl Sealing {
    /// A program that starts, or a library that is opened. One that has none of the functions is left alone, and so is
    /// one that was built without their names, unless it is written in Go: what it sends stays encrypted.
    pub fn look(&mut self, k: Option<&mut Ebpf>, pid: u32, act: &Act) {
        use std::os::unix::fs::MetadataExt;
        let Some(k) = k else { return };
        let path = match act {
            Act::Program { path } => path,
            // Python, Node and others bring their own copies, with names of their own.
            Act::Read { path }
                if path.contains(".so")
                    && path
                        .rsplit('/')
                        .next()
                        .is_some_and(|n| n.contains("ssl") || n.contains("tls")) =>
            {
                path
            }
            _ => return,
        };
        // Nothing in it is written down, only where its functions are, so it is read as an administrator.
        let Ok(file) = safe::named_by(pid, Path::new(path), &safe::ADMIN, false) else {
            return;
        };
        let Ok(m) = file.metadata() else { return };
        if self.seen.len() > 100_000 {
            self.seen.clear();
        }
        let id = (m.dev(), m.ino(), m.mtime());
        if !self.seen.insert(id) {
            return;
        }
        let places = places(&file, &SEALING.iter().map(|s| s.1).collect::<Vec<_>>());
        let mut probes: Vec<(&str, u64)> = SEALING
            .iter()
            .filter_map(|(program, function)| Some((*program, *places.get(function)?)))
            .collect();
        if matches!(act, Act::Program { .. })
            && let Some(go) = agent_audit_core::go::places(&mut reader(&file, m.len(), READ))
        {
            probes.extend([("go_write", go.write), ("go_read", go.read)]);
            probes.extend(go.read_ends.iter().map(|at| ("go_read_done", *at)));
            probes.extend(go.close.map(|at| ("go_over", at)));
        }
        if matches!(act, Act::Program { .. }) && probes.is_empty() {
            match built_in::places(&mut reader(&file, m.len(), READ_CODE)) {
                Some(built_in::Places::Boring(f)) => {
                    probes.extend([
                        ("tls_write", f.write),
                        ("tls_read", f.read),
                        ("tls_read_done", f.read),
                    ]);
                    // Where one is freed cannot be found. The next one at the same place begins with this.
                    probes.extend(f.begin.map(|at| ("tls_over", at)));
                }
                Some(built_in::Places::Aead(f)) => {
                    let found = [
                        ("aead_seal", f.seal),
                        ("aead_seal_scatter", f.seal_scatter),
                        ("aead_open", f.open),
                        ("aead_open_done", f.open),
                        ("aead_open_gather", f.open_gather),
                        ("aead_open_gather_done", f.open_gather),
                    ];
                    probes.extend(found.into_iter().filter_map(|(p, at)| Some((p, at?))));
                }
                None => {}
            }
        }
        if probes.is_empty() {
            return;
        }
        // The ends first: a call that begins before its end is watched would leave what nobody takes away.
        probes.sort_by_key(|(program, _)| !program.ends_with("_done"));
        // The file that was looked at, whatever has its name now.
        let this = format!("/proc/self/fd/{}", file.as_raw_fd());
        let mut links = vec![];
        for (program, at) in probes {
            if let Some(p) = k.program_mut(program)
                && let Ok(p) = <&mut UProbe>::try_from(p)
            {
                match p.attach(
                    UProbeAttachLocation::AbsoluteOffset(at),
                    &this,
                    UProbeScope::AllProcesses,
                ) {
                    Ok(l) => links.push((program, l)),
                    Err(e) if !std::mem::replace(&mut self.said, true) => {
                        eprintln!("Encrypted requests of {path} cannot be read: {e}");
                    }
                    Err(_) => {}
                }
            }
        }
        self.watched.push_back(Watched {
            file: id,
            system: m.uid() == 0,
            links,
        });
        if self.watched.len() > WATCHED {
            // Not the system's: an agent could end the watching of those with many files of its own.
            let at = self.watched.iter().position(|w| !w.system).unwrap_or(0);
            let Some(old) = self.watched.remove(at) else {
                return;
            };
            self.seen.remove(&old.file);
            for (program, l) in old.links.into_iter().rev() {
                if let Some(p) = k.program_mut(program)
                    && let Ok(p) = <&mut UProbe>::try_from(p)
                {
                    let _ = p.detach(l);
                }
            }
        }
    }
}
