use super::sealing::places;
use super::*;
use std::fs::File;

#[test]
fn running_agents_are_found_with_what_they_started() {
    let p = |parent, program: &str, args: &[&str]| Proc {
        parent,
        program: program.into(),
        args: args.iter().map(|s| s.to_string()).collect(),
    };
    let all = HashMap::from([
        (1, p(0, "/sbin/init", &["init"])),
        (10, p(1, "/usr/bin/node", &["node", "/x/bin/codex"])),
        (11, p(10, "/bin/bash", &["bash", "-c", "x"])),
        (12, p(11, "/usr/bin/claude", &["claude"])),
        (20, p(1, "/usr/bin/vim", &["vim", "codex"])),
    ]);
    let mut got = already_running(&Agents::new(&[]), &all);
    got[0].2.sort_unstable();
    assert_eq!(got, [(10, "Codex".to_owned(), vec![10, 11, 12])]);
}

#[test]
fn the_tools_of_an_agent_that_runs_elsewhere_are_one_recording() {
    let p = |parent, line: &str| {
        let args: Vec<String> = line.split(' ').map(str::to_owned).collect();
        let program = args[0].clone();
        Proc {
            parent,
            program,
            args,
        }
    };
    let all = HashMap::from([
        (1, p(0, "/sbin/init")),
        (487, p(1, "/.vm/bin/vsock-ssh-listener -p 10022")),
        (499, p(487, "/.vm/bin/dropbear -i")),
        (
            600,
            p(499, "/usr/local/bin/cmdlauncher -u antigravity -- ls"),
        ),
        (601, p(600, "ls")),
        (
            700,
            p(499, "/usr/local/bin/cmdlauncher -u antigravity -- dd"),
        ),
        (800, p(1, "/usr/sbin/cron")),
    ]);
    let mut got = already_running(&Agents::new(&[]), &all);
    got[0].2.sort_unstable();
    let tree = vec![487, 499, 600, 601, 700];
    assert_eq!(got, [(487, "Antigravity".to_owned(), tree)]);
}

#[test]
fn a_program_that_runs_already_says_what_it_is_made_of() {
    let all = made_of(std::process::id());
    let me = std::env::current_exe().unwrap();
    assert!(matches!(&all[0], Act::Program { path } if Path::new(path) == me));
    let libc = |a: &Act| matches!(a, Act::Read { path } if path.contains("libc.so"));
    assert_eq!(all.iter().filter(|a| libc(a)).count(), 1);
    assert!(made_of(u32::MAX).is_empty());
}

#[test]
fn this_process_is_seen() {
    let me = &processes()[&std::process::id()];
    assert!(me.parent > 0 && me.program.contains("locksmith_agent_audit"));
}

#[test]
fn every_program_of_the_kernel_part_is_attached_and_every_interpreter_known() {
    let c = [
        include_str!("../../bpf/programs.h"),
        include_str!("../../bpf/files.h"),
        include_str!("../../bpf/network.h"),
        include_str!("../../bpf/traffic.h"),
        include_str!("../../bpf/encrypted.h"),
        include_str!("../../bpf/calls.h"),
    ]
    .concat();
    assert_eq!(
        c.matches("BPF_PROG(on_").count(),
        // And `on_refused`, which may be missing.
        1 + STARTS.len() + BEFORE.len() + AFTER.len() + CALLS.len()
    );
    for (p, at) in STARTS.iter().chain(BEFORE).chain(AFTER).chain(CALLS) {
        assert!(
            c.contains(&format!("BPF_PROG({p},")) && c.contains(&format!("/{at}\")")),
            "{p}"
        );
    }
    assert!(
        INTERPRETERS
            .iter()
            .all(|i| agent_audit_core::agents::is_interpreter(i))
    );
}

#[test]
fn functions_are_found_in_the_file_itself_and_a_file_that_lies_is_no_problem() {
    let d = tempfile::tempdir().unwrap();
    let of = |bytes: &[u8]| {
        let p = d.path().join("x.so");
        std::fs::write(&p, bytes).unwrap();
        places(&File::open(p).unwrap(), &["malloc", "nothing_like_it"])
    };
    let libc = std::fs::read_to_string("/proc/self/maps").unwrap();
    let Some(libc) = libc
        .lines()
        .find_map(|l| Some(&l[l.find('/').filter(|_| l.contains("libc.so"))?..]))
    else {
        return; // Built without a shared one.
    };
    let good = std::fs::read(libc).unwrap();
    let found = of(&good);
    assert_eq!(found.len(), 1);
    assert!(found["malloc"] > 0 && found["malloc"] < good.len() as u64);
    assert!(of(b"").is_empty() && of(&good[..200]).is_empty());
    assert!(of(&good[..good.len() / 2]).len() <= 1);
    // Any number of its head can be a lie, also one that says there is far more than there is.
    for at in 16..64 {
        for lie in [0, 1, 0x7f, 0xff] {
            let mut b = good.clone();
            b[at] = lie;
            of(&b);
        }
    }
    // Nor is a file of a terabyte with nothing in it read whole.
    let mut b = good[..64].to_vec();
    b[40..48].copy_from_slice(&0u64.to_le_bytes());
    of(&b);
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(d.path().join("x.so"))
        .unwrap();
    f.set_len(1 << 40).unwrap();
    places(&f, &["malloc"]);
}
