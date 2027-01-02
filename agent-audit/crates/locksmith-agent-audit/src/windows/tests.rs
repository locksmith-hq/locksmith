use super::*;
use std::path::Path;

#[test]
fn an_answer_gives_its_addresses_a_name() {
    let got = named("a.test", "type:  5 b.test;::ffff:192.0.2.1;2001:db8::1;");
    let ips: Vec<_> = got.iter().map(|g| g.1.to_string()).collect();
    assert_eq!(ips, ["192.0.2.1", "2001:db8::1"]);
    assert_eq!(got[0].0, "a.test");
    assert!(named("a.test", "").is_empty());
}

#[test]
fn programs_are_found_like_the_command_line_does() {
    assert!(
        find("cmd")
            .to_string_lossy()
            .to_lowercase()
            .ends_with("cmd.exe")
    );
    assert_eq!(find("no-such-program"), Path::new("no-such-program"));
    assert!(drives().iter().any(|d| d.1 == "C:"));
    assert!(exists(std::process::id()));
    assert_eq!(whole_command(4, "short".into()), "short");
    let all = running().unwrap();
    let me = all.iter().find(|r| r.pid == std::process::id()).unwrap();
    assert!(
        me.program.contains(r":\") && me.program.ends_with(".exe"),
        "{}",
        me.program
    );
    assert!(!me.args.is_empty() && all.iter().any(|r| r.pid == me.parent));
    assert!(whole_command(0, "x".repeat(511)).ends_with('…'));
    assert_eq!(unix(116_444_736_000_000_001), 100);
}

/// What Windows' own tool says about the rights of a folder.
fn rights(p: &Path) -> String {
    let out = Command::new("icacls").arg(p).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn a_folder_somebody_else_made_first_is_not_used() {
    let d = tempfile::tempdir().unwrap();
    let theirs = d.path().join("theirs");
    std::fs::create_dir(&theirs).unwrap();
    // Everyone, who is no administrator.
    let gave = Command::new("icacls")
        .arg(&theirs)
        .args(["/setowner", "*S-1-1-0"])
        .status();
    assert!(gave.unwrap().success());
    let e = own_folder(&theirs).unwrap_err().to_string();
    assert!(e.contains("was not made by an administrator"), "{e}");
    std::fs::write(d.path().join("file"), "").unwrap();
    assert!(own_folder(&d.path().join("file")).is_err());
    assert!(own_folder(&d.path().join("none/below")).is_err());
}

#[test]
fn only_administrators_have_rights_in_the_folder() {
    let d = tempfile::tempdir().unwrap();
    let ours = d.path().join("ours");
    own_folder(&ours).unwrap();
    let first = rights(&ours);
    assert_eq!(first.matches("(OI)(CI)(F)").count(), 2, "{first}");
    assert!(!first.contains("(I)"), "{first}");
    // Rights that were added since go when the recorder starts again.
    let more = Command::new("icacls")
        .arg(&ours)
        .args(["/grant", "*S-1-1-0:(OI)(CI)F"])
        .status();
    assert!(more.unwrap().success());
    assert_ne!(rights(&ours), first);
    own_folder(&ours).unwrap();
    assert_eq!(rights(&ours), first);
}
