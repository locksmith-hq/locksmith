//! What the app remembers of its findings.

use super::*;

/// The app started again, with what it kept.
pub(super) fn started(home: &Home) -> Scan {
    let mut s = Scan::at(&home.0.join("config"), &["Documents"]);
    s.run(&home.0);
    s
}

/// The file, the name and the end of each resolved finding.
pub(super) fn resolved(home: &Home, s: &Scan) -> Vec<(String, Option<String>, How)> {
    let all = s.report(&home.0).resolved.into_iter();
    all.map(|r| (r.file, r.name, r.how)).collect()
}

pub(super) fn wait() {
    std::thread::sleep(Duration::from_millis(20));
}

#[test]
fn a_finding_that_was_removed_is_resolved_and_open_again_when_it_is_back() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    home.write("blog/.env", &key);
    let s = started(&home);
    let since = s.report(&home.0).findings[0].since;
    assert!(since.is_some() && resolved(&home, &s).is_empty());
    // By hand, one while the app is open and one while it is not.
    let mut s = started(&home);
    assert_eq!(s.report(&home.0).findings[0].since, since);
    wait();
    home.write("shop/.env", "PORT=1\n");
    s.round(&home.0);
    std::fs::remove_file(home.0.join("blog/.env")).unwrap();
    let s = started(&home);
    let gone = |file: &str| (file.into(), Some("STRIPE_KEY".into()), How::Removed);
    let mut all = resolved(&home, &s);
    all.sort_by(|a, b| b.0.cmp(&a.0));
    assert_eq!(all, [gone("~/shop/.env"), gone("~/blog/.env")]);
    assert!(home.shown(&s).is_empty());
    home.write("shop/.env", &key);
    let s = started(&home);
    assert_eq!(resolved(&home, &s), [gone("~/blog/.env")]);
    assert_eq!(home.shown(&s).len(), 1);
    // Nothing of a key is kept, and only the user can read the list.
    let file = home.0.join("config").join(store::NAME);
    let text = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned();
    assert!(text.contains("STRIPE_KEY") && !text.contains(&stripe()[8..]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn what_was_looked_at_is_remembered_also_in_the_database_of_the_version_before() {
    let home = Home::new();
    let config = home.0.join("config");
    let open = || Store::open(&config).unwrap();
    open().add_folder("work", true).unwrap();
    open()
        .db
        .execute_batch("DROP TABLE looked; DROP TABLE sought; PRAGMA user_version = 1;")
        .unwrap();
    assert!(open().looked().is_empty());
    assert_eq!(open().folders(), ["work"]);
    let marks =
        |all: std::ops::Range<u64>| all.map(|n| format!("rec_{n} 0 1 0")).collect::<Vec<_>>();
    open().look(&marks(0..1), 1).unwrap();
    open().look(&marks(1..2), 2).unwrap();
    // One far too long is none.
    open().look(&["x".repeat(301)], 3).unwrap();
    assert_eq!(open().looked(), ["rec_1 0 1 0", "rec_0 0 1 0"]);
    // Only the newest stay.
    open().look(&marks(1000..1499), 4).unwrap();
    let kept = open().looked();
    assert_eq!((kept.len(), kept[499].as_str()), (500, "rec_1 0 1 0"));
}

#[test]
fn a_finding_the_user_hides_is_not_called_removed() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    started(&home);
    home.write(".locksmithignore", "/shop/.env stripe-live-key\n");
    let s = started(&home);
    assert!(home.shown(&s).is_empty() && resolved(&home, &s).is_empty());
}

#[test]
fn a_moved_key_is_resolved_as_moved() {
    let (server, _) = workspace();
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let mut s = started(&home);
    let id = s.report(&home.0).findings[0].id;
    let done = s.move_key(&server.signed_in(), id, &target("STRIPE_KEY"));
    assert_eq!(done.unwrap(), Outcome::Moved);
    let moved = ("~/shop/.env".into(), Some("STRIPE_KEY".into()), How::Moved);
    assert_eq!(resolved(&home, &s), [moved]);
}

#[test]
fn a_key_that_gets_another_name_is_not_resolved() {
    let home = Home::new();
    home.write("shop/.env", &format!("OLD={}\n", stripe()));
    let mut s = started(&home);
    let since = |s: &Scan| s.report(&home.0).findings[0].since;
    let first = since(&s);
    assert!(first.is_some());
    wait();
    home.write("shop/.env", &format!("NEW={}\n", stripe()));
    s.round(&home.0);
    assert!(resolved(&home, &s).is_empty());
    assert_eq!(since(&s), first);
}

#[test]
fn a_finding_keeps_its_page_when_it_is_resolved_and_when_it_is_back() {
    let home = Home::new();
    let (one, two) = (stripe(), stripe().replace('a', "b"));
    let file = "shop/.env";
    home.write(file, &format!("KEY={one}\nKEY={two}\n"));
    let mut s = started(&home);
    let open = |s: &Scan| -> Vec<u64> {
        let all = s.report(&home.0).findings.into_iter();
        all.map(|f| f.page).collect()
    };
    let gone = |s: &Scan| -> Vec<u64> {
        let all = s.report(&home.0).resolved.into_iter();
        all.map(|r| r.page).collect()
    };
    let [first, second] = open(&s)[..] else {
        panic!("two keys of one name are two findings")
    };
    assert_ne!(first, second);
    // The one that stays is not taken for the one that went, though they are called the same.
    let id = s.findings[0].id;
    assert!(s.remove_keys(&[id], &home.0).is_empty());
    assert_eq!((open(&s), gone(&s)), (vec![second], vec![first]));
    wait();
    home.write(file, &format!("KEY={one}\nKEY={two}\n"));
    s.round(&home.0);
    let mut back = open(&s);
    back.sort_unstable();
    assert_eq!((back, gone(&s)), (vec![first, second], vec![]));
    // Two of one name that go together come back as the two they were, one after the other too.
    let both = format!("KEY={one}\nKEY={two}\n");
    for (text, left) in [
        ("", 0),
        (both.as_str(), 2),
        ("", 0),
        (&format!("KEY={one}\n"), 1),
        (&both, 2),
    ] {
        wait();
        home.write(file, text);
        s.round(&home.0);
        assert_eq!((open(&s).len(), gone(&s).len()), (left, 2 - left));
        let mut all = [open(&s), gone(&s)].concat();
        all.sort_unstable();
        assert_eq!(all, [first, second]);
    }
    let second = open(&s)[1];
    // Another key in its place has its page and not its number, so what was asked for the old one is not done to it.
    let id = s.findings[1].id;
    wait();
    home.write(file, &format!("KEY={one}\nKEY={}\n", two.replace('b', "c")));
    s.round(&home.0);
    assert_eq!(open(&s)[1], second);
    assert_ne!(s.findings[1].id, id);
    // The app started again names what it kept.
    let s = started(&home);
    assert!(open(&s).iter().all(|p| *p > 0) && open(&s)[0] != open(&s)[1]);
}

#[test]
fn a_resolved_finding_leaves_the_list_after_a_month() {
    let home = Home::new();
    let day = |n: u64| millis(SystemTime::now() - Duration::from_secs(n * 24 * 60 * 60)).unwrap();
    let entry = |file: &str, at: u64| {
        format!(
            r#"{{"path":"/{file}/.env","rule":"npm-token","name":null,"since":1,"resolved":{{"how":"moved","at":{at}}}}}"#
        )
    };
    let all = format!("[{},{}]", entry("old", day(31)), entry("new", day(29)));
    home.write("config/findings.json", &all);
    let kept = ("/new/.env".into(), None, How::Moved);
    assert_eq!(resolved(&home, &started(&home)), [kept]);
}

/// The app started again, and the window asks for the list.
fn opened(home: &Home) -> Scan {
    let mut s = Scan::at(&home.0.join("config"), &["Documents"]);
    s.refresh(&home.0, false);
    s
}

#[test]
fn after_a_start_the_list_is_there_without_another_scan() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    home.write("blog/.env", "PORT=1\n");
    let s = started(&home);
    let first = s.report(&home.0);
    drop(s);
    wait();
    home.write("blog/.env", &key);
    home.write("later/.env", &key);
    let mut s = opened(&home);
    let now = s.report(&home.0);
    // What changed is read, and nothing else is looked for until the next scan.
    let files: Vec<_> = now.findings.iter().map(|f| f.file.as_str()).collect();
    assert_eq!(files, ["~/shop/.env", "~/blog/.env"]);
    assert_eq!((now.at, now.files), (first.at, first.files));
    let (was, is) = (&first.findings[0], &now.findings[0]);
    assert_eq!(
        (was.page, was.since, &was.lines),
        (is.page, is.since, &is.lines)
    );
    assert!(s.around(is.id).is_ok());
    s.refresh(&home.0, true);
    assert_eq!(home.shown(&s).len(), 3);
    // Another build of the app may find more.
    s.store.db.execute("UPDATE scan SET app = 1", []).unwrap();
    drop(s);
    home.write("last/.env", &key);
    assert_eq!(home.shown(&opened(&home)).len(), 4);
}

#[test]
fn what_was_in_files_before_the_database_is_brought_over_once() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    home.write("Documents/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let open = format!(
        r#"[{{"path":{:?},"rule":"stripe-live-key","name":"STRIPE_KEY","since":7,"resolved":null}}]"#,
        home.path("shop/.env")
    );
    let (hidden, other) = ("a".repeat(24), "b".repeat(24));
    home.write("config/findings.json", &open);
    home.write("config/scanned-folders.json", r#"["Documents"]"#);
    home.write("config/dismissed.json", &format!(r#"{{"{hidden}":5}}"#));
    let s = opened(&home);
    let report = s.report(&home.0);
    let since = |file: &str| {
        report
            .findings
            .iter()
            .find(|f| f.file == file)
            .unwrap()
            .since
    };
    assert_eq!(since("~/shop/.env"), Some(7));
    assert!(since("~/Documents/.env") > Some(7) && report.folders[0].added);
    assert!(s.store.is_dismissed(&hidden) && !s.store.is_dismissed(&other));
    let mut left: Vec<_> = std::fs::read_dir(home.0.join("config")).unwrap().collect();
    left.retain(|e| {
        let name = e.as_ref().unwrap().file_name();
        name.to_string_lossy().ends_with(".json")
    });
    assert!(left.is_empty());
}

#[test]
fn a_broken_database_is_made_anew_and_one_of_a_newer_app_stays() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let file = format!("config/{}", store::NAME);
    home.write(&file, &"no database at all ".repeat(100));
    drop(started(&home));
    assert_eq!(home.shown(&opened(&home)).len(), 1);
    let s = started(&home);
    s.store.db.pragma_update(None, "user_version", 99).unwrap();
    drop(s);
    let before = std::fs::read(home.0.join(&file)).unwrap();
    // The app works, and says that it cannot keep what the user chose.
    let mut s = opened(&home);
    assert_eq!(home.shown(&s).len(), 1);
    home.write("Documents/a.txt", "x");
    let why = s.add_folder("Documents", true, &home.0).unwrap_err();
    assert_eq!(why.message, "This could not be saved. Try again.");
    assert_eq!(std::fs::read(home.0.join(&file)).unwrap(), before);
}

#[test]
fn a_database_that_fails_later_does_not_stop_the_app() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let mut s = started(&home);
    s.store
        .db
        .execute_batch("DROP TABLE file; DROP TABLE finding")
        .unwrap();
    s.refresh(&home.0, true);
    assert_eq!(home.shown(&s).len(), 1);
    assert!(s.add_folder("Documents", true, &home.0).is_err());
}
