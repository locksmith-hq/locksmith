use super::*;

#[test]
fn the_folder_may_be_behind_a_link_and_the_index_may_not() {
    let d = tempfile::tempdir().unwrap();
    let (folder, link) = (d.path().join("kept"), d.path().join("link"));
    std::fs::create_dir(&folder).unwrap();
    std::os::unix::fs::symlink(&folder, &link).unwrap();
    drop(Index::open(&link).unwrap());
    assert!(reader(&link).is_ok());
    // What a link of that name points to stays as it is, and the link goes.
    let theirs = d.path().join("theirs");
    std::fs::write(&theirs, "x").unwrap();
    remove(&folder);
    std::os::unix::fs::symlink(&theirs, folder.join(NAME)).unwrap();
    drop(Index::open(&folder).unwrap());
    assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "x");
    assert!(folder.join(NAME).symlink_metadata().unwrap().is_file());
}

#[test]
fn who_follows_hears_once_it_is_in_the_index_and_a_broken_index_is_made_again() {
    let d = tempfile::tempdir().unwrap();
    let who = "only-index";
    let mut hears = local::hears(who);
    let (wake, woken) = sync_channel(1);
    let folder = d.path().to_owned();
    let thread = std::thread::spawn(move || follow(&folder, &woken));
    let mut heard = || {
        let until = Instant::now() + Duration::from_secs(20);
        while hears().is_empty() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    local::tests::recording(d.path(), "2026-12-27T100000-codex-1.jsonl", who);
    let _ = wake.try_send(());
    heard();
    let known = || -> i64 {
        let db = reader(d.path()).unwrap();
        let count = "SELECT count(*) FROM recording WHERE user = 'only-index'";
        db.query_row(count, [], |r| r.get(0)).unwrap()
    };
    assert_eq!(known(), 1);
    // The other tests have an index too, and the count is one for the whole program.
    let until = Instant::now() + Duration::from_secs(20);
    while left() > 0 {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    // Somebody with the rights to it took a table out.
    let db = Connection::open(d.path().join(NAME)).unwrap();
    db.execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE part")
        .unwrap();
    drop(db);
    local::tests::recording(d.path(), "2026-12-27T100001-codex-2.jsonl", who);
    let until = Instant::now() + Duration::from_secs(40);
    while reader(d.path()).is_ok() {
        let _ = wake.try_send(());
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    }
    heard();
    while !reader(d.path()).is_ok_and(|_| known() == 2) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(wake);
    thread.join().unwrap();
}
