use super::*;

#[test]
fn status_says_when_nothing_arrives_at_the_server() {
    let s = |sent, problem: Option<&str>| crate::send::State {
        sent,
        problem: problem.map(str::to_owned),
    };
    assert!(how(&s(None, None), 9).contains("nothing was sent yet"));
    assert!(how(&s(Some(5), None), 9).contains("just now"));
    assert!(how(&s(Some(0), None), 600).contains("10 minutes ago"));
    let bad = how(&s(Some(0), Some("offline")), 36_000);
    assert!(bad.contains("NOT ARRIVING: offline") && bad.contains("10 hours ago"));
}

#[test]
fn a_recorder_that_does_not_start_at_once_is_started_again() {
    let mut tries = 0;
    let mut works_at = |n| {
        tries = 0;
        let start = || {
            tries += 1;
            (tries >= n).then_some(()).ok_or("busy".into())
        };
        let done = in_the_end(start, Duration::ZERO).is_ok();
        (done, tries)
    };
    assert_eq!(works_at(1), (true, 1));
    assert_eq!(works_at(4), (true, 4));
    assert_eq!(works_at(9), (false, 6));
}

#[test]
fn a_name_cannot_add_a_setting_to_the_service() {
    let odd = vec![
        "--agent".to_owned(),
        "a\" --to /tmp \"".to_owned(),
        "--agent".to_owned(),
        "<x>&".to_owned(),
    ];
    assert!(
        plan(System::Linux, &odd)
            .text
            .contains(r#""--agent" "a\" --to /tmp \"""#)
    );
    assert!(
        plan(System::MacOs, &odd)
            .text
            .contains("<string>&lt;x&gt;&amp;</string>")
    );
    let w = plan(System::Windows, &odd).text;
    let given: Vec<String> = serde_json::from_str(&w).unwrap();
    assert_eq!((given[0].as_str(), &given[1..]), ("watch", &odd[..]));
    assert!(plan(System::Linux, &[]).text.contains(" watch\n"));
}

#[test]
fn an_update_lets_the_app_ask_a_recorder_from_before() {
    let unit = plan(System::Linux, &[]).text;
    // It could not read files with the rights of another account either.
    let before = unit
        .replace(RUNTIME, "")
        .replace(" CAP_SETUID CAP_SETGID", "");
    assert!(before.contains("CAP_SYS_RESOURCE\n"));
    assert!(before != unit && with_runtime(&before) == unit);
    assert_eq!(with_runtime(&unit), unit);
    let mac = plan(System::MacOs, &[]).text;
    assert_eq!(with_runtime(&mac), mac);
}

#[test]
fn a_service_that_ends_at_quit_is_started_by_the_app_and_an_update_keeps_it_so() {
    let unit = plan(System::Linux, &[]).text;
    let ends = that_ends(System::Linux, &unit, None);
    assert!(ends.contains("Restart=always\nRestartPreventExitStatus=77\n"));
    assert!(ends.contains("RuntimeDirectoryPreserve=yes\n"));
    assert_eq!(that_ends(System::Linux, &ends, None), ends);
    assert_eq!(with_runtime(&ends), ends);
    assert_eq!(with_network(&with_network(&ends, true), false), ends);
    assert!(socket_unit().contains(SOCKET_LINUX));

    let to = program(System::MacOs);
    let app = Path::new("/Applications/A & B/Locksmith.app");
    let ends = that_ends(System::MacOs, &plist(&to, &[]), Some(app));
    for has in [
        "<key>SuccessfulExit</key><false/>",
        SOCKET_MACOS,
        "<string>/Applications/A &amp; B/Locksmith.app</string>",
        "<key>RunAtLoad</key><true/>",
    ] {
        assert!(ends.contains(has), "{has}");
    }
    assert_eq!(
        moved(&that_ends(System::MacOs, &ends, Some(app)), &to),
        ends
    );
    assert!(!that_ends(System::MacOs, &plist(&to, &[]), None).contains("WatchPaths"));
    assert_eq!(that_ends(System::Windows, "[]", None), "[]");
}

#[test]
fn it_has_no_network_until_it_sends() {
    let unit = plan(System::Linux, &[]).text;
    assert!(unit.contains(NO_NETWORK) && with_network(&unit, false) == unit);
    let open = with_network(&unit, true);
    assert!(!open.contains("PrivateNetwork") && with_network(&open, false) == unit);
}

#[test]
fn a_kernel_that_cannot_be_traced_tells_a_service_with_the_right_for_it() {
    let unit = plan(System::Linux, &[]).text;
    assert!(!unit.contains("CAP_NET_ADMIN") && for_kernel(&unit, true) == unit);
    let told = for_kernel(&unit, false);
    assert!(told.contains("\nCapabilityBoundingSet=CAP_NET_ADMIN ") && !told.contains(NO_NETWORK));
    // Again after an update, and after recordings are no longer sent.
    assert_eq!(for_kernel(&with_runtime(&told), false), told);
    assert_eq!(for_kernel(&with_network(&told, false), false), told);
    // The computer got another kernel.
    assert_eq!(with_network(&for_kernel(&told, true), false), unit);
    let mac = plan(System::MacOs, &[]).text;
    assert_eq!(for_kernel(&mac, false), mac);
}

#[test]
fn each_system_starts_the_protected_copy_and_keeps_it_running() {
    for (on, keeps) in [
        (System::Linux, "Restart=always"),
        (System::MacOs, "<key>KeepAlive</key><true/>"),
    ] {
        let p = plan(on, &[]);
        assert!(p.text.contains(keeps) && p.text.contains(&program(on).display().to_string()));
        assert!(!p.start.is_empty() && !p.remove.is_empty() && p.ask != p.start[0]);
    }
    let p = plan(System::Windows, &[]);
    assert_eq!(p.start, [Step::Service(Service::Install(p.file))]);
}

#[test]
fn a_recorder_that_macos_does_not_let_record_is_not_on() {
    let missing = format!("Allow it in System Settings, {ACCESS}");
    for (installed, started, said, is, in_words) in [
        (true, true, None, State::On, "On"),
        (true, true, Some(word(None)), State::On, "On"),
        (
            true,
            true,
            Some(word(Some(&missing))),
            State::NeedsAccess,
            "NOT RECORDING",
        ),
        (
            true,
            true,
            Some(word(Some("no network"))),
            State::NotRunning,
            "Installed",
        ),
        // It has not said anything yet.
        (true, true, Some(""), State::NotRunning, "Installed"),
        (true, false, Some("on"), State::NotRunning, "Installed"),
        (false, false, None, State::Off, "Off"),
        // The user quit the app. macOS says that it started such a one, and systemd that it did not.
        (true, true, Some("paused"), State::Paused, "Paused"),
        (true, false, Some("paused"), State::Paused, "Paused"),
        (false, false, Some("paused"), State::Off, "Off"),
    ] {
        let s = state(installed, started, said);
        assert_eq!(s, is);
        assert!(words(s).starts_with(in_words));
    }
    assert_eq!(serde_json::json!(State::NeedsAccess), "needs_access");
    // The next word takes the place of the last.
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("state");
    for (problem, word) in [(Some(missing.as_str()), "access"), (None, "on")] {
        say_at(&file, problem).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), word);
    }
}

#[test]
fn a_newer_program_is_told_from_the_installed_one() {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("a"), d.path().join("b"));
    std::fs::write(&a, "12").unwrap();
    for (text, is) in [("12", true), ("13", false), ("1", false)] {
        std::fs::write(&b, text).unwrap();
        assert_eq!(same(&a, &b).unwrap(), is);
    }
    assert!(same(&a, &d.path().join("none")).is_err());
}

#[test]
fn on_macos_the_program_is_in_an_app_and_an_older_one_moves_there() {
    let to = program(System::MacOs);
    let app = app_of(&to).unwrap();
    assert_eq!(app.file_name().unwrap(), "Locksmith.app");
    assert!(app_of(&program(System::Linux)).is_none());
    let options = ["--agent".to_owned(), "x".to_owned()];
    let old = plist(Path::new(FORMER), &options).replace(BELONGS, "");
    let old = old.replace(AS_AN_APP, "");
    assert!(!old.contains("Associated"));
    assert_eq!(moved(&old, &to), plist(&to, &options));
    let new = plist(&to, &options);
    assert_eq!(moved(&new, &to), new);
}

#[cfg(unix)]
#[test]
fn the_app_is_copied_with_its_name_and_icon_and_nothing_else() {
    if !is_admin() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let from = d.path().join("a/Locksmith.app/Contents");
    for (name, text) in [
        ("MacOS/locksmith-agent-audit", "program"),
        ("Info.plist", APP_ID),
        ("Resources/icon.icns", "icon"),
        ("_CodeSignature/CodeResources", "seal"),
        ("Resources/other", "not ours"),
    ] {
        std::fs::create_dir_all(from.join(name).parent().unwrap()).unwrap();
        std::fs::write(from.join(name), text).unwrap();
    }
    let app = d.path().join("b/Locksmith.app");
    let to = app.join("Contents/MacOS/locksmith-agent-audit");
    let from_program = from.join("MacOS/locksmith-agent-audit");
    // Twice: the second one takes the place of the first.
    for text in ["program", "newer"] {
        std::fs::write(&from_program, text).unwrap();
        put_app(&from_program, &to, &app).unwrap();
        assert_eq!(std::fs::read_to_string(&to).unwrap(), text);
    }
    for name in APP_FILES {
        assert!(app.join("Contents").join(name).is_file(), "{name}");
    }
    assert!(!app.join("Contents/Resources/other").exists());
    let there = |p: &str| d.path().join("b").join(p).exists();
    assert!(!there("Locksmith.new") && !there("Locksmith.old"));

    // A link is not followed, and what was there stays.
    std::fs::remove_file(from.join("Resources/icon.icns")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", from.join("Resources/icon.icns")).unwrap();
    assert!(put_app(&from_program, &to, &app).is_err());
    assert_eq!(
        std::fs::read_to_string(app.join("Contents/Resources/icon.icns")).unwrap(),
        "icon"
    );

    // In the big app, whose name and icon are its own: only the program.
    std::fs::write(from.join("Info.plist"), "dev.locksmith.desktop").unwrap();
    put_app(&from_program, &to, &app).unwrap();
    assert!(to.is_file() && !app.join("Contents/Info.plist").exists());
}

#[cfg(unix)]
#[test]
fn a_running_program_is_replaced_and_a_failed_command_says_why() {
    let d = tempfile::tempdir().unwrap();
    let (from, to) = (d.path().join("a"), d.path().join("new/b"));
    std::fs::write(&from, "2").unwrap();
    // Only an administrator can give a file to root, and `install` asks for that first.
    assert_eq!(put(&from, &to).is_ok(), is_admin());
    if is_admin() {
        put(&from, &to).unwrap();
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "2");
    }
    let e = run(&["ls".to_owned(), "/no/such/folder".to_owned()])
        .unwrap_err()
        .to_string();
    assert!(e.starts_with("ls /no/such/folder: "), "{e}");
    assert!(run(&["no-such-program".to_owned()]).is_err());
}
