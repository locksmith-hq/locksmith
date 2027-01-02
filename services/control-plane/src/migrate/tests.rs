use super::*;

#[test]
fn embedded_migrations_match_the_directory() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut on_disk: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".sql"))
        .collect();
    on_disk.sort();
    assert_eq!(
        on_disk.len(),
        MIGRATIONS.len(),
        "embed every migration file"
    );
    for (name, &(version, _, sql)) in on_disk.iter().zip(MIGRATIONS) {
        assert!(name.starts_with(&format!("{version:04}_")), "{name}");
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("migrations")
            .join(name);
        assert_eq!(std::fs::read_to_string(path).unwrap(), sql, "{name}");
    }
}

/// No plaintext column anywhere. Only `secret_versions` (S2, decision 6) and the sealed tables named below may
/// hold ciphertext, and only as `ciphertext` / `wrapped_dek` bytea.
#[test]
fn no_value_column_anywhere() {
    for &(version, _, sql) in MIGRATIONS {
        let code: String = sql
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_lowercase();
        for banned in ["value ", "plaintext"] {
            assert!(!code.contains(banned), "migration defines `{banned}`");
        }
        // 19: C1 `oauth_token_material`, sealed OAuth token sets (gateway role only).
        // 51: `secret_shares`, values sealed to a link key only the link holds.
        // 107: `integration_credentials`, connection tokens sealed in the browser to an environment's key.
        // 146: `secret_changes`, a new value sealed in the browser, held until another user decides.
        if !matches!(version, 3 | 19 | 51 | 107 | 146) {
            assert!(!code.contains("ciphertext"), "migration {version}");
        }
    }
}
