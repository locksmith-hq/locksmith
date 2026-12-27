use std::path::{Path, PathBuf};
use tauri_build::{AppManifest, Attributes, DefaultPermissionRule, InlinedPlugin};

/// Every command of the shell the webview may call. Each gets an `allow-<name>` permission, and
/// `capabilities/default.json` lists exactly these.
const COMMANDS: &[&str] = &[
    "sign_in",
    "cancel_sign_in",
    "sign_out",
    "session",
    "choose_workspace",
    "api",
];

/// The parts of the app that own a folder in `src/`. Each is a Tauri plugin whose commands are listed in its own
/// `commands.txt`, one per line, so adding a command changes nothing outside that folder.
const PARTS: &[&str] = &[
    "agents", "findings", "panel", "presence", "sandbox", "settings",
];

/// Parts a paid build adds, one name per line in `src/paid/parts.txt` (git-ignored, absent in the open build). Each
/// names a folder `src/paid/<name>/` with its own `commands.txt` (like an open part) and a `mod.rs` exposing
/// `pub fn init() -> tauri::plugin::TauriPlugin<R>`, and allows its commands in a git-ignored `capabilities/paid.json`.
/// The open build has no `parts.txt`, so this is empty and nothing changes.
fn paid_parts() -> Vec<String> {
    // Cargo counts a `rerun-if-changed` path that does not exist as always changed, so watching `parts.txt` directly
    // would rebuild this crate on every `cargo` run in the open build, where the file is always absent. Watch it only
    // once it exists; a private build that adds it to an already-built tree sets LOCKSMITH_PAID_PARTS to force this run.
    println!("cargo:rerun-if-env-changed=LOCKSMITH_PAID_PARTS");
    if Path::new("src/paid/parts.txt").exists() {
        println!("cargo:rerun-if-changed=src/paid/parts.txt");
    }
    std::fs::read_to_string("src/paid/parts.txt")
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// The commands of one part, read from its `commands.txt`, as a Tauri plugin the capabilities may allow.
fn part(file: &str) -> InlinedPlugin {
    println!("cargo:rerun-if-changed={file}");
    let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("read {file}: {e}"));
    let commands: Vec<&'static str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| &*l.to_owned().leak())
        .collect();
    InlinedPlugin::new()
        .commands(commands.leak())
        .default_permission(DefaultPermissionRule::AllowAllCommands)
}

/// Generates `src/paid.rs`'s body into `OUT_DIR`: a `mod` for each paid part and the `paid_plugins` that adds their
/// Tauri plugins. `src/paid.rs` (committed, a no-op in the open build) includes it, so no committed file names a part
/// and `cargo fmt` never follows a `mod` into a file the open build does not have (`include!` is opaque to rustfmt).
fn write_paid_glue(parts: &[String]) {
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let src = std::env::current_dir().expect("cwd");
    let mut glue = String::new();
    for name in parts {
        let mod_rs = src.join(format!("src/paid/{name}/mod.rs"));
        println!("cargo:rerun-if-changed=src/paid/{name}/mod.rs");
        glue.push_str(&format!(
            "#[path = {:?}]\nmod {name};\n",
            mod_rs.display().to_string()
        ));
    }
    glue.push_str(
        "fn paid_plugins<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {\n",
    );
    glue.push_str("    builder\n");
    for name in parts {
        glue.push_str(&format!("        .plugin({name}::init())\n"));
    }
    glue.push_str("}\n");
    std::fs::write(out.join("paid_mods.rs"), glue).expect("write paid_mods.rs");
}

fn main() {
    // `generate_context!` embeds `../dist`. Rust-only builds (cargo test/clippy in CI) run
    // before or without the UI build, so give them a placeholder; `dist/` is gitignored and
    // `vite build` replaces it.
    let dist = Path::new("../dist");
    if !dist.join("index.html").exists() {
        std::fs::create_dir_all(dist).expect("create ../dist");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><title>Locksmith</title><p>UI not built: run npm run build in apps/desktop.</p>\n",
        )
        .expect("write ../dist/index.html");
    }

    let paid = paid_parts();
    write_paid_glue(&paid);

    let mut attributes = Attributes::new().app_manifest(AppManifest::new().commands(COMMANDS));
    for name in PARTS {
        attributes = attributes.plugin(name, part(&format!("src/{name}/commands.txt")));
    }
    for name in &paid {
        let id: &'static str = name.clone().leak();
        attributes = attributes.plugin(id, part(&format!("src/paid/{name}/commands.txt")));
    }
    tauri_build::try_build(attributes).expect("tauri build script");
}
