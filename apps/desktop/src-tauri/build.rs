use std::path::Path;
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
    "agents",
    "findings",
    "panel",
    "presence",
    "quit",
    "recordings",
    "sandbox",
    "settings",
];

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

    let mut attributes = Attributes::new().app_manifest(AppManifest::new().commands(COMMANDS));
    for name in PARTS {
        attributes = attributes.plugin(name, part(&format!("src/{name}/commands.txt")));
    }
    tauri_build::try_build(attributes).expect("tauri build script");
}
