//! Measures the scanner: finds secrets in every file under a folder, or in the texts of a JSON list, and prints one JSON
//! line per finding (never the value unless `--show`, for a labelled set or public code).

use ls_hooks::rules::find;
use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => walk(&e.path(), out),
            Ok(t) if t.is_file() => out.push(e.path()),
            _ => {}
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let show = args.iter().any(|a| a == "--show");
    let root = Path::new(args.first().expect("a folder or a .json list"));
    let texts: Vec<(String, String)> = if root.is_file() {
        serde_json::from_slice(&std::fs::read(root).expect("the list")).expect("[[path, text]]")
    } else {
        let mut files = Vec::new();
        walk(root, &mut files);
        files
            .iter()
            .filter_map(|f| {
                let data = std::fs::read(f).ok()?;
                let plain = data.len() <= 2 << 20 && !data[..data.len().min(8192)].contains(&0);
                let name = f.strip_prefix(root).unwrap_or(f).to_string_lossy();
                plain.then(|| {
                    (
                        name.into_owned(),
                        String::from_utf8_lossy(&data).into_owned(),
                    )
                })
            })
            .collect()
    };
    let started = std::time::Instant::now();
    let each = texts.len().div_ceil(4).max(1);
    let lines: Vec<String> = std::thread::scope(|s| {
        let parts: Vec<_> = texts
            .chunks(each)
            .enumerate()
            .map(|(n, part)| {
                s.spawn(move || {
                    let mut out = Vec::new();
                    for (i, (path, text)) in part.iter().enumerate() {
                        for h in find(path, text) {
                            let value = if show { &text[h.at.clone()] } else { "" };
                            out.push(
                                serde_json::json!([
                                    n * each + i,
                                    path,
                                    h.rule,
                                    format!("{:?}", h.confidence),
                                    h.at.start,
                                    value
                                ])
                                .to_string(),
                            );
                        }
                    }
                    out
                })
            })
            .collect();
        parts
            .into_iter()
            .flat_map(|p| p.join().expect("a scan"))
            .collect()
    });
    let bytes: usize = texts.iter().map(|t| t.1.len()).sum();
    eprintln!(
        "{} texts, {} MB, {} findings, {:.1} s",
        texts.len(),
        bytes >> 20,
        lines.len(),
        started.elapsed().as_secs_f64()
    );
    println!("{}", lines.join("\n"));
}
