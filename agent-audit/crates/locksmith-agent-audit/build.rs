//! Compiles the Linux kernel part. The result fits every kernel from 5.17 on: field places are filled in at load time.
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=bpf");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let (define, include) = match arch.as_str() {
        "x86_64" => ("-D__TARGET_ARCH_x86", "x86_64-linux-gnu"),
        "aarch64" => ("-D__TARGET_ARCH_arm64", "aarch64-linux-gnu"),
        a => panic!("Agent Audit has no Linux build for {a}"),
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    // The target's own headers, also when they are here only to build for it (Debian's `linux-libc-dev-arm64-cross`).
    let folders = [
        format!("/usr/include/{include}"),
        format!("/usr/{include}/include"),
    ];
    let folder = folders
        .iter()
        .find(|d| PathBuf::from(d).join("asm").exists());
    for part in ["agent-audit", "connections"] {
        let status = Command::new(env::var("CLANG").unwrap_or_else(|_| "clang".into()))
            .args([
                "-O2", "-g", "-mcpu=v3", "-target", "bpf", define, "-Wall", "-Werror",
            ])
            .args(folder.iter().map(|d| format!("-I{d}")))
            .args(["-c", &format!("bpf/{part}.bpf.c"), "-o"])
            .arg(out.join(format!("{part}.bpf.o")))
            .status()
            .expect(
                "clang is needed to build Agent Audit for Linux (apt install clang libbpf-dev)",
            );
        assert!(status.success(), "the kernel part does not compile");
    }
}
