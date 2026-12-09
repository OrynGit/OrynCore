//! 编译 lwIP 与胶水层。

use std::path::Path;

fn collect(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|e| e == "c") {
            out.push(path);
        }
    }
}

fn main() {
    let root = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"),
    );
    let lwip = root.join("lwip");
    let csrc = root.join("csrc");

    let mut files = Vec::new();
    collect(&lwip.join("core"), &mut files);
    files.sort();

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let mut build = cc::Build::new();
    build
        .files(&files)
        .file(csrc.join("oryn_lwip_shim.c"))
        .include(&csrc)
        .include(lwip.join("include"))
        .define("ORYN_ACCEPT_ALL", None)
        // lwIP 的大数组若成为 common 符号，链接器会因对齐过大而告警
        .flag("-fno-common")
        .flag_if_supported("-Wno-unused-parameter")
        .flag_if_supported("-Wno-address")
        .flag_if_supported("-Wno-unused-but-set-variable")
        .flag_if_supported("-Wno-unused-variable")
        .flag_if_supported("-Wno-sign-compare")
        .flag_if_supported("-Wno-tautological-constant-out-of-range-compare")
        .flag_if_supported("-Wno-macro-redefined")
        .opt_level(3);
    if target_os == "ios" {
        build.define("ORYN_IOS", None);
        if target_arch == "aarch64" {
            // iOS 16 iPhone 最低 A11，开启 ARMv8.1 LSE 与 CRC 硬件指令
            build.flag_if_supported("-mcpu=apple-a11");
        }
    }
    build.compile("oryn_lwip");

    println!("cargo:rerun-if-changed=csrc");
    println!("cargo:rerun-if-changed=lwip");
    println!("cargo:rerun-if-changed=build.rs");
}
