//! 注入编译版本号 `ORYN_BUILD_VERSION`（格式为 `YYYYMMDD-<git短哈希>[-dirty]`）。
//! 外部构建脚本可通过 `ORYN_BUILD_VERSION` 环境变量覆盖。

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo:rerun-if-env-changed=ORYN_BUILD_VERSION");
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    watch_git_paths(&manifest_dir);

    let build_version = resolve_build_version(&manifest_dir);
    println!("cargo:rustc-env=ORYN_BUILD_VERSION={build_version}");
}

fn resolve_build_version(dir: &Path) -> String {
    if let Ok(explicit) = env::var("ORYN_BUILD_VERSION") {
        let cleaned = sanitize(&explicit);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    let date = local_yyyymmdd().unwrap_or_else(utc_yyyymmdd);
    let sha = git_output(dir, &["rev-parse", "--short", "HEAD"])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let dirty = sha != "unknown"
        && git_output(dir, &["status", "--porcelain", "--untracked-files=no"])
            .is_some_and(|s| !s.is_empty());
    if dirty {
        format!("{date}-{sha}-dirty")
    } else {
        format!("{date}-{sha}")
    }
}

fn sanitize(raw: &str) -> String {
    raw.trim().replace(['\0', '\r', '\n'], "")
}

fn watch_git_paths(dir: &Path) {
    if let Some(head) = git_path(dir, "HEAD") {
        emit_watch(&head);
        if let Ok(content) = fs::read_to_string(&head) {
            if let Some(ref_name) = content.trim().strip_prefix("ref: ") {
                if let Some(ref_path) = git_path(dir, ref_name.trim()) {
                    emit_watch(&ref_path);
                }
            }
        }
    }
    if let Some(packed) = git_path(dir, "packed-refs") {
        emit_watch(&packed);
    }
    if let Some(index) = git_path(dir, "index") {
        emit_watch(&index);
    }
}

fn emit_watch(path: &Path) {
    if path.exists() {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn git_path(dir: &Path, name: &str) -> Option<PathBuf> {
    let raw = git_output(dir, &["rev-parse", "--git-path", name])?;
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    Some(if path.is_absolute() {
        path
    } else {
        dir.join(path)
    })
}

fn git_output(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()
        .map(|s| s.trim().to_string())
}

fn local_yyyymmdd() -> Option<String> {
    let output = Command::new("date").arg("+%Y%m%d").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn utc_yyyymmdd() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}")
}
