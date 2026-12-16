use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};
use xdgen::{App, Context, FluentString};

// The reference data (NCBI fetches, ntm-db, `REF_FINGERPRINT`, `references.lock`) is built by
// `tb-sequencing/build.rs`.

/// Runs `git` with `args` and returns its trimmed stdout, or `None` on failure.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// The fork's version: the name of the latest `tbprofiler-v*` tag reachable
/// from HEAD (`git describe --tags --abbrev=0`), e.g. `tbprofiler-v0.2.0`, also
/// on commits after the tag; `tbprofiler-untagged-abc1234` before the first tag.
/// The `FORK_VERSION` environment variable overrides it (for builds without git).
fn fork_version() -> String {
    println!("cargo:rerun-if-env-changed=FORK_VERSION");
    if let Ok(v) = env::var("FORK_VERSION") {
        if !v.trim().is_empty() {
            return v.trim().to_string();
        }
    }

    // Re-run when HEAD moves (checkout, new commit) or tags change.
    let mut watched = vec![
        "HEAD".to_string(),
        "packed-refs".to_string(),
        "refs/tags".to_string(),
    ];
    if let Some(head_ref) = git(&["rev-parse", "--symbolic-full-name", "HEAD"]) {
        if head_ref.starts_with("refs/") {
            watched.push(head_ref);
        }
    }
    for path in watched {
        if let Some(p) = git(&["rev-parse", "--git-path", &path]) {
            // A missing path would make Cargo re-run the build script every time.
            if Path::new(&p).exists() {
                println!("cargo:rerun-if-changed={p}");
            }
        }
    }

    if let Some(tag) = git(&[
        "describe",
        "--tags",
        "--abbrev=0",
        "--match",
        "tbprofiler-v*",
    ]) {
        return tag;
    }
    match git(&["rev-parse", "--short", "HEAD"]) {
        Some(hash) => format!("tbprofiler-untagged-{hash}"),
        None => "unknown".to_string(),
    }
}

/// Name of the `[[bin]]` target built from `src/main.rs`.
fn bin_name(root: &Path) -> String {
    let manifest: toml::Table = fs::read_to_string(root.join("Cargo.toml"))
        .expect("read Cargo.toml")
        .parse()
        .expect("parse Cargo.toml");
    manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
        .find(|bin| bin.get("path").and_then(toml::Value::as_str) == Some("src/main.rs"))
        .and_then(|bin| bin.get("name").and_then(toml::Value::as_str))
        .expect("Cargo.toml needs a [[bin]] with path = \"src/main.rs\" and a name")
        .to_string()
}

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    // Executable name (`[[bin]] name` in Cargo.toml) for `crate::BIN_NAME`.
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rustc-env=TB_BIN_NAME={}", bin_name(&root));

    // Embed the ntm-db submodule commit hash so the UI can display it.
    let commit = Command::new("git")
        .args(["rev-parse", "HEAD:res/sequences/ntm-db"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim()[..7].to_string())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=NTM_DB_COMMIT={}", commit);
    println!("cargo:rerun-if-changed=.git/modules/res/sequences/ntm-db/HEAD");

    // Fork version for the About page, from the latest `tbprofiler-v*` tag.
    println!("cargo:rustc-env=FORK_VERSION={}", fork_version());

    let id = "io.github.michaelmeuli.TbExplorer";
    let ctx = Context::new("i18n", env::var("CARGO_PKG_NAME").unwrap()).unwrap();
    let app = App::new(FluentString("cosmic-files"))
        .comment(FluentString("comment"))
        .keywords(FluentString("keywords"));
    let output = PathBuf::from("target/xdgen");
    fs::create_dir_all(&output).unwrap();
    fs::write(
        output.join(format!("{}.desktop", id)),
        app.expand_desktop(format!("res/{}.desktop", id), &ctx)
            .unwrap(),
    )
    .unwrap();
    fs::write(
        output.join(format!("{}.metainfo.xml", id)),
        app.expand_metainfo(format!("res/{}.metainfo.xml", id), &ctx)
            .unwrap(),
    )
    .unwrap();
}
