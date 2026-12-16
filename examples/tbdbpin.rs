//! Pins the WHO catalogue to a tbdb commit: `cargo run --example tbdbpin -- <commit>
//! [--tb-profiler <version>] [--container <image>]` (or `just tbdb-pin <commit>`).
//!
//! Resolves `<commit>` (short or full) with the GitHub API, downloads that commit's
//! `mutations.csv` over `tbprofiler/mutations.csv`, and rewrites `commit` and `date` (and, if
//! given, `tb_profiler` and `container`) in `tbprofiler/tbdb.toml`, keeping its comments. The
//! commit must be the one the cluster's TB-Profiler runs with (`just tbdb-check` shows it).
//! Then review `git diff tbprofiler`, run `cargo run --example tbassocwr` and the tests; see
//! docs/MAINTENANCE.md.

use std::error::Error;

const REPO: &str = "jodyphelan/tbdb";
const STAMP: &str = "tbprofiler/tbdb.toml";
const CATALOGUE: &str = "tbprofiler/mutations.csv";

/// Replaces the value of the `key = "…"` line in `toml`, which must exist.
fn set_value(toml: &str, key: &str, value: &str) -> Result<String, String> {
    let mut found = false;
    let out: Vec<String> = toml
        .lines()
        .map(|line| {
            let is_key = line
                .split_once('=')
                .is_some_and(|(k, _)| k.trim() == key && !line.trim_start().starts_with('#'));
            if is_key {
                found = true;
                format!("{key} = \"{value}\"")
            } else {
                line.to_string()
            }
        })
        .collect();
    if found {
        Ok(out.join("\n") + "\n")
    } else {
        Err(format!("{STAMP} has no `{key} = …` line"))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let commit = args
        .next()
        .ok_or("usage: tbdbpin <commit> [--tb-profiler <version>] [--container <image>]")?;
    let (mut tb_profiler, mut container) = (None, None);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--tb-profiler" => tb_profiler = Some(value),
            "--container" => container = Some(value),
            _ => return Err(format!("unknown option {flag}").into()),
        }
    }

    let http = reqwest::Client::builder()
        .user_agent(concat!("tb-explorer-tbdbpin/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let api = format!("https://api.github.com/repos/{REPO}/commits/{commit}");
    let info: serde_json::Value = serde_json::from_slice(
        &http
            .get(&api)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?,
    )?;
    let sha = info["sha"]
        .as_str()
        .ok_or("GitHub API: no sha")?
        .to_string();
    let date = info["commit"]["committer"]["date"]
        .as_str()
        .and_then(|d| d.get(..10))
        .ok_or("GitHub API: no commit date")?
        .to_string();

    let url = format!("https://raw.githubusercontent.com/{REPO}/{sha}/mutations.csv");
    let csv = http
        .get(&url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    if !csv.starts_with(b"Gene,Mutation,") {
        return Err(format!("{url} doesn't look like tbdb's mutations.csv").into());
    }
    std::fs::write(CATALOGUE, &csv)?;

    let mut stamp = std::fs::read_to_string(STAMP)?;
    stamp = set_value(&stamp, "commit", &sha)?;
    stamp = set_value(&stamp, "date", &date)?;
    if let Some(v) = tb_profiler {
        stamp = set_value(&stamp, "tb_profiler", &v)?;
    }
    if let Some(v) = container {
        stamp = set_value(&stamp, "container", &v)?;
    }
    std::fs::write(STAMP, stamp)?;

    println!(
        "Pinned tbdb {sha} ({date}): wrote {CATALOGUE} ({} bytes) and {STAMP}.",
        csv.len()
    );
    println!("Next: git diff tbprofiler, cargo run --example tbassocwr, just test.");
    Ok(())
}
