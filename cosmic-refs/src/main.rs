//! `cosmic-refs`: builds `res/sequences/references/` from `cosmic-refs/data/`.
//!
//! `check`, `species-groups` and `export` work; `amplicons` comes with phase 4 of
//! `docs/COSMIC_REFS_PLAN.md`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cosmic_refs::export::{self, Export, Manifest};
use cosmic_refs::species_groups::{self, MYCOBACTERIACEAE_TAXID, RawDir, SpeciesGroups};
use cosmic_refs::{Inputs, tables};

const USAGE: &str = "usage: cosmic-refs <command> [options]

commands:
  check           read and check the inputs
  species-groups  NCBI taxonomy + curated table -> WORK/species_groups/{species_groups,groups}.tsv
                  (NCBI answers saved to WORK/species_groups/raw/)
  amplicons       in-silico PCR on the GTDB representatives (not yet implemented)
  export          write the bundle (FASTAs, species_groups.tsv, primers.tsv, MANIFEST.txt) to OUT
  all             species-groups, amplicons and export

options:
  --data DIR             inputs (default: the crate's data/)
  --work DIR             intermediate outputs (default: the crate's work/)
  --from-raw DIR         species-groups: read saved NCBI answers from DIR instead of asking NCBI
  --family-taxid N       species-groups: the family to search for groups (default 1762)
  --fasta DIR            export: amplicon FASTAs (default: WORK/references/fasta)
  --species-groups FILE  export: species_groups.tsv (default: WORK/species_groups/species_groups.tsv)
  --out DIR              export: the bundle (default: res/sequences/references/ of this repository)
  --dry-run              export: only report what would change";

struct Args {
    command: String,
    /// The arguments as given, for MANIFEST.txt.
    raw: Vec<String>,
    data: PathBuf,
    work: PathBuf,
    from_raw: Option<PathBuf>,
    family_taxid: u64,
    fasta: Option<PathBuf>,
    species_groups: Option<PathBuf>,
    out: PathBuf,
    dry_run: bool,
}

/// The repository root (the crate is one of its workspace members).
fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate is in a workspace")
}

fn parse_args() -> Result<Option<Args>, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut args = raw.iter().cloned();
    let mut parsed = Args {
        command: String::new(),
        raw: raw.clone(),
        data: Inputs::default_dir(),
        work: Path::new(env!("CARGO_MANIFEST_DIR")).join("work"),
        from_raw: None,
        family_taxid: MYCOBACTERIACEAE_TAXID,
        fasta: None,
        species_groups: None,
        out: repo().join("res/sequences/references"),
        dry_run: false,
    };
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--data" => parsed.data = value("--data")?.into(),
            "--work" => parsed.work = value("--work")?.into(),
            "--from-raw" => parsed.from_raw = Some(value("--from-raw")?.into()),
            "--fasta" => parsed.fasta = Some(value("--fasta")?.into()),
            "--species-groups" => parsed.species_groups = Some(value("--species-groups")?.into()),
            "--out" => parsed.out = value("--out")?.into(),
            "--dry-run" => parsed.dry_run = true,
            "--family-taxid" => {
                let text = value("--family-taxid")?;
                parsed.family_taxid = text
                    .parse()
                    .map_err(|_| format!("--family-taxid {text:?} is no number"))?;
            }
            _ if parsed.command.is_empty() && !arg.starts_with('-') => parsed.command = arg,
            _ => return Err(format!("unexpected argument {arg:?}")),
        }
    }
    if parsed.command.is_empty() {
        return Err("no command".to_owned());
    }
    if !matches!(
        parsed.command.as_str(),
        "check" | "species-groups" | "amplicons" | "export" | "all"
    ) {
        return Err(format!("unknown command {:?}", parsed.command));
    }
    Ok(Some(parsed))
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(Some(args)) => args,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), String> {
    let inputs = Inputs::load(&args.data).map_err(|e| e.to_string())?;
    println!(
        "{}: {} primers, {} amplicons ({} with homology fallback), {} genomes, {} unavailable",
        inputs.dir.display(),
        inputs.primers.len(),
        inputs.amplicons.len(),
        inputs
            .amplicons
            .values()
            .filter(|a| a.fallback == cosmic_refs::Fallback::Homology)
            .count(),
        inputs.genomes.len(),
        inputs.unavailable.len(),
    );
    match args.command.as_str() {
        "check" => {
            let curated = species_groups::load_curated(&args.data.join(tables::SPECIES_GROUPS_TSV))
                .map_err(|e| e.to_string())?;
            println!(
                "{}: {} groups, {} curated species, {} extra NCBI taxa",
                tables::SPECIES_GROUPS_TSV,
                curated.labels.len(),
                curated.members.len(),
                curated.extra_taxa.len()
            );
            Ok(())
        }
        "species-groups" => run_species_groups(args).map(|_| ()),
        "export" => run_export(args, &inputs),
        "all" => {
            run_species_groups(args)?;
            Err("`amplicons` is not implemented yet (see docs/COSMIC_REFS_PLAN.md)".to_owned())
        }
        other => Err(format!(
            "`{other}` is not implemented yet (see docs/COSMIC_REFS_PLAN.md)"
        )),
    }
}

fn run_species_groups(args: &Args) -> Result<SpeciesGroups, String> {
    let curated_path = args.data.join(tables::SPECIES_GROUPS_TSV);
    let curated = species_groups::load_curated(&curated_path).map_err(|e| e.to_string())?;
    let curated_name = curated_path.display().to_string();
    let out = args.work.join("species_groups");
    let result = if let Some(raw) = &args.from_raw {
        species_groups::build(
            &curated,
            &curated_name,
            args.family_taxid,
            &mut RawDir(raw.clone()),
        )
    } else {
        live_species_groups(&curated, &curated_name, args.family_taxid, &out.join("raw"))?
    }
    .map_err(|e| e.to_string())?;
    for line in &result.log {
        println!("{line}");
    }
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    result.write(&out).map_err(|e| e.to_string())?;
    println!("written to {}", out.display());
    Ok(result)
}

/// `path` relative to the repository, with `/`, if it is inside it; else as given. Keeps the
/// user's home directory out of the committed MANIFEST.txt.
fn shown(path: &Path) -> String {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let repo = std::path::absolute(repo()).unwrap_or_else(|_| repo().to_owned());
    absolute
        .strip_prefix(&repo)
        .map_or_else(|_| path.display().to_string(), |p| p.display().to_string())
        .replace('\\', "/")
}

/// `<hash> (clean)` / `<hash> (modified)` of the repository, or `unknown` without git.
fn git_commit() -> String {
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(repo())
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    match (git(&["rev-parse", "HEAD"]), git(&["status", "--porcelain"])) {
        (Some(hash), Some(status)) => {
            format!(
                "{hash} ({})",
                if status.is_empty() {
                    "clean"
                } else {
                    "modified"
                }
            )
        }
        _ => "unknown".to_owned(),
    }
}

fn run_export(args: &Args, inputs: &Inputs) -> Result<(), String> {
    let fasta_dir = args
        .fasta
        .clone()
        .unwrap_or_else(|| args.work.join("references/fasta"));
    let species_groups = args
        .species_groups
        .clone()
        .unwrap_or_else(|| args.work.join("species_groups/species_groups.tsv"));
    let embedded = export::embedded_references(&repo().join("src")).map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let command: Vec<String> = args
        .raw
        .iter()
        .map(|a| {
            if Path::new(a).exists() {
                shown(Path::new(a))
            } else {
                a.clone()
            }
        })
        .collect();
    let manifest = Manifest {
        tool: format!("cosmic-refs {}", env!("CARGO_PKG_VERSION")),
        commit: git_commit(),
        date: export::utc_timestamp(now),
        command: format!("cosmic-refs {}", command.join(" ")),
        inputs: vec![
            shown(&args.data.join(tables::PRIMERS_TSV)),
            shown(&args.data.join(tables::AMPLICONS_TSV)),
            shown(&fasta_dir),
            shown(&species_groups),
        ],
    };
    let report = export::export(
        inputs,
        &Export {
            fasta_dir,
            species_groups,
            out: args.out.clone(),
            embedded,
            manifest,
            dry_run: args.dry_run,
        },
    )
    .map_err(|e| e.to_string())?;
    for line in report.checks.iter().chain(&report.files) {
        println!("{line}");
    }
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    println!("bundle: {}", args.out.display());
    Ok(())
}

// Same signature as the version without `fetch`, which fails.
#[cfg(feature = "fetch")]
#[allow(clippy::unnecessary_wraps)]
fn live_species_groups(
    curated: &species_groups::Curated,
    curated_name: &str,
    family_taxid: u64,
    raw: &Path,
) -> Result<cosmic_refs::Result<SpeciesGroups>, String> {
    use cosmic_refs::ncbi::{Client, LiveTaxonomy};
    let client = Client::new();
    println!(
        "asking NCBI ({}API key), answers saved to {}",
        if client.has_api_key() { "" } else { "no " },
        raw.display()
    );
    let mut taxonomy = LiveTaxonomy::new(client, raw);
    let result = species_groups::build(curated, curated_name, family_taxid, &mut taxonomy);
    println!("{} requests to NCBI", taxonomy.requests);
    Ok(result)
}

#[cfg(not(feature = "fetch"))]
fn live_species_groups(
    _: &species_groups::Curated,
    _: &str,
    _: u64,
    _: &Path,
) -> Result<cosmic_refs::Result<SpeciesGroups>, String> {
    Err(
        "built without feature `fetch`: use --from-raw DIR or build with --features fetch"
            .to_owned(),
    )
}
