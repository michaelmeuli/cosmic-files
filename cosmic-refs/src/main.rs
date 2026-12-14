//! `cosmic-refs`: builds `res/sequences/references/` from `cosmic-refs/data/`.
//!
//! `check` and `species-groups` work; `amplicons` and `export` come with phases 3–4 of
//! `docs/COSMIC_REFS_PLAN.md`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cosmic_refs::species_groups::{self, MYCOBACTERIACEAE_TAXID, RawDir, SpeciesGroups};
use cosmic_refs::{Inputs, tables};

const USAGE: &str = "usage: cosmic-refs <command> [options]

commands:
  check           read and check the inputs
  species-groups  NCBI taxonomy + curated table -> WORK/species_groups/{species_groups,groups}.tsv
                  (NCBI answers saved to WORK/species_groups/raw/)
  amplicons       in-silico PCR on the GTDB representatives (not yet implemented)
  export          write res/sequences/references/ (not yet implemented)
  all             species-groups, amplicons and export

options:
  --data DIR          inputs (default: the crate's data/)
  --work DIR          intermediate outputs (default: the crate's work/)
  --from-raw DIR      species-groups: read saved NCBI answers from DIR instead of asking NCBI
  --family-taxid N    species-groups: the family to search for groups (default 1762)";

struct Args {
    command: String,
    data: PathBuf,
    work: PathBuf,
    from_raw: Option<PathBuf>,
    family_taxid: u64,
}

fn parse_args() -> Result<Option<Args>, String> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut args = std::env::args().skip(1);
    let mut command = None;
    let mut data = Inputs::default_dir();
    let mut work = crate_dir.join("work");
    let mut from_raw = None;
    let mut family_taxid = MYCOBACTERIACEAE_TAXID;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--data" => data = value("--data")?.into(),
            "--work" => work = value("--work")?.into(),
            "--from-raw" => from_raw = Some(value("--from-raw")?.into()),
            "--family-taxid" => {
                let text = value("--family-taxid")?;
                family_taxid = text
                    .parse()
                    .map_err(|_| format!("--family-taxid {text:?} is no number"))?;
            }
            _ if command.is_none() && !arg.starts_with('-') => command = Some(arg),
            _ => return Err(format!("unexpected argument {arg:?}")),
        }
    }
    let command = command.ok_or("no command")?;
    if !matches!(
        command.as_str(),
        "check" | "species-groups" | "amplicons" | "export" | "all"
    ) {
        return Err(format!("unknown command {command:?}"));
    }
    Ok(Some(Args {
        command,
        data,
        work,
        from_raw,
        family_taxid,
    }))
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
