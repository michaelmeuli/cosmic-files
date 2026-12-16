//! `cosmic-refs`: builds `res/sequences/references/` from `cosmic-refs/data/`.
//!
//! See `docs/COSMIC_REFS_PLAN.md` and `cosmic-refs --help`.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use cosmic_refs::amplicons::{self, GenomeSource, LocalGenomes, Run, Settings};
use cosmic_refs::export::{self, Export, Manifest};
use cosmic_refs::species_groups::{self, MYCOBACTERIACEAE_TAXID, RawDir, SpeciesGroups};
use cosmic_refs::{Genome, Inputs, gtdb, tables};

const USAGE: &str = "usage: cosmic-refs <command> [options]

commands:
  check           read and check the inputs
  update-gtdb     GTDB metadata of a release (downloaded to WORK/gtdb/) -> the representatives of
                  f__Mycobacteriaceae in DATA/mycobacteriaceae_representatives.tsv
  species-groups  NCBI taxonomy + curated table -> WORK/species_groups/{species_groups,groups}.tsv
                  (NCBI answers saved to WORK/species_groups/raw/)
  amplicons       in-silico PCR on the GTDB representatives and extra genomes (downloaded from
                  NCBI) -> WORK/references/{fasta/,amplicons.tsv,coverage.tsv,missing_genomes.tsv}
  export          write the bundle (FASTAs, species_groups.tsv, primers.tsv, MANIFEST.txt) to OUT
  all             species-groups, amplicons and export

options:
  --data DIR             inputs (default: the crate's data/)
  --work DIR             intermediate outputs (default: the crate's work/)
  --release N            update-gtdb: the GTDB release, e.g. 232 (needed unless --metadata)
  --metadata FILE        update-gtdb: read this bac120_metadata_r<N>.tsv[.gz] instead of downloading
  --whole-line           update-gtdb: take rows that name the family in any column, as cosmic-seq
                         did (also genomes of other GTDB families); default: gtdb_taxonomy only
  --from-raw DIR         species-groups: read saved NCBI answers from DIR instead of asking NCBI
  --family-taxid N       species-groups: the family to search for groups (default 1762)
  --accession ACC[,ACC]  amplicons: only these genomes (repeatable; not with `all`)
  --limit N              amplicons: only the first N genomes (not with `all`)
  --jobs N               amplicons: genomes in parallel (default: one per core)
  --cache FILE           amplicons: finished genomes (default: <user cache dir>/cosmic-refs/per_genome.jsonl)
  --no-cache             amplicons: no cache
  --fresh                amplicons: ignore and overwrite the cache
  --retry-unavailable    amplicons: also try the genomes of unavailable_accessions.txt (a full run
                         then drops those that now have a FASTA from the file)
  --genomes DIR          amplicons: read genomes from DIR/<accession>/*_genomic.fna, not from NCBI
  --keep-genomes DIR     amplicons: store the downloaded zips in DIR (and reuse them)
  --fasta DIR            export: amplicon FASTAs (default: WORK/references/fasta)
  --species-groups FILE  export: species_groups.tsv (default: WORK/species_groups/species_groups.tsv)
  --out DIR              export: the bundle (default: res/sequences/references/ of this repository)
  --dry-run              update-gtdb, export: only report what would change

NCBI requests carry no personal data; set NCBI_API_KEY for higher rate limits.";

#[allow(clippy::struct_excessive_bools)] // Command-line flags.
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
    accessions: Vec<String>,
    limit: Option<usize>,
    jobs: Option<usize>,
    cache: Option<PathBuf>,
    no_cache: bool,
    fresh: bool,
    retry_unavailable: bool,
    genomes: Option<PathBuf>,
    keep_genomes: Option<PathBuf>,
    release: Option<u32>,
    metadata: Option<PathBuf>,
    whole_line: bool,
}

impl Args {
    /// `--accession` or `--limit`: a run on part of the genomes.
    fn partial(&self) -> bool {
        !self.accessions.is_empty() || self.limit.is_some()
    }
}

fn number(name: &str, text: &str) -> Result<usize, String> {
    text.parse()
        .ok()
        .filter(|&n| n > 0)
        .ok_or(format!("{name} {text:?} is no positive number"))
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
        accessions: Vec::new(),
        limit: None,
        jobs: None,
        cache: None,
        no_cache: false,
        fresh: false,
        retry_unavailable: false,
        genomes: None,
        keep_genomes: None,
        release: None,
        metadata: None,
        whole_line: false,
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
            "--accession" => parsed.accessions.extend(
                value("--accession")?
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned),
            ),
            "--limit" => parsed.limit = Some(number("--limit", &value("--limit")?)?),
            "--jobs" => parsed.jobs = Some(number("--jobs", &value("--jobs")?)?),
            "--cache" => parsed.cache = Some(value("--cache")?.into()),
            "--no-cache" => parsed.no_cache = true,
            "--fresh" => parsed.fresh = true,
            "--retry-unavailable" => parsed.retry_unavailable = true,
            "--genomes" => parsed.genomes = Some(value("--genomes")?.into()),
            "--keep-genomes" => parsed.keep_genomes = Some(value("--keep-genomes")?.into()),
            "--metadata" => parsed.metadata = Some(value("--metadata")?.into()),
            "--whole-line" => parsed.whole_line = true,
            "--release" => {
                let text = value("--release")?;
                parsed.release = Some(
                    text.parse()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or(format!("--release {text:?} is no release number"))?,
                );
            }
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
        "check" | "update-gtdb" | "species-groups" | "amplicons" | "export" | "all"
    ) {
        return Err(format!("unknown command {:?}", parsed.command));
    }
    if parsed.command == "update-gtdb" && parsed.release.is_none() && parsed.metadata.is_none() {
        return Err(format!(
            "update-gtdb needs --release N (the data are r{}) or --metadata FILE",
            gtdb::CURRENT_RELEASE
        ));
    }
    if parsed.command == "all" && parsed.partial() {
        return Err("`all` runs on every genome: no --accession or --limit".to_owned());
    }
    if parsed.genomes.is_some() && parsed.keep_genomes.is_some() {
        return Err("--genomes and --keep-genomes exclude each other".to_owned());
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
        "update-gtdb" => run_update_gtdb(args),
        "species-groups" => run_species_groups(args).map(|_| ()),
        "amplicons" => run_amplicons(args, &inputs),
        "export" => run_export(args, &inputs),
        "all" => {
            run_species_groups(args)?;
            run_amplicons(args, &inputs)?;
            run_export(args, &inputs)
        }
        other => Err(format!("unknown command {other:?}")),
    }
}

/// The genomes of the run: all, or those of `--accession` (in table order), the first
/// `--limit`.
fn selected_genomes(args: &Args, inputs: &Inputs) -> Result<Vec<Genome>, String> {
    let mut genomes = inputs.genomes.clone();
    if !args.accessions.is_empty() {
        let known: HashSet<&str> = genomes.iter().map(|g| g.accession.as_str()).collect();
        let unknown: Vec<&str> = args
            .accessions
            .iter()
            .map(String::as_str)
            .filter(|a| !known.contains(a))
            .collect();
        if !unknown.is_empty() {
            return Err(format!("not in the genome tables: {}", unknown.join(", ")));
        }
        let wanted: HashSet<&str> = args.accessions.iter().map(String::as_str).collect();
        genomes.retain(|g| wanted.contains(g.accession.as_str()));
    }
    if let Some(limit) = args.limit {
        genomes.truncate(limit);
    }
    Ok(genomes)
}

fn cache_path(args: &Args) -> Result<Option<PathBuf>, String> {
    if args.no_cache {
        return Ok(None);
    }
    if let Some(path) = &args.cache {
        return Ok(Some(path.clone()));
    }
    default_cache().map(Some)
}

fn default_cache() -> Result<PathBuf, String> {
    dirs::cache_dir()
        .map(|dir| dir.join("cosmic-refs").join("per_genome.jsonl"))
        .ok_or_else(|| "no user cache directory: use --cache FILE or --no-cache".to_owned())
}

fn run_amplicons(args: &Args, inputs: &Inputs) -> Result<(), String> {
    let started = Instant::now();
    let genomes = selected_genomes(args, inputs)?;
    let cache = cache_path(args)?;
    let skip: HashSet<String> = if args.retry_unavailable {
        HashSet::new()
    } else {
        inputs.unavailable.iter().cloned().collect()
    };
    let source = genome_source(args)?;
    println!(
        "cache: {}",
        cache
            .as_ref()
            .map_or_else(|| "none".to_owned(), |p| p.display().to_string())
    );
    let outcome = amplicons::run(
        &Run {
            primers: &inputs.primers,
            amplicons: &inputs.amplicons,
            genomes: &genomes,
            settings: Settings::default(),
            cache,
            fresh: args.fresh,
            skip,
            jobs: args.jobs,
        },
        source.as_ref(),
        &|line| println!("{line}"),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{} genomes: {} from the cache, {} computed, {} missing ({:.0} s)",
        genomes.len(),
        outcome.cached,
        outcome.computed,
        outcome.missing.len(),
        started.elapsed().as_secs_f64()
    );
    let failed: Vec<&amplicons::Missing> =
        outcome.missing.iter().filter(|m| !m.unavailable).collect();
    for missing in &outcome.missing {
        let kind = if missing.unavailable {
            "unavailable"
        } else {
            "failed"
        };
        eprintln!(
            "{kind}: {} ({}): {}",
            missing.genome.accession, missing.genome.species, missing.reason
        );
    }
    if !failed.is_empty() {
        return Err(format!(
            "{} genomes could not be fetched; nothing written. Run again: finished genomes are \
             cached",
            failed.len()
        ));
    }
    if !args.partial() {
        update_unavailable(args, inputs, &outcome.missing)?;
    }
    let missing: Vec<Genome> = outcome.missing.iter().map(|m| m.genome.clone()).collect();
    let tables = amplicons::tables(&inputs.amplicons, &genomes, &outcome.records, &missing);
    let out = args.work.join("references");
    tables.write(&out).map_err(|e| e.to_string())?;
    println!(
        "{} records in {} FASTAs written to {}{}",
        tables.n_records,
        tables.fastas.len(),
        out.display(),
        if args.partial() {
            " (part of the genomes only: not for export)"
        } else {
            ""
        }
    );
    Ok(())
}

/// Full runs: adds genomes without a FASTA to `unavailable_accessions.txt` and, with
/// `--retry-unavailable`, drops listed genomes that now have one. Accessions that are not in
/// the genome tables stay.
fn update_unavailable(
    args: &Args,
    inputs: &Inputs,
    missing: &[amplicons::Missing],
) -> Result<(), String> {
    let in_tables: HashSet<&str> = inputs
        .genomes
        .iter()
        .map(|g| g.accession.as_str())
        .collect();
    let now: HashSet<&str> = missing
        .iter()
        .map(|m| m.genome.accession.as_str())
        .collect();
    let mut list: Vec<&str> = inputs
        .unavailable
        .iter()
        .map(String::as_str)
        .filter(|a| !args.retry_unavailable || !in_tables.contains(a) || now.contains(a))
        .chain(now.iter().copied())
        .collect();
    list.sort_unstable();
    list.dedup();
    let mut before: Vec<&str> = inputs.unavailable.iter().map(String::as_str).collect();
    before.sort_unstable();
    before.dedup();
    if list == before {
        return Ok(());
    }
    let path = args.data.join(tables::UNAVAILABLE_ACCESSIONS_TXT);
    let mut text = list.join("\n");
    text.push('\n');
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    println!(
        "{} updated: {} accessions (was {})",
        path.display(),
        list.len(),
        before.len()
    );
    Ok(())
}

fn genome_source(args: &Args) -> Result<Box<dyn GenomeSource>, String> {
    if let Some(dir) = &args.genomes {
        return Ok(Box::new(LocalGenomes(dir.clone())));
    }
    ncbi_genomes(args)
}

#[cfg(feature = "fetch")]
#[allow(clippy::unnecessary_wraps)] // Same signature as the version without `fetch`.
fn ncbi_genomes(args: &Args) -> Result<Box<dyn GenomeSource>, String> {
    use cosmic_refs::ncbi::{Client, NcbiGenomes};
    let client = Client::new();
    if let Some(dir) = &args.keep_genomes {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    println!(
        "genomes from NCBI ({}API key){}",
        if client.has_api_key() { "" } else { "no " },
        args.keep_genomes
            .as_ref()
            .map_or_else(String::new, |d| format!(", zips kept in {}", d.display()))
    );
    Ok(Box::new(NcbiGenomes {
        client,
        keep: args.keep_genomes.clone(),
    }))
}

#[cfg(not(feature = "fetch"))]
fn ncbi_genomes(_: &Args) -> Result<Box<dyn GenomeSource>, String> {
    Err(
        "built without feature `fetch`: use --genomes DIR or build with --features fetch"
            .to_owned(),
    )
}

/// Prints up to 25 genomes of a change list, with `sign` in front.
fn print_genomes<'a>(sign: &str, genomes: impl ExactSizeIterator<Item = String> + 'a) {
    const SHOWN: usize = 25;
    let n = genomes.len();
    for line in genomes.take(SHOWN) {
        println!("  {sign} {line}");
    }
    if n > SHOWN {
        println!("  {sign} ... and {} more", n - SHOWN);
    }
}

fn run_update_gtdb(args: &Args) -> Result<(), String> {
    let started = Instant::now();
    let metadata = match (&args.metadata, args.release) {
        (Some(path), _) => path.clone(),
        (None, Some(release)) => download_gtdb(release, &args.work.join("gtdb"))?,
        (None, None) => unreachable!("checked by parse_args"),
    };
    let mode = if args.whole_line {
        gtdb::Match::WholeLine
    } else {
        gtdb::Match::Taxonomy
    };
    let genomes = gtdb::representatives(
        open_gtdb(&metadata)?,
        &metadata.display().to_string(),
        gtdb::FAMILY,
        mode,
    )
    .map_err(|e| e.to_string())?;
    let mycobacterium = genomes
        .iter()
        .filter(|g| g.genus == "Mycobacterium")
        .count();
    println!(
        "{}: {} representatives of {} ({mycobacterium} Mycobacterium; {}) ({:.0} s)",
        metadata.display(),
        genomes.len(),
        gtdb::FAMILY,
        match mode {
            gtdb::Match::Taxonomy => "by gtdb_taxonomy",
            gtdb::Match::WholeLine => "by whole line, as cosmic-seq",
        },
        started.elapsed().as_secs_f64()
    );

    // The extra genomes must stay outside the representatives (`combine_genomes`).
    let extra_path = args.data.join(tables::EXTRA_GENOMES_TSV);
    let extra = cosmic_refs::load_extra_genomes(&extra_path).map_err(|e| e.to_string())?;
    tables::combine_genomes(genomes.clone(), &extra, &extra_path.display().to_string())
        .map_err(|e| format!("{e}: remove it from {}", tables::EXTRA_GENOMES_TSV))?;

    let path = args.data.join(tables::REPRESENTATIVES_TSV);
    let old = cosmic_refs::load_genomes(&path, None).map_err(|e| e.to_string())?;
    let changes = gtdb::Changes::between(&old, &genomes);
    let unchanged_order = changes.is_empty() && old == genomes;
    println!(
        "{}: {} genomes so far; {} added, {} removed, {} renamed{}",
        path.display(),
        old.len(),
        changes.added.len(),
        changes.removed.len(),
        changes.renamed.len(),
        if changes.is_empty() && !unchanged_order {
            " (order changed)"
        } else {
            ""
        }
    );
    let line = |g: &Genome| format!("{} {}", g.accession, g.species);
    print_genomes("+", changes.added.iter().map(line));
    print_genomes("-", changes.removed.iter().map(line));
    print_genomes(
        "~",
        changes
            .renamed
            .iter()
            .map(|(was, now)| format!("{} {} -> {}", now.accession, was.species, now.species)),
    );

    let unavailable: Vec<String> =
        cosmic_refs::load_unavailable(&args.data.join(tables::UNAVAILABLE_ACCESSIONS_TXT))
            .map_err(|e| e.to_string())?;
    let stale = unavailable
        .iter()
        .filter(|a| {
            !genomes.iter().any(|g| &g.accession == *a) && !extra.iter().any(|e| &e.accession == *a)
        })
        .count();
    if stale > 0 {
        println!(
            "{}: {stale} of {} accessions are in no genome table now (harmless; `amplicons \
             --retry-unavailable` keeps them)",
            tables::UNAVAILABLE_ACCESSIONS_TXT,
            unavailable.len()
        );
    }

    if unchanged_order {
        println!("nothing to change");
    } else if args.dry_run {
        println!("dry run: nothing written");
    } else {
        gtdb::write(&path, &genomes).map_err(|e| e.to_string())?;
        println!(
            "{} written. Next: `just refs all`, review the diff of res/sequences/references/, \
             and update the release and counts in cosmic-refs/data/README.md, \
             gtdb::CURRENT_RELEASE and tests/data.rs",
            path.display()
        );
    }
    Ok(())
}

#[cfg(feature = "fetch")]
fn download_gtdb(release: u32, dir: &Path) -> Result<PathBuf, String> {
    gtdb::download(release, dir, &|line| println!("{line}")).map_err(|e| e.to_string())
}

#[cfg(feature = "fetch")]
fn open_gtdb(path: &Path) -> Result<Box<dyn std::io::BufRead>, String> {
    gtdb::open(path).map_err(|e| e.to_string())
}

#[cfg(not(feature = "fetch"))]
fn download_gtdb(_: u32, _: &Path) -> Result<PathBuf, String> {
    Err(
        "built without feature `fetch`: use --metadata FILE or build with --features fetch"
            .to_owned(),
    )
}

/// Without `fetch` (no gzip), an uncompressed table only.
#[cfg(not(feature = "fetch"))]
fn open_gtdb(path: &Path) -> Result<Box<dyn std::io::BufRead>, String> {
    if path.extension().is_some_and(|e| e == "gz") {
        return Err("built without feature `fetch`: gunzip the metadata first".to_owned());
    }
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Box::new(std::io::BufReader::with_capacity(1 << 20, file)))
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
    let mut embedded = BTreeSet::new();
    for dir in export::EMBEDDING_SOURCES {
        embedded.extend(export::embedded_references(&repo().join(dir)).map_err(|e| e.to_string())?);
    }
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
