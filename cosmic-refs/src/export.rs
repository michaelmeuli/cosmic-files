//! The bundle cosmic-files embeds, `res/sequences/references/` (cosmic-seq
//! `scripts/05_export_cosmic_files.py` plus cosmic-files `scripts/sync_cosmic_seq.py`, both replaced):
//!
//! - `<amplicon>.fasta`: the reference amplicons (copied);
//! - `species_groups.tsv`: the species → group lookup of the species-groups step, without its
//!   `ncbi_assemblies` column (NCBI's counts change all the time; the app doesn't use them);
//! - `primers.tsv`: `name`, `sequence`, `direction` of every primer of `data/primers.tsv`, in its
//!   order; direction F / R = orientation on the reference FASTAs (F = forward primer of its pair,
//!   at the start of the reference; not necessarily the strand of the gene). cosmic-files marks
//!   the sequencing primer of a read with it, matching names compacted to `[a-z0-9]`;
//! - `MANIFEST.txt`: tool version, git commit, date and inputs.
//!
//! FASTA files the source no longer has are removed, so the bundle mirrors it, but the export
//! stops before writing anything if a file the app embeds with `include_str!` would be missing.
//! Files are written with `\n` line ends and only when their content (ignoring `\r`) changes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use ordermap::OrderMap;

use crate::fasta::read_records;
use crate::insilico::{MAX_MISMATCHES, encode, find_sites, mismatches};
use crate::iupac::revcomp;
use crate::species_groups::SPECIES_GROUPS_HEADER;
use crate::tables::{AMPLICONS_TSV, Direction, PRIMERS_TSV};
use crate::{Amplicon, Error, Inputs, Primer, Result};

/// Columns of the bundle's `species_groups.tsv`: the step's columns without `ncbi_assemblies`.
pub const BUNDLE_SPECIES_GROUPS_HEADER: [&str; 7] = [
    "group",
    "label",
    "species",
    "source",
    "group_taxid",
    "species_taxid",
    "ncbi_name",
];
/// Index of `ncbi_assemblies` in [`SPECIES_GROUPS_HEADER`] (dropped from the bundle).
const ASSEMBLIES_COLUMN: usize = 6;
/// Index of `species` in [`BUNDLE_SPECIES_GROUPS_HEADER`].
const SPECIES_COLUMN: usize = 2;
pub const PRIMERS_HEADER: [&str; 3] = ["name", "sequence", "direction"];
/// Primer lengths outside this range give a warning.
pub const PRIMER_LENGTH: (usize, usize) = (12, 40);
/// Files of the bundle besides the FASTAs.
pub const EXTRA_FILES: [&str; 3] = ["species_groups.tsv", "primers.tsv", "MANIFEST.txt"];
/// Primers cosmic-files looks up by the names in AB1 file names (compared compacted);
/// `ermpromfor` / `ermpromrev` are the erm(41) promoter pair (`erm41prom_for_rev`), whose
/// file-name tag `ermprom` + `for`/`rev` is their name.
pub const REQUIRED_PRIMERS: [&str; 32] = [
    "erm41f2",
    "erm41r2",
    "erm41f",
    "erm41r",
    "TB-11",
    "TB-12w",
    "TB-12",
    "rpoB-2573f",
    "rpoB-3337r",
    "TR1",
    "TR2b",
    "Tb176-f",
    "Tb176-r",
    "rpoB-F1",
    "rpoB-F2",
    "rpoB-R2",
    "Mbak14",
    "Mbak283f",
    "Mbak259r",
    "Mbak264r",
    "Bact-1098s",
    "Bact-1525a",
    "MCLR 19F",
    "MCLR 21R",
    "SP1 F",
    "SP2 R mod",
    "pncA-Ber-fw",
    "pncA-Ber-rv",
    "#289",
    "#261",
    "ermpromfor",
    "ermpromrev",
];

/// Primer name as cosmic-files matches it: lower case, only `[a-z0-9]`.
#[must_use]
pub fn compact(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        .collect()
}

fn export_error(message: String) -> Error {
    Error::Export(message)
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })
}

/// Number of records of a reference FASTA.
///
/// # Errors
///
/// No records, or a header that is not `ACC|amplicon|N Genus species ...`.
pub fn check_fasta(name: &str, text: &str) -> Result<usize> {
    let mut records = 0;
    for line in text.lines() {
        let Some(header) = line.strip_prefix('>') else {
            continue;
        };
        let (first, rest) = header.split_once(' ').unwrap_or((header, ""));
        if first.matches('|').count() != 2 || rest.split_whitespace().count() < 2 {
            return Err(export_error(format!(
                "{name}: unexpected header {:?}",
                line.trim()
            )));
        }
        records += 1;
    }
    if records == 0 {
        return Err(export_error(format!("{name}: no records")));
    }
    Ok(records)
}

/// The bundle's `species_groups.tsv` from the species-groups step's table (`ncbi_assemblies`
/// dropped) or from a bundle (kept as it is); returns it and its number of species.
///
/// # Errors
///
/// Another header, or a species listed twice.
pub fn bundle_species_groups(name: &str, text: &str) -> Result<(String, usize)> {
    let mut lines = text.lines().map(|l| l.strip_suffix('\r').unwrap_or(l));
    let header: Vec<&str> = lines.next().unwrap_or_default().split('\t').collect();
    let drop = if header == SPECIES_GROUPS_HEADER {
        Some(ASSEMBLIES_COLUMN)
    } else if header == BUNDLE_SPECIES_GROUPS_HEADER {
        None
    } else {
        return Err(export_error(format!(
            "{name}: header is not {SPECIES_GROUPS_HEADER:?} (or the bundle's {BUNDLE_SPECIES_GROUPS_HEADER:?})"
        )));
    };
    let species_column = SPECIES_COLUMN;
    let mut out = BUNDLE_SPECIES_GROUPS_HEADER.join("\t");
    out.push('\n');
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let mut fields: Vec<&str> = line.split('\t').collect();
        if let Some(i) = drop
            && i < fields.len()
        {
            fields.remove(i);
        }
        if fields.len() != BUNDLE_SPECIES_GROUPS_HEADER.len() {
            return Err(export_error(format!(
                "{name}: row {line:?} has {} fields",
                fields.len()
            )));
        }
        *seen.entry(fields[species_column].to_owned()).or_default() += 1;
        out.push_str(&fields.join("\t"));
        out.push('\n');
    }
    let duplicates: Vec<&str> = seen
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(s, _)| s.as_str())
        .collect();
    if !duplicates.is_empty() {
        return Err(export_error(format!(
            "{name}: species in several groups: {}",
            duplicates.join(", ")
        )));
    }
    Ok((out, seen.values().sum()))
}

/// Checks the primer table for cosmic-files; returns (notes, warnings).
///
/// # Errors
///
/// A sequence that is not upper-case IUPAC, compacted names that collide, or a primer of
/// [`REQUIRED_PRIMERS`] that is missing.
pub fn check_primers(primers: &OrderMap<String, Primer>) -> Result<(Vec<String>, Vec<String>)> {
    let mut warnings = Vec::new();
    let mut by_compact: OrderMap<String, Vec<&str>> = OrderMap::new();
    for primer in primers.values() {
        by_compact
            .entry(compact(&primer.name))
            .or_default()
            .push(&primer.name);
        if primer.sequence.is_empty()
            || !primer
                .sequence
                .chars()
                .all(|c| "ACGTRYSWKMBDHVN".contains(c))
        {
            return Err(export_error(format!(
                "primer {:?}: sequence {:?} is not upper-case IUPAC",
                primer.name, primer.sequence
            )));
        }
        let length = primer.sequence.len();
        if !(PRIMER_LENGTH.0..=PRIMER_LENGTH.1).contains(&length) {
            warnings.push(format!(
                "primer {:?}: {length} nt, outside {}-{}",
                primer.name, PRIMER_LENGTH.0, PRIMER_LENGTH.1
            ));
        }
    }
    let collisions: Vec<String> = by_compact
        .iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(key, names)| format!("{key}: {}", names.join(", ")))
        .collect();
    if !collisions.is_empty() {
        return Err(export_error(format!(
            "compacted primer names not unique: {}",
            collisions.join("; ")
        )));
    }
    let missing: Vec<&str> = REQUIRED_PRIMERS
        .iter()
        .copied()
        .filter(|name| !by_compact.contains_key(&compact(name)))
        .collect();
    if !missing.is_empty() {
        return Err(export_error(format!(
            "primers cosmic-files needs are missing from {PRIMERS_TSV}: {}",
            missing.join(", ")
        )));
    }
    let renamed: Vec<String> = REQUIRED_PRIMERS
        .iter()
        .filter_map(|name| {
            let listed = by_compact[&compact(name)][0];
            (listed != *name).then(|| format!("{name} -> {listed}"))
        })
        .collect();
    let mut notes = Vec::new();
    if !renamed.is_empty() {
        notes.push(format!(
            "{PRIMERS_TSV}: names cosmic-files asks for under another spelling: {}",
            renamed.join("; ")
        ));
    }
    Ok((notes, warnings))
}

/// The bundle's `primers.tsv`.
#[must_use]
pub fn primers_tsv(primers: &OrderMap<String, Primer>) -> String {
    let mut out = PRIMERS_HEADER.join("\t");
    out.push('\n');
    for primer in primers.values() {
        let direction = match primer.direction {
            Direction::Forward => "F",
            Direction::Reverse => "R",
        };
        let _ = writeln!(out, "{}\t{}\t{direction}", primer.name, primer.sequence);
    }
    out
}

/// One summary line: records whose start matches the forward primer and whose end the reverse
/// complement of the reverse primer, within the mismatches of the header (PCR records; homology
/// records counted apart).
#[must_use]
pub fn check_primer_ends(
    stem: &str,
    records: &[(String, String)],
    forward: &Primer,
    reverse: &Primer,
) -> String {
    let (mut pcr, mut ok_forward, mut ok_reverse, mut ok_both) = (0, 0, 0, 0);
    let (mut homology, mut homology_both) = (0, 0);
    let tail = revcomp(&reverse.sequence);
    for (header, seq) in records {
        let allowed = header_mismatches(header).unwrap_or((0, 0));
        let head = &seq[..forward.sequence.len().min(seq.len())];
        let end = &seq[seq.len().saturating_sub(tail.len())..];
        let fwd = mismatches(&forward.sequence, head) <= allowed.0;
        let rev = mismatches(&tail, end) <= allowed.1;
        if header.contains("method=homology") {
            homology += 1;
            homology_both += usize::from(fwd && rev);
            continue;
        }
        pcr += 1;
        ok_forward += usize::from(fwd);
        ok_reverse += usize::from(rev);
        ok_both += usize::from(fwd && rev);
    }
    let mut line = format!(
        "{stem}: {}/{}: {ok_both}/{pcr} PCR records match both ends (start {ok_forward}, end {ok_reverse})",
        forward.name, reverse.name
    );
    if homology > 0 {
        let _ = write!(
            line,
            "; homology records {homology_both}/{homology} match both"
        );
    }
    if pcr > 0 && ok_both < pcr {
        line.push_str("  <-- not all");
    }
    line
}

/// `mismatches=F+R` of a reference header.
fn header_mismatches(header: &str) -> Option<(usize, usize)> {
    let rest = &header[header.find("mismatches=")? + "mismatches=".len()..];
    let digits = |s: &str| -> Option<(usize, usize)> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        Some((s[..n].parse().ok()?, n))
    };
    let (forward, n) = digits(rest)?;
    let rest = rest[n..].strip_prefix('+')?;
    let (reverse, _) = digits(rest)?;
    Some((forward, reverse))
}

/// Where an unpaired (sequencing) primer binds: per FASTA and orientation, the records with a
/// site (at most [`MAX_MISMATCHES`]) and the median position of the best site (1-based start on
/// the reference). The records of a FASTA are searched as one string joined by `N`s.
#[must_use]
pub fn primer_hits(primer: &Primer, fastas: &[(String, Vec<(String, String)>)]) -> Vec<String> {
    let separator = "N".repeat(2 * MAX_MISMATCHES + 1);
    let mut lines = Vec::new();
    for (name, records) in fastas {
        let mut starts = Vec::with_capacity(records.len());
        let mut offset = 0;
        for (_, seq) in records {
            starts.push(offset);
            offset += seq.len() + separator.len();
        }
        let joined = records
            .iter()
            .map(|(_, seq)| seq.as_str())
            .collect::<Vec<_>>()
            .join(&separator);
        let codes = encode(&joined);
        for (orientation, query) in [
            ("F", primer.sequence.clone()),
            ("R", revcomp(&primer.sequence)),
        ] {
            // record -> (mismatches, position)
            let mut best: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
            for (start, count) in find_sites(&codes, &query, MAX_MISMATCHES) {
                let record = starts.partition_point(|&s| s <= start) - 1;
                let position = start - starts[record] + 1;
                let entry = best.entry(record).or_insert((count, position));
                *entry = (*entry).min((count, position));
            }
            if best.is_empty() {
                continue;
            }
            let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
            let mut positions: Vec<usize> = Vec::new();
            for &(count, position) in best.values() {
                *counts.entry(count).or_default() += 1;
                positions.push(position);
            }
            positions.sort_unstable();
            let mid = positions.len() / 2;
            // Python's statistics.median, truncated by int().
            let median = if positions.len() % 2 == 1 {
                positions[mid]
            } else {
                positions[mid - 1].midpoint(positions[mid])
            };
            let counts: Vec<String> = counts.iter().map(|(k, v)| format!("{k}:{v}")).collect();
            lines.push(format!(
                "  {name}: {orientation}, {}/{} records, median position {median}, mismatches {}",
                best.len(),
                records.len(),
                counts.join(", ")
            ));
        }
    }
    if lines.is_empty() {
        lines.push("  no binding site in any bundle FASTA".to_owned());
    }
    lines
}

/// File names under `res/sequences/references/` that the Rust sources below `src_dir` embed with
/// `include_str!`.
///
/// # Errors
///
/// A directory or source file can't be read.
pub fn embedded_references(src_dir: &Path) -> Result<BTreeSet<String>> {
    const MARKER: &str = "res/sequences/references/";
    let mut names = BTreeSet::new();
    let mut dirs = vec![src_dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|source| Error::Io {
            path: dir.clone(),
            source,
        })?;
        for entry in entries {
            let path = entry
                .map_err(|source| Error::Io {
                    path: dir.clone(),
                    source,
                })?
                .path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = read(&path)?;
                for (i, _) in text.match_indices("include_str!(") {
                    let rest = text[i + "include_str!(".len()..].trim_start();
                    let Some(literal) = rest.strip_prefix('"').and_then(|r| r.split('"').next())
                    else {
                        continue;
                    };
                    if let Some(name) = literal.trim_start_matches(['.', '/']).strip_prefix(MARKER)
                    {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    Ok(names)
}

/// Provenance written to `MANIFEST.txt`.
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    /// E.g. "cosmic-refs 0.1.0".
    pub tool: String,
    /// Git commit of the repository, with "(clean)" or "(modified)".
    pub commit: String,
    /// UTC time of the export.
    pub date: String,
    pub command: String,
    /// Input paths, relative to the repository where possible.
    pub inputs: Vec<String>,
}

impl Manifest {
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = format!(
            "tool:    {}\ncommit:  {}\ndate:    {}\ncommand: {}\ninputs:\n",
            self.tool, self.commit, self.date, self.command
        );
        for input in &self.inputs {
            let _ = writeln!(out, "  {input}");
        }
        out
    }
}

/// What to export where.
#[derive(Clone, Debug)]
pub struct Export {
    /// Directory of `<amplicon>.fasta`.
    pub fasta_dir: PathBuf,
    /// `species_groups.tsv` of the species-groups step (or of a bundle).
    pub species_groups: PathBuf,
    /// The bundle directory (normally `res/sequences/references/`).
    pub out: PathBuf,
    /// Bundle files the app embeds ([`embedded_references`]); the export refuses to go without
    /// any of them.
    pub embedded: BTreeSet<String>,
    pub manifest: Manifest,
    /// Only report what would change.
    pub dry_run: bool,
}

/// What an export did and found.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Lines about the files: added, changed, removed, and a summary.
    pub files: Vec<String>,
    /// Lines of the checks (primer ends per FASTA, binding sites of unpaired primers).
    pub checks: Vec<String>,
    pub warnings: Vec<String>,
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
    pub unchanged: usize,
}

/// Equal up to `\r`.
fn same_text(a: &str, b: &str) -> bool {
    a.chars()
        .filter(|&c| c != '\r')
        .eq(b.chars().filter(|&c| c != '\r'))
}

fn lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn fasta_count(text: &str) -> usize {
    text.lines().filter(|l| l.starts_with('>')).count()
}

/// Writes the bundle; see the module docs.
///
/// # Errors
///
/// No FASTA in the source, a check fails ([`check_fasta`], [`bundle_species_groups`],
/// [`check_primers`]), the bundle would lack an embedded file, or a file can't be read or written.
pub fn export(inputs: &Inputs, export: &Export) -> Result<Report> {
    let texts = read_sources(&export.fasta_dir)?;
    let mut n_records = 0;
    for (name, text) in &texts {
        n_records += check_fasta(name, text)?;
    }
    let (species_groups, n_species) = bundle_species_groups(
        &export.species_groups.display().to_string(),
        &read(&export.species_groups)?,
    )?;
    let (notes, mut warnings) = check_primers(&inputs.primers)?;

    let fasta_names: BTreeSet<&str> = texts.iter().map(|(n, _)| n.as_str()).collect();
    let missing: Vec<&str> = export
        .embedded
        .iter()
        .map(String::as_str)
        .filter(|n| !fasta_names.contains(n) && !EXTRA_FILES.contains(n))
        .collect();
    if !missing.is_empty() {
        return Err(export_error(format!(
            "the bundle would lack files the app embeds: {}",
            missing.join(", ")
        )));
    }

    let mut report = Report::default();
    let mut files: Vec<(String, String)> = texts.iter().map(|(n, t)| (n.clone(), lf(t))).collect();
    files.push(("species_groups.tsv".to_owned(), species_groups));
    files.push(("primers.tsv".to_owned(), primers_tsv(&inputs.primers)));
    write_files(export, &files, &fasta_names, &mut report)?;

    report.checks = bundle_checks(inputs, &texts);
    report.checks.extend(notes);
    report.warnings.append(&mut warnings);

    if !export.dry_run {
        crate::tsv::write_atomic(&export.out.join("MANIFEST.txt"), &export.manifest.render())?;
    }
    report.files.push(format!(
        "{} FASTA ({n_records} records), species_groups.tsv ({n_species} species), primers.tsv ({} primers); \
         {} added, {} changed, {} removed, {} unchanged{}",
        texts.len(),
        inputs.primers.len(),
        report.added,
        report.changed,
        report.removed,
        report.unchanged,
        if export.dry_run { " (dry run, nothing written)" } else { "" }
    ));
    Ok(report)
}

fn is_fasta(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "fasta")
}

/// (file name, text) of every `*.fasta` in `dir`, sorted by name.
fn read_sources(dir: &Path) -> Result<Vec<(String, String)>> {
    let io = |source| Error::Io {
        path: dir.to_owned(),
        source,
    };
    let mut paths: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(io)? {
        let path = entry.map_err(io)?.path();
        if let Some(name) = path
            .file_name()
            .filter(|_| path.is_file() && is_fasta(&path))
        {
            paths.push((name.to_string_lossy().into_owned(), path.clone()));
        }
    }
    if paths.is_empty() {
        return Err(export_error(format!("no FASTA in {}", dir.display())));
    }
    paths.sort();
    paths
        .into_iter()
        .map(|(name, path)| Ok((name, read(&path)?)))
        .collect()
}

/// The report lines of the checks that don't fail an export: primer ends per amplicon FASTA,
/// binding sites of the primers without a PCR partner.
fn bundle_checks(inputs: &Inputs, texts: &[(String, String)]) -> Vec<String> {
    let mut checks = vec![
        "primer check, per amplicon FASTA (start = forward primer, end = reverse complement of reverse primer):"
            .to_owned(),
    ];
    let records: Vec<(String, Vec<(String, String)>)> = texts
        .iter()
        .map(|(name, text)| {
            (
                name.trim_end_matches(".fasta").to_owned(),
                read_records(text),
            )
        })
        .collect();
    for (stem, recs) in &records {
        checks.push(match inputs.amplicons.get(stem) {
            Some(Amplicon {
                forward, reverse, ..
            }) => check_primer_ends(
                stem,
                recs,
                &inputs.primers[forward],
                &inputs.primers[reverse],
            ),
            None => format!("{stem}: no row in {AMPLICONS_TSV}, not checked"),
        });
    }
    let paired: BTreeSet<&str> = inputs
        .amplicons
        .values()
        .flat_map(|a| [a.forward.as_str(), a.reverse.as_str()])
        .collect();
    for primer in inputs
        .primers
        .values()
        .filter(|p| !paired.contains(p.name.as_str()))
    {
        checks.push(format!(
            "binding sites of {} (no PCR partner; {} in {PRIMERS_TSV}):",
            primer.name, primer.direction
        ));
        checks.extend(primer_hits(primer, &records));
    }
    checks
}

/// Writes `files` into the bundle where they differ, and removes FASTAs not in `keep`.
fn write_files(
    export: &Export,
    files: &[(String, String)],
    keep: &BTreeSet<&str>,
    report: &mut Report,
) -> Result<()> {
    if !export.dry_run {
        std::fs::create_dir_all(&export.out).map_err(|source| Error::Io {
            path: export.out.clone(),
            source,
        })?;
    }
    for (name, text) in files {
        let target = export.out.join(name);
        let fasta = is_fasta(Path::new(name));
        if target.is_file() {
            let old = read(&target)?;
            if same_text(&old, text) {
                report.unchanged += 1;
                continue;
            }
            report.changed += 1;
            report.files.push(if fasta {
                format!(
                    "  changed  {name} ({} -> {} records)",
                    fasta_count(&old),
                    fasta_count(text)
                )
            } else {
                format!("  changed  {name}")
            });
        } else {
            report.added += 1;
            report.files.push(if fasta {
                format!("  added    {name} ({} records)", fasta_count(text))
            } else {
                format!("  added    {name}")
            });
        }
        if !export.dry_run {
            crate::tsv::write_atomic(&target, text)?;
        }
    }
    if export.out.is_dir() {
        let mut stale: Vec<PathBuf> = std::fs::read_dir(&export.out)
            .map_err(|source| Error::Io {
                path: export.out.clone(),
                source,
            })?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.extension().is_some_and(|e| e == "fasta")
                    && p.file_name()
                        .is_some_and(|n| !keep.contains(n.to_string_lossy().as_ref()))
            })
            .collect();
        stale.sort();
        for path in stale {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if export.embedded.contains(&name) {
                return Err(export_error(format!(
                    "refusing to remove {name}: the app embeds it"
                )));
            }
            report.removed += 1;
            report.files.push(format!("  removed  {name}"));
            if !export.dry_run {
                std::fs::remove_file(&path).map_err(|source| Error::Io {
                    path: path.clone(),
                    source,
                })?;
            }
        }
    }
    Ok(())
}

/// `YYYY-MM-DDTHH:MM:SSZ` of a Unix time.
#[must_use]
pub fn utc_timestamp(unix_seconds: u64) -> String {
    let days = i64::try_from(unix_seconds / 86_400).unwrap_or(0);
    let rem = unix_seconds % 86_400;
    // Days since 1970-01-01 → civil date (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::parse_primers;

    fn primer(name: &str, sequence: &str, direction: Direction) -> Primer {
        Primer {
            name: name.to_owned(),
            target: String::new(),
            scope: String::new(),
            direction,
            sequence: sequence.to_owned(),
            role: String::new(),
            protocol: String::new(),
            source_file: String::new(),
        }
    }

    #[test]
    fn compacts_names() {
        assert_eq!(compact("SP2 R mod"), "sp2rmod");
        assert_eq!(compact("#289"), "289");
        assert_eq!(compact("rpoB-2573f"), "rpob2573f");
    }

    #[test]
    fn fasta_headers() {
        assert_eq!(
            check_fasta(
                "a.fasta",
                ">GCF_1|amp|1 Mycobacterium avium [length=3]\nACG\n>G|a|2 M. x\nA\n"
            )
            .unwrap(),
            2
        );
        assert!(check_fasta("a.fasta", ">GCF_1|amp Mycobacterium avium\nACG\n").is_err());
        assert!(check_fasta("a.fasta", ">GCF_1|amp|1 Mycobacterium\nACG\n").is_err());
        assert!(check_fasta("a.fasta", "").is_err());
    }

    #[test]
    fn column_indices() {
        assert_eq!(SPECIES_GROUPS_HEADER[ASSEMBLIES_COLUMN], "ncbi_assemblies");
        assert_eq!(BUNDLE_SPECIES_GROUPS_HEADER[SPECIES_COLUMN], "species");
        let mut without = SPECIES_GROUPS_HEADER.to_vec();
        without.remove(ASSEMBLIES_COLUMN);
        assert_eq!(without, BUNDLE_SPECIES_GROUPS_HEADER);
    }

    #[test]
    fn species_groups_drop_assemblies() {
        let step = format!(
            "{}\nG\tL\tMycobacterium a\tncbi\t1\t2\t17\tMycolicibacterium a\nG\tL\tMycobacterium b\tcurated\t\t\t\t\n",
            SPECIES_GROUPS_HEADER.join("\t")
        );
        let (bundle, n) = bundle_species_groups("s.tsv", &step).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            bundle,
            "group\tlabel\tspecies\tsource\tgroup_taxid\tspecies_taxid\tncbi_name
G\tL\tMycobacterium a\tncbi\t1\t2\tMycolicibacterium a
G\tL\tMycobacterium b\tcurated\t\t\t
"
        );
        // A bundle passes through unchanged.
        assert_eq!(bundle_species_groups("s.tsv", &bundle).unwrap().0, bundle);
        let twice = format!("{step}H\tM\tMycobacterium a\tcurated\t\t\t\t\n");
        assert!(
            bundle_species_groups("s.tsv", &twice)
                .unwrap_err()
                .to_string()
                .contains("species in several groups: Mycobacterium a")
        );
        assert!(bundle_species_groups("s.tsv", "a\tb\n").is_err());
    }

    #[test]
    fn primer_table_checks() {
        let header = "primer\ttarget\tscope\tdirection\tsequence\trole\tprotocol\tsource_file\n";
        let mut text = header.to_owned();
        for name in REQUIRED_PRIMERS {
            let _ = writeln!(text, "{name}\tt\ts\tforward\tACGTACGTACGTAC\tr\tp\tf");
        }
        let primers = parse_primers("primers.tsv", &text).unwrap();
        let (notes, warnings) = check_primers(&primers).unwrap();
        assert!(notes.is_empty() && warnings.is_empty());

        let short = text.replace(
            "erm41f2\tt\ts\tforward\tACGTACGTACGTAC",
            "erm41f2\tt\ts\tforward\tACGT",
        );
        let (_, warnings) = check_primers(&parse_primers("p", &short).unwrap()).unwrap();
        assert_eq!(warnings, ["primer \"erm41f2\": 4 nt, outside 12-40"]);

        let renamed = text.replace("TB-11\t", "TB 11\t");
        let (notes, _) = check_primers(&parse_primers("p", &renamed).unwrap()).unwrap();
        assert!(notes[0].ends_with("TB-11 -> TB 11"), "{notes:?}");

        let collision = format!("{text}TB_11\tt\ts\tforward\tACGTACGTACGTAC\tr\tp\tf\n");
        assert!(
            check_primers(&parse_primers("p", &collision).unwrap())
                .unwrap_err()
                .to_string()
                .contains("tb11: TB-11, TB_11")
        );

        let missing = text.replace("#261\t", "Bact-261\t");
        assert!(
            check_primers(&parse_primers("p", &missing).unwrap())
                .unwrap_err()
                .to_string()
                .ends_with("missing from primers.tsv: #261")
        );
    }

    #[test]
    fn primers_tsv_writes_f_and_r() {
        let mut primers = OrderMap::new();
        primers.insert("f".to_owned(), primer("f", "ACGT", Direction::Forward));
        primers.insert("r".to_owned(), primer("r", "GGCC", Direction::Reverse));
        assert_eq!(
            primers_tsv(&primers),
            "name\tsequence\tdirection\nf\tACGT\tF\nr\tGGCC\tR\n"
        );
    }

    #[test]
    fn primer_ends() {
        let forward = primer("F1", "ACGTAC", Direction::Forward);
        let reverse = primer("R1", "TTTGGG", Direction::Reverse); // revcomp CCCAAA
        let records = vec![
            (
                "a|x|1 M. a [length=18 mismatches=0+0 copies=1]".to_owned(),
                "ACGTACGGGGGGCCCAAA".to_owned(),
            ),
            (
                "a|x|2 M. a [length=18 mismatches=1+0 copies=1]".to_owned(),
                "ACGTATGGGGGGCCCAAA".to_owned(),
            ),
            (
                "a|x|3 M. a [length=18 mismatches=0+0 copies=1]".to_owned(),
                "ACGTATGGGGGGCCCAAT".to_owned(),
            ),
            (
                "b|x|1 M. b [length=18 mismatches=2+2 copies=1 method=homology]".to_owned(),
                "ACGTAAGGGGGGCCCAAA".to_owned(),
            ),
        ];
        assert_eq!(
            check_primer_ends("x", &records, &forward, &reverse),
            "x: F1/R1: 2/3 PCR records match both ends (start 2, end 2); homology records 1/1 match both  <-- not all"
        );
        assert_eq!(
            header_mismatches("a [mismatches=12+3 copies=1]"),
            Some((12, 3))
        );
        assert_eq!(header_mismatches("a [copies=1]"), None);
    }

    #[test]
    fn primer_hits_per_record() {
        let records = vec![
            ("r1".to_owned(), "GGGGACGTACGTGGGG".to_owned()),
            ("r2".to_owned(), "CCACGTACGACC".to_owned()),
            ("r3".to_owned(), "TTTTTTTTTTTTTTTT".to_owned()),
        ];
        let lines = primer_hits(
            &primer("S", "ACGTACGT", Direction::Forward),
            &[("amp".to_owned(), records)],
        );
        // ACGTACGT is its own reverse complement: both orientations hit the same sites.
        assert_eq!(
            lines,
            [
                "  amp: F, 2/3 records, median position 4, mismatches 0:1, 1:1",
                "  amp: R, 2/3 records, median position 4, mismatches 0:1, 1:1",
            ]
        );
        assert_eq!(
            primer_hits(
                &primer("S", "ACGTACGTAC", Direction::Forward),
                &[("amp".to_owned(), vec![])]
            ),
            ["  no binding site in any bundle FASTA"]
        );
    }

    #[test]
    fn timestamps() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_timestamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_timestamp(1_797_256_800), "2026-12-14T14:00:00Z");
    }

    #[test]
    fn finds_embedded_references() {
        let dir = std::env::temp_dir().join(format!("cosmic-refs-embedded-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(
            dir.join("sub/a.rs"),
            "const A: &str = include_str!(\"../../res/sequences/references/hsp65.fasta\");\n\
             const B: &str = include_str!(\n    \"../../res/sequences/myco_rrs.fasta\");\n\
             const C: &str = include_str!( \"../res/sequences/references/primers.tsv\" );",
        )
        .unwrap();
        let names = embedded_references(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            ["hsp65.fasta", "primers.tsv"]
        );
    }
}
