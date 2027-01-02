//! Alignment PDFs of single AB1 reads, as the lab files them: `<file> alignment.pdf`
//! (the read on its gene with the references, the relevant positions and the chromatogram)
//! and `<file> alignment comparison.pdf` (identity / difference matrix).
//!
//! Resistance reads and identification reads go to separate folders ([`AlignmentDirs`]).
//! Existing files are never overwritten: the automatic export after each scan skips a read
//! whose PDFs exist already ([`Existing::Skip`]), an export the user asks for adds a numbered
//! copy ([`Existing::NewCopy`]).
//!
//! The text in the PDFs and in the [`Summary`] is localized (`alnpdf-*` in `i18n/`, English
//! and German); the file names stay English, since [`exported_stem`] recognises them.

/// [`crate::fl!`] without the Unicode isolation marks Fluent puts around placeables: the PDF
/// fonts can't show them, and they would get in the way of comparing texts.
macro_rules! tr {
    ($($args:tt)*) => {
        $crate::localize::without_isolation(&$crate::fl!($($args)*))
    };
}

pub(crate) mod canvas;
mod draw;
mod model;
mod msa;
mod trace;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use rayon::prelude::*;

use super::Ab1Channels;
use super::ab1_filename::{Ab1Gene, RpoBRegion};
use super::batch::{self, ReadAnalysis, SampleSusceptibilityRecord};
use crate::localize::Lang;

/// The two configured output folders; an empty string means not configured.
#[derive(Clone, Debug, Default)]
pub struct AlignmentDirs {
    /// erm(41), 23S, *M. tuberculosis* rrs and rpoB, pncA.
    pub resistance: String,
    /// hsp65, non-tuberculous rpoB, 16S, 16S 3' end.
    pub identification: String,
}

impl AlignmentDirs {
    /// The folders for resistance and identification reads, trimmed; empty for not configured.
    #[must_use]
    pub fn new(resistance: &str, identification: &str) -> Self {
        Self {
            resistance: resistance.trim().to_string(),
            identification: identification.trim().to_string(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.resistance.is_empty() && self.identification.is_empty()
    }

    fn for_gene(&self, gene: Ab1Gene) -> &str {
        if Self::is_identification(gene) {
            &self.identification
        } else {
            &self.resistance
        }
    }

    fn is_identification(gene: Ab1Gene) -> bool {
        match gene {
            Ab1Gene::Hsp65
            | Ab1Gene::RpoB(RpoBRegion::Ntm)
            | Ab1Gene::Rrs16S
            | Ab1Gene::Rrs3End => true,
            Ab1Gene::Erm41
            | Ab1Gene::RpoB(_)
            | Ab1Gene::RrsMtb
            | Ab1Gene::Rrl
            | Ab1Gene::RrlMtb
            | Ab1Gene::PncA
            | Ab1Gene::InhA
            | Ab1Gene::KatG
            | Ab1Gene::Rv0678
            | Ab1Gene::AtpE
            | Ab1Gene::EthA
            | Ab1Gene::Ddn
            | Ab1Gene::EmbB
            | Ab1Gene::GyrA
            | Ab1Gene::RpsL
            | Ab1Gene::TlyA => false,
        }
    }
}

/// What happened to one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The two PDFs.
    Written(Vec<PathBuf>),
    /// No folder is configured for this read's gene.
    NoFolder,
    /// The read's PDFs exist already ([`Existing::Skip`]).
    Exists,
    /// No PDF for this read, and why.
    Skipped(String),
    /// Writing failed.
    Failed(String),
}

/// Outcomes of [`export`], with the file name each belongs to.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub results: Vec<(String, Outcome)>,
}

impl Summary {
    /// PDFs written.
    #[must_use]
    pub fn written(&self) -> usize {
        self.results
            .iter()
            .map(|(_, o)| match o {
                Outcome::Written(files) => files.len(),
                _ => 0,
            })
            .sum()
    }

    /// `file: reason` for every file that failed.
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        self.results
            .iter()
            .filter_map(|(name, o)| match o {
                Outcome::Failed(e) => Some(format!("{name}: {e}")),
                _ => None,
            })
            .collect()
    }

    /// One line per file, for the user.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.results
            .iter()
            .map(|(name, o)| match o {
                Outcome::Written(files) => {
                    let folder = files
                        .first()
                        .and_then(|f| f.parent())
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    tr!("alnpdf-saved-in", name = name.as_str(), folder = folder)
                }
                Outcome::NoFolder => tr!("alnpdf-no-folder", name = name.as_str()),
                Outcome::Exists => tr!("alnpdf-exists", name = name.as_str()),
                Outcome::Skipped(why) => {
                    tr!(
                        "alnpdf-skipped",
                        name = name.as_str(),
                        reason = why.as_str()
                    )
                }
                Outcome::Failed(e) => {
                    tr!("alnpdf-failed", name = name.as_str(), reason = e.as_str())
                }
            })
            .collect()
    }
}

/// Where the PDFs of a read go if its folder isn't configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// Nowhere (the automatic export).
    None,
    /// Next to the `.ab1` file (an export the user asked for).
    BesideFile,
}

/// What to do with a read whose PDFs exist already in its folder (any year's subfolder).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Existing {
    /// Write another, numbered pair (an export the user asked for).
    NewCopy,
    /// Leave the read out (the automatic export after each scan).
    Skip,
}

/// The caches a file without a record in [`export`]'s `records` is looked up in
/// ([`batch::ab1_record`]), as for the preview.
#[derive(Clone, Debug, Default)]
pub struct Caches {
    /// The preview cache, which also takes the record of a file that had to be analysed.
    pub preview: PathBuf,
    /// The scan caches.
    pub scans: Vec<PathBuf>,
}

impl Caches {
    /// The preview cache in `preview_cache_dir` ([`batch::preview_cache_file`]) and the scan
    /// caches `scans` ([`batch::scan_cache_files`]).
    #[must_use]
    pub fn new(preview_cache_dir: &str, scans: Vec<PathBuf>) -> Self {
        Self {
            preview: batch::preview_cache_file(preview_cache_dir),
            scans,
        }
    }
}

/// Writes the alignment PDFs of each file, several files at a time. A file with a record in
/// `records` is drawn from the scan's results; any other from its record in `caches`, and only
/// a file found in none is analysed first, which takes up to a few minutes for a 16S read.
/// Either way the PDFs show the hits the reports use (identity ≥ [`MIN_SEQ_ID_IDENTITY`]).
/// With [`Existing::Skip`], a read whose PDFs are in its configured folder already (or in any
/// of its year subfolders) is left out before anything is analysed or drawn.
/// Blocking: call from a worker thread.
///
/// [`MIN_SEQ_ID_IDENTITY`]: super::MIN_SEQ_ID_IDENTITY
#[must_use]
pub fn export(
    files: &[PathBuf],
    records: &[SampleSusceptibilityRecord],
    caches: &Caches,
    dirs: &AlignmentDirs,
    fallback: Fallback,
    existing: Existing,
) -> Summary {
    let year = jiff::Zoned::now().year();
    let done = match existing {
        Existing::Skip => Done {
            resistance: exported_stems(&dirs.resistance),
            identification: exported_stems(&dirs.identification),
        },
        Existing::NewCopy => Done::default(),
    };
    let results = files
        .par_iter()
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let record = records.iter().find(|r| &r.file_path == path);
            let outcome = export_file(path, record, caches, dirs, fallback, &done, year);
            match &outcome {
                Outcome::Written(_) | Outcome::NoFolder | Outcome::Exists => {}
                // The automatic export runs after every scan: don't repeat these each time.
                Outcome::Skipped(why) if existing == Existing::Skip => {
                    log::debug!("alignment PDF: {name} skipped: {why}");
                }
                Outcome::Skipped(why) => log::info!("alignment PDF: {name} skipped: {why}"),
                Outcome::Failed(e) => log::warn!("alignment PDF: {name} failed: {e}"),
            }
            (name, outcome)
        })
        .collect();
    Summary { results }
}

/// Stems of the reads with PDFs in each configured folder already ([`exported_stems`]); empty
/// for [`Existing::NewCopy`].
#[derive(Debug, Default)]
struct Done {
    resistance: HashSet<String>,
    identification: HashSet<String>,
}

impl Done {
    fn for_gene(&self, gene: Ab1Gene) -> &HashSet<String> {
        if AlignmentDirs::is_identification(gene) {
            &self.identification
        } else {
            &self.resistance
        }
    }
}

fn export_file(
    path: &Path,
    record: Option<&SampleSusceptibilityRecord>,
    caches: &Caches,
    dirs: &AlignmentDirs,
    fallback: Fallback,
    done: &Done,
    year: i16,
) -> Outcome {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // The gene decides the folder, so a read nothing is configured for isn't analysed.
    let Some(gene) = super::ab1_filename::parse_ab1_filename(&name).1 else {
        return Outcome::Skipped(tr!("alnpdf-no-known-gene"));
    };
    let setting = dirs.for_gene(gene);
    let folder = if !setting.is_empty() {
        year_folder(setting, year)
    } else if fallback == Fallback::BesideFile {
        path.parent().map(Path::to_path_buf).unwrap_or_default()
    } else {
        return Outcome::NoFolder;
    };
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if done.for_gene(gene).contains(&stem) {
        return Outcome::Exists;
    }

    let analysis = match record {
        Some(record) => ReadAnalysis::from_record(record),
        None => match batch::ab1_record(path, &caches.preview, &caches.scans) {
            Some(record) => ReadAnalysis::from_record(&record),
            None => return Outcome::Failed(tr!("alnpdf-cannot-read")),
        },
    };
    if let Some(reason) = &analysis.poor_read {
        return Outcome::Skipped(tr!("alnpdf-poor-read", reason = reason.text(Lang::app())));
    }
    // Records keep only these hits; checked anyway, so no caller can draw a weaker read.
    if !analysis
        .hits
        .iter()
        .any(|h| h.identity >= super::MIN_SEQ_ID_IDENTITY)
    {
        return Outcome::Skipped(tr!(
            "alnpdf-no-alignment",
            identity = format!("{:.0}", super::MIN_SEQ_ID_IDENTITY)
        ));
    }
    let primer = super::ab1_filename::primer_from_filename(&name);
    let bytes = std::fs::read(path).ok();
    let query = bytes.as_deref().and_then(super::blast::ab1_blast_query);
    let model = match model::build(
        gene,
        &stem,
        &analysis.hits,
        query.as_deref(),
        primer.as_ref(),
    ) {
        Ok(m) => m,
        Err(why) => return Outcome::Skipped(why),
    };
    let traces = bytes
        .as_deref()
        .and_then(Ab1Channels::from_bytes)
        .and_then(|chrom| trace::base_traces(&chrom, &model.read));

    let heading = heading(gene, &analysis, Some(&model));
    let (Some(alignment), Some(comparison)) = (
        draw::alignment_pdf(&heading, &model, traces.as_deref()),
        draw::comparison_pdf(&heading, &model),
    ) else {
        return Outcome::Failed(tr!("alnpdf-cannot-create"));
    };
    match write_pair(&folder, &stem, [&alignment, &comparison]) {
        Ok(paths) => Outcome::Written(paths.to_vec()),
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

/// Writes the two PDFs under the first free pair of [`names`]. Each name is claimed by creating
/// its file exclusively, so a concurrent export can't take the same one and nothing existing
/// is replaced. If anything fails, the files created here are removed again, so no half pair
/// is left to push the next export to another number.
fn write_pair(folder: &Path, stem: &str, contents: [&[u8]; 2]) -> std::io::Result<[PathBuf; 2]> {
    use std::io::Write as _;

    std::fs::create_dir_all(folder)?;
    let create = |path: &Path| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    };
    for n in 1..=MAX_COPIES {
        let pair = names(folder, stem, n);
        if pair.iter().any(|p| p.exists()) {
            continue;
        }
        let first = match create(&pair[0]) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let second = match create(&pair[1]) {
            Ok(file) => file,
            Err(e) => {
                let _ = std::fs::remove_file(&pair[0]);
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(e);
            }
        };
        let written =
            [first, second]
                .into_iter()
                .zip(contents)
                .try_for_each(|(mut file, bytes)| {
                    file.write_all(bytes)?;
                    file.sync_all()
                });
        if let Err(e) = written {
            for path in &pair {
                let _ = std::fs::remove_file(path);
            }
            return Err(e);
        }
        return Ok(pair);
    }
    Err(std::io::Error::other(tr!(
        "alnpdf-too-many-copies",
        max = MAX_COPIES.to_string(),
        stem = stem,
        folder = folder.display().to_string()
    )))
}

/// Most numbered copies [`write_pair`] tries before giving up.
const MAX_COPIES: u32 = 999;

/// `Primer: …` line of the heading: the primer the file name names and, with the model, where
/// it binds, then the amplicon the read comes from.
fn primer_line(file_name: &str, model: Option<&model::Model>) -> String {
    let mut line = sequencing_primer_text(file_name, model);
    if let Some(model) = model
        && let Some(amplicon) = &model.amplicon
    {
        let (lo, hi) = amplicon.span();
        line.push_str("; ");
        line.push_str(&tr!(
            "alnpdf-amplicon",
            amplicon = amplicon.name.as_str(),
            from = model.numbering.number(lo).to_string(),
            to = model.numbering.number(hi - 1).to_string(),
            length = (hi - lo).to_string()
        ));
    }
    line
}

/// The primer the file name names and, with the model, where it binds.
fn sequencing_primer_text(file_name: &str, model: Option<&model::Model>) -> String {
    let Some(primer) = super::ab1_filename::primer_from_filename(file_name) else {
        return tr!("alnpdf-primer-unnamed");
    };
    let mut line = tr!("alnpdf-primer", primer = primer.to_string());
    match model {
        Some(model::Model {
            primer: Some(site),
            numbering,
            ..
        }) => {
            let mut detail = tr!("alnpdf-mismatches", count = site.mismatches);
            if site.reverse {
                detail.push_str(", ");
                detail.push_str(&tr!("alnpdf-reverse-strand"));
            }
            line.push_str(", ");
            line.push_str(&tr!(
                "alnpdf-primer-binds",
                from = numbering.number(site.start).to_string(),
                to = numbering.number(site.end - 1).to_string(),
                detail = detail
            ));
            if !site.in_alignment {
                line.push_str(", ");
                line.push_str(&tr!("alnpdf-primer-far"));
            }
        }
        Some(model::Model {
            primer_note: Some(note),
            ..
        }) => {
            line.push_str(", ");
            line.push_str(note);
        }
        _ => {}
    }
    line
}

fn heading(gene: Ab1Gene, analysis: &ReadAnalysis, model: Option<&model::Model>) -> draw::Heading {
    let name = |s: &Option<String>| {
        s.as_deref()
            .map_or_else(|| "-".to_string(), |s| batch::species_label(s, Lang::app()))
    };
    let mut lines = vec![
        tr!("alnpdf-file", file = analysis.file_name.as_str()),
        primer_line(&analysis.file_name, model),
        format!(
            "{}     {}",
            tr!("alnpdf-species-ncbi", species = name(&analysis.species)),
            tr!(
                "alnpdf-species-gtdb",
                species = name(&analysis.species_gtdb)
            )
        ),
    ];
    let verdict = match analysis.is_susceptible {
        // A catalogue gene's susceptible verdict is a statement about that gene (ADR-0004), so it
        // names the gene here instead of the bare word; the other assays keep theirs.
        Some(true) => Some(
            analysis
                .calls
                .cds_wild_type_note_in(Lang::app())
                .unwrap_or_else(|| tr!("alnpdf-susceptible")),
        ),
        Some(false) => Some(tr!("alnpdf-resistant")),
        None => None,
    };
    let calls = analysis.calls.to_string();
    if verdict.is_some() || !calls.is_empty() {
        let mut line = tr!(
            "alnpdf-result",
            verdict = verdict.unwrap_or_else(|| tr!("alnpdf-no-verdict"))
        );
        if !calls.is_empty() {
            line.push_str("     ");
            line.push_str(&tr!("alnpdf-calls", calls = calls));
        }
        lines.push(line);
    }
    lines.extend(analysis.calls.warnings_in(Lang::app()));
    lines.push(tr!(
        "alnpdf-created",
        date = jiff::Zoned::now().strftime("%d.%m.%Y").to_string()
    ));
    draw::Heading {
        title: format!("{}  {}", analysis.sample_id, gene.label()),
        lines,
    }
}

/// The year's subfolder of a configured folder, unless the folder is a year's already.
fn year_folder(setting: &str, year: i16) -> PathBuf {
    let path = PathBuf::from(setting);
    if is_year(&path) {
        path
    } else {
        path.join(year.to_string())
    }
}

/// Copy `n` of `<stem> alignment.pdf` and `<stem> alignment comparison.pdf`: without a number
/// for the first, then ` (2)`, ` (3)`, …; the lab's hand-made files use the same names. A pair
/// is only used when neither file exists, so a pair stays recognisable.
fn names(folder: &Path, stem: &str, n: u32) -> [PathBuf; 2] {
    let suffix = if n == 1 {
        String::new()
    } else {
        format!(" ({n})")
    };
    [
        folder.join(format!("{stem} alignment{suffix}.pdf")),
        folder.join(format!("{stem} alignment comparison{suffix}.pdf")),
    ]
}

/// Stems of the reads with PDFs in the configured folder `setting` already: those in the folder
/// itself and, unless it is a year's folder, in each of its year subfolders, so a read exported
/// last year isn't done again in this year's folder. Empty if `setting` is.
fn exported_stems(setting: &str) -> HashSet<String> {
    let mut stems = HashSet::new();
    if setting.is_empty() {
        return stems;
    }
    let base = PathBuf::from(setting);
    let mut folders = vec![base.clone()];
    if !is_year(&base)
        && let Ok(entries) = std::fs::read_dir(&base)
    {
        folders.extend(
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path())
                .filter(|p| is_year(p)),
        );
    }
    for folder in folders {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        stems.extend(
            entries
                .filter_map(Result::ok)
                .filter_map(|e| exported_stem(&e.file_name().to_string_lossy()).map(str::to_owned)),
        );
    }
    stems
}

/// The read stem of a file named like [`names`] gives: `<stem> alignment.pdf` or
/// `<stem> alignment comparison.pdf`, either with an optional ` (n)`.
fn exported_stem(file_name: &str) -> Option<&str> {
    let ext = file_name.len().checked_sub(".pdf".len())?;
    if !file_name.is_char_boundary(ext) || !file_name[ext..].eq_ignore_ascii_case(".pdf") {
        return None;
    }
    let mut rest = &file_name[..ext];
    if let Some(number) = rest
        .strip_suffix(')')
        .and_then(|r| r.rsplit_once(" ("))
        .filter(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        rest = number.0;
    }
    rest.strip_suffix(" alignment comparison")
        .or_else(|| rest.strip_suffix(" alignment"))
        .filter(|stem| !stem.is_empty())
}

/// Whether the last component of `path` is a year (`2026`).
fn is_year(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.len() == 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod site_tests;
#[cfg(test)]
mod tests;
