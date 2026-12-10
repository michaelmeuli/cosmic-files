//! Alignment PDFs of single AB1 reads, as the lab files them: `<file> alignment.pdf`
//! (the read on its gene with the references, the relevant positions and the chromatogram)
//! and `<file> alignment comparison.pdf` (identity / difference matrix).
//!
//! Resistance reads and identification reads go to separate folders ([`AlignmentDirs`]).
//! Existing files are never overwritten.

pub(crate) mod canvas;
mod draw;
mod model;
mod msa;
mod trace;

use std::path::{Path, PathBuf};

use rayon::prelude::*;

use super::Ab1Channels;
use super::ab1_filename::{Ab1Gene, RpoBRegion};
use super::batch::{self, ReadAnalysis, SampleSusceptibilityRecord, write_file_atomic};

/// The two configured output folders; an empty string means not configured.
#[derive(Clone, Debug, Default)]
pub struct AlignmentDirs {
    /// erm(41), 23S, *M. tuberculosis* rrs and rpoB, pncA.
    pub resistance: String,
    /// hsp65, non-tuberculous rpoB, 16S.
    pub identification: String,
}

impl AlignmentDirs {
    pub fn from_config(config: &crate::config::TBConfig) -> Self {
        Self {
            resistance: config.ab1_out_dir_align_resistance.trim().to_string(),
            identification: config.ab1_out_dir_align_id.trim().to_string(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.resistance.is_empty() && self.identification.is_empty()
    }

    fn for_gene(&self, gene: Ab1Gene) -> &str {
        match gene {
            Ab1Gene::Hsp65
            | Ab1Gene::RpoB(RpoBRegion::Ntm)
            | Ab1Gene::Rrs16S
            | Ab1Gene::Rrs3End => &self.identification,
            Ab1Gene::Erm41
            | Ab1Gene::RpoB(_)
            | Ab1Gene::RrsMtb
            | Ab1Gene::Rrl
            | Ab1Gene::RrlMtb
            | Ab1Gene::PncA => &self.resistance,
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
                    format!("{name}: saved in {folder}")
                }
                Outcome::NoFolder => format!("{name}: no folder configured"),
                Outcome::Skipped(why) => format!("{name}: skipped, {why}"),
                Outcome::Failed(e) => format!("{name}: failed, {e}"),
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

/// Writes the alignment PDFs of each file, several files at a time. A file with a record in
/// `records` is drawn from the scan's results; any other is analysed first, which takes up to
/// a few minutes for a 16S read.
/// Blocking: call from a worker thread.
#[must_use]
pub fn export(
    files: &[PathBuf],
    records: &[SampleSusceptibilityRecord],
    dirs: &AlignmentDirs,
    fallback: Fallback,
) -> Summary {
    let year = jiff::Zoned::now().year();
    let results = files
        .par_iter()
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let record = records.iter().find(|r| &r.file_path == path);
            let outcome = export_file(path, record, dirs, fallback, year);
            match &outcome {
                Outcome::Written(_) | Outcome::NoFolder => {}
                Outcome::Skipped(why) => log::info!("alignment PDF: {name} skipped: {why}"),
                Outcome::Failed(e) => log::warn!("alignment PDF: {name} failed: {e}"),
            }
            (name, outcome)
        })
        .collect();
    Summary { results }
}

fn export_file(
    path: &Path,
    record: Option<&SampleSusceptibilityRecord>,
    dirs: &AlignmentDirs,
    fallback: Fallback,
    year: i16,
) -> Outcome {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // The gene decides the folder, so a read nothing is configured for isn't analysed.
    let Some(gene) = super::ab1_filename::parse_ab1_filename(&name).1 else {
        return Outcome::Skipped("the file name names no known gene".to_string());
    };
    let setting = dirs.for_gene(gene);
    let folder = if !setting.is_empty() {
        year_folder(setting, year)
    } else if fallback == Fallback::BesideFile {
        path.parent().map(Path::to_path_buf).unwrap_or_default()
    } else {
        return Outcome::NoFolder;
    };

    let analysis = match record {
        Some(record) => ReadAnalysis::from_record(record),
        None => match batch::analyse_for_alignment(path) {
            Some(analysis) => analysis,
            None => return Outcome::Failed("cannot read the file".to_string()),
        },
    };
    if let Some(reason) = &analysis.poor_read {
        return Outcome::Skipped(format!("poor read ({reason})"));
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let model = match model::build(gene, &stem, &analysis.hits) {
        Ok(m) => m,
        Err(why) => return Outcome::Skipped(why),
    };
    let traces = std::fs::read(path)
        .ok()
        .and_then(|bytes| Ab1Channels::from_bytes(&bytes))
        .and_then(|chrom| trace::base_traces(&chrom, &model.read));

    let heading = heading(gene, &analysis);
    let (Some(alignment), Some(comparison)) = (
        draw::alignment_pdf(&heading, &model, traces.as_deref()),
        draw::comparison_pdf(&heading, &model),
    ) else {
        return Outcome::Failed("cannot create the PDF".to_string());
    };
    let [alignment_path, comparison_path] = unused_names(&folder, &stem);
    for (target, bytes) in [(&alignment_path, alignment), (&comparison_path, comparison)] {
        if let Err(e) = write_file_atomic(target, &bytes) {
            return Outcome::Failed(e.to_string());
        }
    }
    Outcome::Written(vec![alignment_path, comparison_path])
}

fn heading(gene: Ab1Gene, analysis: &ReadAnalysis) -> draw::Heading {
    let name = |s: &Option<String>| s.clone().unwrap_or_else(|| "-".to_string());
    let mut lines = vec![
        format!("File: {}", analysis.file_name),
        format!(
            "Species (NCBI): {}     Species (GTDB): {}",
            name(&analysis.species),
            name(&analysis.species_gtdb)
        ),
    ];
    let verdict = match analysis.is_susceptible {
        Some(true) => Some("susceptible"),
        Some(false) => Some("RESISTANT"),
        None => None,
    };
    let calls = analysis.calls.to_string();
    if verdict.is_some() || !calls.is_empty() {
        lines.push(format!(
            "Result: {}{}{calls}",
            verdict.unwrap_or("no susceptibility verdict"),
            if calls.is_empty() { "" } else { "     Calls: " },
        ));
    }
    lines.extend(analysis.calls.warnings());
    lines.push(format!(
        "Created by cosmic-files on {}",
        jiff::Zoned::now().strftime("%d.%m.%Y")
    ));
    draw::Heading {
        title: format!("{}  {}", analysis.sample_id, gene.label()),
        lines,
    }
}

/// The year's subfolder of a configured folder, unless the folder is a year's already.
fn year_folder(setting: &str, year: i16) -> PathBuf {
    let path = PathBuf::from(setting);
    let is_year = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.len() == 4 && n.bytes().all(|b| b.is_ascii_digit()));
    if is_year {
        path
    } else {
        path.join(year.to_string())
    }
}

/// `<stem> alignment.pdf` and `<stem> alignment comparison.pdf`, or with ` (2)`, ` (3)`, …
/// when either exists: the lab's hand-made files use the same names.
fn unused_names(folder: &Path, stem: &str) -> [PathBuf; 2] {
    let names = |n: u32| {
        let suffix = if n == 1 {
            String::new()
        } else {
            format!(" ({n})")
        };
        [
            folder.join(format!("{stem} alignment{suffix}.pdf")),
            folder.join(format!("{stem} alignment comparison{suffix}.pdf")),
        ]
    };
    (1..)
        .map(names)
        .find(|pair| pair.iter().all(|p| !p.exists()))
        .unwrap_or_else(|| names(1))
}

#[cfg(test)]
mod site_tests;
#[cfg(test)]
mod tests;
