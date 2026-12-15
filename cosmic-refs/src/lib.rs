//! Builds the GTDB amplicon references that cosmic-files embeds (`res/sequences/references/`):
//! in-silico PCR of the lab's primer pairs on the GTDB *Mycobacteriaceae* species representatives,
//! the NCBI species groups and the export bundle. A port of the Python pipeline cosmic-seq
//! (master `c5fed3c`), which it replaces; see `docs/COSMIC_REFS_PLAN.md`.
//!
//! The inputs are in `cosmic-refs/data/` ([`Inputs::load`]). The default features have no network
//! access, so that the app can share this crate's code (species names, primer table).

pub mod amplicons;
pub mod bundle;
pub mod export;
pub mod fasta;
pub mod gtdb;
pub mod homology;
pub mod insilico;
pub mod iupac;
pub mod names;
#[cfg(feature = "fetch")]
pub mod ncbi;
pub mod species_groups;
pub mod tables;
mod tsv;

pub use tables::{
    Amplicon, Direction, ExtraGenome, Fallback, Genome, Inputs, Primer, load_amplicons,
    load_extra_genomes, load_genomes, load_primers, load_unavailable,
};

use std::path::PathBuf;

/// Everything that can go wrong while reading or checking the inputs.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{origin}: {source}")]
    Json {
        origin: String,
        source: serde_json::Error,
    },
    #[error("{url}: {message}")]
    Http { url: String, message: String },
    /// A check of the species-groups step failed (messages as in cosmic-seq step 04).
    #[error("{0}")]
    SpeciesGroups(String),
    /// A check of the export failed (messages as in cosmic-seq step 05).
    #[error("{0}")]
    Export(String),
    /// A genome or the amplicon run failed (download, cache, transient errors).
    #[error("{0}")]
    Amplicons(String),
    #[error("{file}:{line}: {message}")]
    Curated {
        file: String,
        line: usize,
        message: String,
    },
    #[error("{file}: no header line")]
    EmptyTable { file: String },
    #[error("{file}: column {column:?} is missing")]
    MissingColumn { file: String, column: String },
    #[error("{file}:{line}: {found} fields, the header has {expected}")]
    FieldCount {
        file: String,
        line: usize,
        found: usize,
        expected: usize,
    },
    #[error("{file}:{line}: quoted fields are not supported")]
    QuotedField { file: String, line: usize },
    #[error("{file}:{line}: {column} {value:?} is not a number")]
    NotANumber {
        file: String,
        line: usize,
        column: String,
        value: String,
    },
    #[error("not a primer sequence: {sequence:?} (unexpected {unexpected:?})")]
    NotAPrimer {
        sequence: String,
        unexpected: String,
    },
    #[error(
        "{file}: primer {name:?}: not a primer sequence: {sequence:?} (unexpected {unexpected:?})"
    )]
    InvalidPrimerSequence {
        file: String,
        name: String,
        sequence: String,
        unexpected: String,
    },
    #[error("{file}: primer {name:?} listed twice")]
    DuplicatePrimer { file: String, name: String },
    #[error("{file}: primer {name:?} has direction {direction:?}")]
    InvalidDirection {
        file: String,
        name: String,
        direction: String,
    },
    #[error("{file}: amplicon {name:?} has fallback {fallback:?}")]
    InvalidFallback {
        file: String,
        name: String,
        fallback: String,
    },
    #[error("{file}: amplicon {name:?} listed twice")]
    DuplicateAmplicon { file: String, name: String },
    #[error("{file}: amplicon {amplicon:?} names unknown primer {primer:?}")]
    UnknownPrimer {
        file: String,
        amplicon: String,
        primer: String,
    },
    #[error(
        "{file}: amplicon {amplicon:?} uses {primer:?} as {used_as} primer, primers.tsv says {listed_as}"
    )]
    WrongDirection {
        file: String,
        amplicon: String,
        primer: String,
        used_as: Direction,
        listed_as: Direction,
    },
    #[error("{file}: {accession}: label must be 'Genus species ...'")]
    InvalidLabel { file: String, accession: String },
    #[error("{file}: {accession} listed twice")]
    DuplicateExtraGenome { file: String, accession: String },
    #[error("{accession} of {file} is already a representative")]
    ExtraIsRepresentative { file: String, accession: String },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
