//! The AB1 analysis: the workspace crate `tb-sequencing` (species identification, resistance
//! calls, caches, reports, alignment PDFs), re-exported here so that `crate::sequencing::…`
//! names it, plus the parts that belong to the app: the Microsynth download ([`microsynth`]),
//! sending the reports ([`email_notify`], [`ntfy_notify`]) and the settings glue
//! ([`alignment_dirs`], [`alignment_caches`], [`scan_cache_files`]).

pub use tb_sequencing::*;

#[cfg(feature = "russh")]
pub mod email_notify;
#[cfg(feature = "russh")]
pub mod microsynth;
pub mod ntfy_notify;

use std::path::PathBuf;

use crate::config::TBConfig;

/// The alignment PDF folders of `config`.
#[must_use]
pub fn alignment_dirs(config: &TBConfig) -> alignment_pdf::AlignmentDirs {
    alignment_pdf::AlignmentDirs::new(
        &config.ab1_out_dir_align_resistance,
        &config.ab1_out_dir_align_id,
    )
}

/// The caches the alignment PDF export looks records up in, for `config`.
#[must_use]
pub fn alignment_caches(config: &TBConfig) -> alignment_pdf::Caches {
    alignment_pdf::Caches::new(&config.ab1_cache_path, scan_cache_files(config))
}

/// Disk caches of the configured scan directories ([`batch::scan_cache_files`]).
#[must_use]
pub fn scan_cache_files(config: &TBConfig) -> Vec<PathBuf> {
    batch::scan_cache_files([
        (&config.ab1_scan_path, &config.ab1_cache_path),
        (&config.ab1_scan_path_2, &config.ab1_cache_path_2),
    ])
}
