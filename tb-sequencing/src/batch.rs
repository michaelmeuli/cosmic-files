//! Batch scanning of a directory of AB1 files into per-sample susceptibility records.
//!
//! [`scan_ab1_directory`] is the entry point: it walks a directory tree, infers each file's gene
//! from its filename ([`parse_ab1_filename`]), runs the appropriate `identify_sequence_*` from
//! the gene-specific modules, and combines the resulting hits into one
//! [`SampleSusceptibilityRecord`] per file — with both an in-memory cache
//! ([`AB1_SEQ_CACHE`], shared with the interactive single-file view) and an optional on-disk
//! SQLite cache ([`DiskCache`]) keyed by canonical path and checked against file mtime and size,
//! so re-scanning an unchanged directory is cheap.
//! [`analyse_ab1_for_preview`] runs the same per-file pipeline on demand for files outside the
//! scan directories, with its own disk cache (`ab1_preview_cache.sqlite`).
//! [`write_ab1_csv`] and [`write_rare_mutations_csv`] export the results.

use crate::catalogue_cds::GapTrace;
use crate::fl_in;
use crate::indel_trace;
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

pub use super::ab1_filename::{Ab1Gene, RpoBRegion, parse_ab1_filename};
use super::ab1_filename::{Ab1Origin, ab1_origin};
use super::{
    Ab1Channels, DESC_M_INTRACELLULARE, DESC_MASSILIENSE, DESC_SUBSP_CHIMAERA,
    DESC_SUBSP_INTRACELLULARE, MAX_HITS_PER_SOURCE, MIN_RRS3END_SPECIES_IDENTITY,
    MIN_SEQ_ID_IDENTITY, RefSource, SeqIdHit, SusceptibilityCalls,
    atpe::{atpe_susceptibility_calls, identify_sequence_atpe},
    best_snp_hit, canonical_binomial,
    catalogue_cds::CdsSusceptibilityCalls,
    ddn::{ddn_susceptibility_calls, identify_sequence_ddn},
    disk_cache::DiskCache,
    display_description,
    embb::{embb_susceptibility_calls, identify_sequence_embb},
    erm41::{Erm41SusceptibilityCalls, identify_sequence_erm41, is_susceptible_erm41},
    etha::{etha_susceptibility_calls, identify_sequence_etha},
    gyra::{gyra_susceptibility_calls, identify_sequence_gyra},
    hits_from,
    hsp65::identify_sequence_hsp65,
    inha::{identify_sequence_inha, inha_susceptibility_calls},
    is_m_avium, is_m_chimaera, is_m_intracellulare, is_m_intracellulare_subsp_intracellulare,
    is_mycobacteriaceae,
    katg::{identify_sequence_katg, katg_susceptibility_calls},
    mixed_trace::{MixedTrace, mixed_trace},
    parse_ab1_quality, parse_ab1_sequence,
    pnca::identify_sequence_pnca,
    retain_cacheable,
    rpob::{RpobSusceptibilityCalls, identify_sequence_rpob, is_susceptible_rpob},
    rpsl::{identify_sequence_rpsl, rpsl_susceptibility_calls},
    rrl::{
        RrlSusceptibilityCalls, identify_sequence_rrl_ntm, is_susceptible_rrl,
        is_susceptible_rrl_by_snp_calls_rare, secondary_peak_2058_2059,
    },
    rrl_mtb::{RrlMtbSusceptibilityCalls, identify_sequence_rrl_mtb, is_susceptible_rrl_mtb},
    rrs::{
        RrsPosition403, RrsSusceptibilityCalls, identify_sequence_16s, is_susceptible_rrs,
        is_susceptible_rrs_by_snp_calls_rare,
    },
    rrs_mtb::{
        RrsMtbSusceptibilityCalls, identify_sequence_rrs_mtb, is_mtbc, is_susceptible_rrs_mtb,
    },
    rrs3end::{
        Rrs3EndPosition1248, RrsSusceptibilityCalls3End, identify_sequence_16s3end,
        is_susceptible_rrs_3end, is_susceptible_rrs_by_snp_calls_rare_3end,
    },
    rv0678::{identify_sequence_rv0678, rv0678_susceptibility_calls},
    species_group,
    tlya::{identify_sequence_tlya, tlya_susceptibility_calls},
    trim_to_min_quality, trim_to_min_quality_range, truncate_per_source,
};

/// Worker pool for the scan's alignments (pass 2 of [`scan_ab1_directory`]). Shared by both
/// scan directories, so two concurrent scans together never use more than half the logical
/// cores (1..=8), leaving room for the UI, thumbnailer and preview alignments. Preview
/// alignments ([`analyse_ab1_for_preview`]) don't use it, so they never queue behind a scan.
static SCAN_POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let threads = (num_cpus::get() / 2).clamp(1, 8);
    match rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("ab1-align-{i}"))
        .build()
    {
        Ok(pool) => Some(pool),
        Err(e) => {
            log::warn!("ab1_scan: failed to build alignment thread pool, aligning serially: {e}");
            None
        }
    }
});

/// Hits in [`AB1_SEQ_CACHE`], with the stamp of the file they were computed for.
pub struct CachedHits {
    /// `(mtime_secs, file_size)` from [`file_stamp`].
    stamp: (u64, u64),
    /// The hits and poor-read reason of that analysis.
    analysis: Ab1Analysis,
}

/// What the file list and preview know of an analysed AB1 file: its hits and, for a read too
/// poor to report ([`poor_read_reason`]), why. A poor read gets no verdict anywhere.
#[derive(Clone, Debug, Default)]
pub struct Ab1Analysis {
    pub hits: Vec<SeqIdHit>,
    pub poor_read: Option<PoorRead>,
    /// A read of an *M. tuberculosis* complex resistance assay that doesn't look like the
    /// complex ([`not_mtbc`]). Kept here because its hits are usually all below
    /// [`MIN_SEQ_ID_IDENTITY`] and so not cached.
    pub not_mtbc: Option<NotMtbc>,
    /// The graded catalogue sites the read ended in front of ([`cut_catalogue_sites`]). Kept
    /// here because the preview knows the read's gene from its file name, not from the hits.
    pub cut_sites: Vec<String>,
}

/// In-memory cache: maps each AB1 file's canonical path to its top seq_id_hits (by identity),
/// from a scan, the disk caches or a preview alignment. `item_from_entry()` reads from this
/// cache instead of running alignment on the UI thread. Read it with [`cached_hits`], which
/// ignores entries computed for an older version of the file.
pub(crate) static AB1_SEQ_CACHE: LazyLock<RwLock<HashMap<PathBuf, CachedHits>>> =
    LazyLock::new(|| RwLock::new(HashMap::default()));

/// The [`AB1_SEQ_CACHE`] hits for `path` (canonical), if they were computed for the file as
/// `meta` describes it (same mtime and size). No file I/O, so callers on the UI thread pass the
/// metadata they already have.
pub fn cached_hits(path: &Path, meta: &std::fs::Metadata) -> Option<Ab1Analysis> {
    let guard = AB1_SEQ_CACHE.read().ok()?;
    let entry = guard.get(path)?;
    (entry.stamp == file_stamp(Some(meta))).then(|| entry.analysis.clone())
}

/// Stores `analysis` for `canonical_path` in [`AB1_SEQ_CACHE`], replacing any older entry.
fn insert_hits(canonical_path: PathBuf, stamp: (u64, u64), analysis: Ab1Analysis) {
    if let Ok(mut guard) = AB1_SEQ_CACHE.write() {
        guard.insert(canonical_path, CachedHits { stamp, analysis });
    }
}

/// Sample-id → 16S seq_id_hits, populated by [`scan_ab1_directory`]. Unlike `AB1_SEQ_CACHE`
/// (keyed by path), this lets a sibling file look up its sample's 16S species even when the
/// 16S AB1 lives in a different directory than the file being previewed.
pub static SIXTEEN_S_HITS_CACHE: LazyLock<RwLock<HashMap<String, Vec<SeqIdHit>>>> =
    LazyLock::new(|| RwLock::new(HashMap::default()));

/// Lab number → AB1 files, per scan directory (canonical), from the last finished
/// [`scan_ab1_directory`] of that directory. Built while the directory is walked, before the
/// age filter, so it holds every read of a sample, old ones included: the app's sample pane
/// summarises them ([`sample_reads_in_scan`]).
static SAMPLE_READS_INDEX: LazyLock<RwLock<HashMap<PathBuf, HashMap<String, Vec<PathBuf>>>>> =
    LazyLock::new(|| RwLock::new(HashMap::default()));

/// Every AB1 file of the lab number `sample_id` that the last scan of a scan directory found,
/// whatever its age, with that directory. Of several scan directories that know the sample,
/// the one holding `folder` wins, else the first in path order. `None` before a scan of a
/// directory with the sample.
pub fn sample_reads_in_scan(sample_id: &str, folder: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let folder = folder
        .canonicalize()
        .unwrap_or_else(|_| folder.to_path_buf());
    let guard = SAMPLE_READS_INDEX.read().ok()?;
    let mut known: Vec<(&PathBuf, &Vec<PathBuf>)> = guard
        .iter()
        .filter_map(|(dir, samples)| Some((dir, samples.get(sample_id)?)))
        .collect();
    known.sort_by_key(|(dir, _)| *dir);
    let (dir, reads) = known
        .iter()
        .find(|(dir, _)| folder.starts_with(dir))
        .or_else(|| known.first())?;
    Some(((*dir).clone(), (*reads).clone()))
}

/// File name of the on-disk cache for AB1 files aligned on demand by the preview panel, kept
/// separate from the scan caches so they only ever hold files from their own scan directory.
const PREVIEW_CACHE_FILE_NAME: &str = "ab1_preview_cache.sqlite";

/// The preview disk cache, opened on first use. [`DiskCache::path`] tells whether a changed
/// `ab1_cache_path` setting requires reopening.
static PREVIEW_DISK_CACHE: LazyLock<Mutex<Option<DiskCache>>> = LazyLock::new(|| Mutex::new(None));

/// Default directory for the disk caches when no `ab1_cache_path` is configured: the local
/// user cache dir, so the SQLite files stay out of (possibly cloud-synced) data folders.
fn default_cache_dir() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("cosmic-files")
}

/// File extensions by which an `ab1_cache_path` setting names a cache file, not a directory.
const CACHE_FILE_EXTENSIONS: [&str; 4] = ["sqlite", "sqlite3", "db", "json"];

/// Output file for a configured path that names either a file, recognised by one of
/// `file_extensions`, or a directory (the output is `file_name` inside it). A path with any
/// other or no extension is a directory even while it doesn't exist yet, so that writing the
/// output creates it (see [`create_parent_dir`]) instead of a file of that name.
pub fn configured_output_file(setting: &str, file_name: &str, file_extensions: &[&str]) -> PathBuf {
    let p = PathBuf::from(setting);
    let names_file = p
        .extension()
        .is_some_and(|ext| file_extensions.iter().any(|e| ext.eq_ignore_ascii_case(e)));
    if names_file && !p.is_dir() {
        p
    } else {
        p.join(file_name)
    }
}

/// Creates `dir` and its missing parents. The error names the directory.
pub fn create_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("cannot create directory {}: {e}", dir.display()),
        )
    })
}

/// Creates the missing directories above the output file `path`.
pub fn create_parent_dir(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => create_dir(parent),
        _ => Ok(()),
    }
}

/// Writes `bytes` to `path` by way of a temporary file next to it that is then renamed over
/// `path`, so readers never see a half-written report and a failed write (disk full, or `path`
/// held open by a viewer that locks it on Windows) leaves the previous file intact. Creates
/// missing parent directories. The error names `path`.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    create_parent_dir(path)?;
    let Some(file_name) = path.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a file path: {}", path.display()),
        ));
    };
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);

    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
        .map_err(|e| std::io::Error::new(e.kind(), format!("cannot write {}: {e}", path.display())))
}

/// Removes `path`; a missing file is not an error.
pub fn remove_file_if_exists(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Location of a scan's disk cache for the `ab1_cache_path` setting, which may name a
/// directory (the cache is `file_name` inside it) or a cache file ([`configured_output_file`]).
/// A legacy `.json` cache file name maps to the same name with `.sqlite`. Empty →
/// [`default_cache_dir`]. [`DiskCache::open`] creates missing directories.
pub fn scan_cache_file(ab1_cache_path: &str, file_name: &str) -> PathBuf {
    if ab1_cache_path.is_empty() {
        return default_cache_dir().join(file_name);
    }
    let p = configured_output_file(ab1_cache_path, file_name, &CACHE_FILE_EXTENSIONS);
    if p.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        p.with_extension("sqlite")
    } else {
        p
    }
}

/// Cache file name of the first and second scan directory (`ab1_scan_path`/`ab1_scan_path_2`).
pub const SCAN_CACHE_FILE_NAME: &str = "ab1_scan_cache.sqlite";
pub const SCAN_CACHE_FILE_NAME_2: &str = "ab1_scan_cache_2.sqlite";

/// Disk caches of the configured scan directories (those with a non-empty scan path), given as
/// `(scan path, cache path)` of the first (`ab1_scan_path`) and second (`ab1_scan_path_2`) one.
#[must_use]
pub fn scan_cache_files(dirs: [(&str, &str); 2]) -> Vec<PathBuf> {
    let [first, second] = dirs;
    [
        (first, SCAN_CACHE_FILE_NAME),
        (second, SCAN_CACHE_FILE_NAME_2),
    ]
    .into_iter()
    .filter(|((scan_path, _), _)| !scan_path.is_empty())
    .map(|((_, cache_path), file_name)| scan_cache_file(cache_path, file_name))
    .collect()
}

/// Size and mtime (whole seconds; 0 if unknown) of a file, the disk cache's staleness key.
fn file_stamp(meta: Option<&std::fs::Metadata>) -> (u64, u64) {
    let mtime_secs = meta
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    (mtime_secs, meta.map_or(0, std::fs::Metadata::len))
}

/// Looks up the 16S seq_id_hits previously computed by a background [`scan_ab1_directory`] run
/// for `sample_id`, regardless of which directory the 16S AB1 file lives in.
pub fn sixteen_s_hits_for_sample(sample_id: &str) -> Option<Vec<SeqIdHit>> {
    SIXTEEN_S_HITS_CACHE.read().ok()?.get(sample_id).cloned()
}

/// Per-sample susceptibility result produced by the batch AB1 directory scan.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SampleSusceptibilityRecord {
    pub sample_id: String,
    /// Gene inferred from the filename by [`parse_ab1_filename`], or `None` if unrecognized.
    pub gene: Option<String>,
    pub file_name: String,
    pub file_path: PathBuf,
    #[serde(with = "super::serde_helpers::option_systemtime_secs")]
    pub file_created: Option<SystemTime>,
    /// Per-gene susceptibility evidence, populated from the best (first) alignment hit.
    pub susceptibility_calls: SusceptibilityCalls,
    /// Species call from the NCBI references ([`RefSource::Ncbi`]).
    pub species: Option<String>,
    /// Alignment identity (%) of the best NCBI hit.
    pub identity: Option<f32>,
    /// Species call from the GTDB amplicon references ([`RefSource::Gtdb`]).
    #[serde(default)]
    pub species_gtdb: Option<String>,
    /// Alignment identity (%) of the best GTDB hit.
    #[serde(default)]
    pub identity_gtdb: Option<f32>,
    /// Combined susceptibility verdict across all genes, from [`susceptibility_from_hits`]:
    /// erm41 (a *massiliense* top hit is susceptible) → rrl → rrs → rrs3end → rrs_mtb →
    /// rrl_mtb → pncA → rpoB, first `Some` wins.
    pub is_susceptible: Option<bool>,
    /// Top alignment hits, alignments included, stored in the disk cache so the preview panel
    /// can be populated from it without re-running alignment.
    #[serde(default)]
    pub seq_id_hits: Vec<SeqIdHit>,
    /// [`ANALYSIS_VERSION`] the record was produced with; 0 for records cached before
    /// versioning, which are therefore re-analysed.
    #[serde(default)]
    pub analysis_version: u32,
    /// Aligned IUPAC-aware ([`crate::set_iupac_alignment`]); a record of the other mode is
    /// re-analysed.
    #[serde(default)]
    pub iupac_alignment: bool,
    /// Why the read is too poor to report ([`poor_read_reason`]); such a record has no species,
    /// identities, calls or verdict, but keeps its hits for the preview.
    #[serde(default)]
    pub poor_read: Option<PoorRead>,
    /// Second peaks across the trace ([`mixed_trace`]): a possible mixed culture or a noisy read.
    /// A warning only, the calls stand. `None` for a poor read.
    #[serde(default)]
    pub mixed_trace: Option<MixedTrace>,
    /// A read of an *M. tuberculosis* complex resistance assay whose best match isn't the
    /// complex ([`not_mtbc`]): a possible contamination. A warning only. `None` for a poor read.
    #[serde(default)]
    pub not_mtbc: Option<NotMtbc>,
    /// The graded catalogue sites of its own PCR product that the read ended in front of
    /// ([`cut_catalogue_sites`]): why the gene has no verdict, and what a repeat would
    /// recover. Empty for every read whose gene was judged, and for a poor read.
    #[serde(default)]
    pub cut_sites: Vec<String>,
}

/// Fewest bases after quality trimming for a read to be reported (the preview's limit too).
pub const MIN_REPORT_READ_LEN: usize = 100;

/// Lowest mean Phred quality of the trimmed read for it to be reported.
const MIN_REPORT_MEAN_QUALITY: f32 = 20.0;

/// Why a read is too poor for the reports, or `None` for a usable one: no basecalls, no
/// region clearing Phred 20 ([`trim_to_min_quality`]), fewer than [`MIN_REPORT_READ_LEN`] bases
/// after that trimming, or a mean quality of the trimmed read below
/// [`MIN_REPORT_MEAN_QUALITY`]. Without quality scores only the length counts. Poor reads can
/// still score high identities (`N` matches `N`).
pub fn poor_read_reason(seq: Option<&[u8]>, qual: Option<&[u8]>) -> Option<PoorRead> {
    let Some(seq) = seq else {
        return Some(PoorRead::NoBasecalls);
    };
    let (trimmed, mean) = match qual {
        Some(qual) => {
            let Some(trimmed) = trim_to_min_quality(seq, qual, 20) else {
                return Some(PoorRead::NoQ20);
            };
            let start = trimmed.as_ptr() as usize - seq.as_ptr() as usize;
            let sum: u32 = qual[start..start + trimmed.len()]
                .iter()
                .map(|&q| u32::from(q))
                .sum();
            (trimmed, Some(sum as f32 / trimmed.len() as f32))
        }
        None => (seq, None),
    };
    if trimmed.len() < MIN_REPORT_READ_LEN {
        return Some(PoorRead::TooShort { len: trimmed.len() });
    }
    mean.filter(|&q| q < MIN_REPORT_MEAN_QUALITY)
        .map(|mean| PoorRead::LowQuality { mean })
}

/// Why a read is too poor to report ([`poor_read_reason`]). Stored in the disk cache; the text
/// is made when shown ([`Self::text`]), so it follows the app language.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum PoorRead {
    /// The file has no basecalls.
    NoBasecalls,
    /// No window of the read reaches Phred 20.
    NoQ20,
    /// Fewer than [`MIN_REPORT_READ_LEN`] bases after quality trimming.
    TooShort { len: usize },
    /// Mean quality of the trimmed read below [`MIN_REPORT_MEAN_QUALITY`].
    LowQuality { mean: f32 },
}

impl PoorRead {
    /// The reason in `lang`, e.g. "mean quality 19.5 (minimum 20)".
    #[must_use]
    pub fn text(self, lang: Lang) -> String {
        match self {
            Self::NoBasecalls => fl_in!(lang, "call-poor-no-basecalls"),
            Self::NoQ20 => fl_in!(lang, "call-poor-no-q20"),
            Self::TooShort { len } => fl_in!(
                lang,
                "call-poor-too-short",
                length = len.to_string(),
                minimum = MIN_REPORT_READ_LEN.to_string()
            ),
            Self::LowQuality { mean } => fl_in!(
                lang,
                "call-poor-low-quality",
                quality = format!("{mean:.1}"),
                minimum = format!("{MIN_REPORT_MEAN_QUALITY:.0}")
            ),
        }
    }
}

/// The English reason, as the CSV report writes it.
impl std::fmt::Display for PoorRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text(Lang::english()))
    }
}

/// Version of the per-file analysis stored in disk-cached records. Bump it whenever the calls
/// a record carries change (new gene calls, catalogue logic), so cached records are redone.
/// 1: rpoB rifampicin (RRDR) calls.
/// 2: NCBI and GTDB references kept apart (hit `source`, per-source species/identity).
/// 3: slimmed records (pncA calls only on the top hit, catalogue alts not stored).
/// 4: 16S species calls named by species group (cosmic-seq `species_groups.tsv`).
/// 5: species group lookup ignores genus synonyms (Mycobacteroides, `[Mycobacterium]`, ...).
/// 6: chelonae-abscessus complex = NCBI genus Mycobacteroides (adds fukienense, runyonii).
/// 7: rrl 2058/2059 non-ACGT base is undetermined (was resistant); rrs3end in the combined
///    verdict.
/// 8: species groups list NCBI subspecies under their former species names (M. chimaera,
///    M. yongonense → MAC).
/// 9: NCBI rpoB pool includes complete-cds type strains (SLEN cap 3000 → 4500), e.g. the
///    M. bolletii and M. massiliense type strains.
/// 10: GTDB amplicon references add M. abscessus subsp. bolletii and massiliense genomes
///     (cosmic-seq 64ba579).
/// 11: rpoB species call is the top hit's description (no complex labels, no tie joining).
/// 12: cached hits are limited to identity ≥ 98 % and 10 per source (was 5 in scan records).
/// 13: chelonae-abscessus group label is "M.chelonae/abscessus" (cosmic-seq `species_groups.tsv`).
/// 14: GTDB rrs pool adds the 5′ 16S amplicons (Mbak283f/259r, Mbak283f/264r) for Mbak14 reads.
/// 15: Mtb rrs reads (#289/#261) are their own gene with WHO-catalogue calls; their amplicons
///     left the 5′ rrs pool.
/// 16: Mtb rrs calls have their own fields (`rrs_mtb`), no longer the rrs3end ones.
/// 17: Mtb 23S reads (SP1 / SP2) are their own gene with linezolid calls, no macrolide calls.
/// 18: GTDB hsp65 pool adds the TB-11 / TB-12w amplicons.
/// 19: rrl/rrs catalogue SNPs also found when the top NCBI hit names the species differently
///     (Mycobacteroides abscessus, M. massiliense, M. bolletii).
/// 20: pncA indels are called; a frameshift no longer reads as susceptible.
/// 21: a 16S tie containing a species group is named by the group(s) only.
/// 22: pncA indels listed in the WHO catalogue give its verdict.
/// 23: pncA changes at unlisted positions (including premature stops) give no verdict instead of
///     susceptible.
/// 24: GTDB M. europaeum_A (GCF_003284975.1) no longer gives a 16S call the simiae complex.
/// 25: placeholder species (GTDB `sp<digits>`, NCBI `sp.`) are left out of the references.
/// 26: erm(41) GTDB species/identity mirror the `REF_ERM41_*` call ([`gtdb_hits_for`]).
/// 27: rpoB species call names *M. abscessus* subspecies like erm(41) (`DESC_*`).
/// 28: genus Corynebacterium is a species group: its 16S calls read "Corynebacterium".
/// 29: chelonae-abscessus group label is "M. chelonae/abscessus complex".
/// 30: genus Nocardia is a species group: its 16S calls read "Nocardia".
/// 31: NCBI subgenus Mycolicibacterium (1866885) is a species group: 16S calls read
///     "M. fortuitum complex".
/// 32: NCBI hsp65 pool (type material + ntm-db groEL2).
/// 33: one identity threshold (96 %) for reporting and caching (was 80 % / 98 %).
/// 43: `reverse_complement` keeps IUPAC codes, so reverse-strand mixed basecalls are called.
/// 44: a 16S 3'-end read is named *M. marinum* / *M. ulcerans* from position 1248, supported by
///     the sample's 16S read (or a hit above 99 %), else "not diagnostic (top: …)" instead of
///     an empty species.
/// 45: a 16S tie across several species groups reads "Mycobacterium sp.".
/// 46: mixed-read warnings: rrl second peaks at 2058/2059 are read from the trace, and mixed
///     bases at rrl 2058/2059 and erm(41) position 28 have their own position calls.
/// 47: pncA reads have a GTDB species call (*M. tuberculosis* complex pncA-Ber amplicons).
/// 48: Mtb rrs reads are named by their species group like 16S reads, from all tied hits.
/// 49: rrl and Mtb rrl reads are named like that too.
/// 50: poor reads (short or low quality) get no species, calls or verdict.
/// 51: a best hit below 96 % names no species ([`NO_SPECIES_MATCH`]); NCBI rpoB pool adds the
///     *Tsukamurella* type strains.
/// 52: hits outside Mycobacteriaceae are named "Genus sp." for every gene; tied genera are all
///     listed.
/// 53: 16S ties beyond the top 10 and the hits behind the SNP and 3'-end calls are kept;
///     rrl / Mtb rrs species coverage is measured against the longest span.
/// 56: 16S reads whose top hits are all *M. intracellulare* (taxid 1767) are named
///     "Mycobacterium intracellulare", by subspecies (chimaera / intracellulare) when 16S
///     position 403 agrees with the hits (`m_intracellulare_call`).
/// 57: the MAC label only for exact ties between different MAC species; a single best MAC
///     species is named (`mycobacterial_call`).
/// 58: the M. fortuitum complex label likewise only for exact ties between different species.
/// 59: *M. porcinum* type-strain rpoB (DSM 44242) added to the NCBI rpoB references.
/// 60: species calls count only hits spanning at least 100 reference bases
///     ([`MIN_SPECIES_SPAN`]); the record's identity is that of the hit the call is named from.
/// 61: cosmic-seq 16S references (Mbak283f/264r, Mbak283f/259r, IMMF/IMMR2) gain the homology
///     fallback records (`method=homology`) of genomes without an in-silico primer product.
/// 62: `myco_rpob.fasta` re-downloaded complete (a truncated bulk download had dropped NCBI
///     rpoB type-strain records, among them the *M. abscessus* subspecies type strains).
/// 63: `myco_erm41/hsp65/rrl/rrs.fasta` re-downloaded (current NCBI type material); the
///     M. kansasii-complex full-length hsp65/rrl/rrs now come from `sequences.toml` appends.
/// 64: `catalogue_species` maps the former species names of *M. intracellulare* and *M. avium*
///     subspecies (e.g. "Mycobacterium chimaera") to their species, so such top hits get the
///     species' rrl/rrs catalogue calls.
/// 65: a GTDB 16S *M. intracellulare* hit with C403 gives the MAC label instead of subsp.
///     *intracellulare*: GTDB's reference is also the *M. paraintracellulare* 16S.
/// 66: 16S *M. intracellulare* reads without a subspecies call from position 403 (mixed, `N`
///     or missing base, a base that disagrees with the hits, subsp. *yongonense*) get the MAC
///     label instead of "Mycobacterium intracellulare".
/// 67: `myco_rrs.fasta` gains the *Nocardia canadensis* WB46 16S (NCBI has no separate 16S
///     record of it) and the full-length *N. asteroides* NBRC 15531 16S, both `sequences.toml`
///     genome regions of the type strains.
/// 68: the coverage rule of rrs Mtb, rrl and Mtb rrl ([`MIN_SPECIES_SPAN_SHARE`]) also applies
///     to 16S, 16S 3' end, pncA and erm(41) species calls and identities ([`species_hits`]),
///     with 80 % of the longest span instead of 95 %.
/// 69: the cached hits keep the hits the calls rest on below 96 % (`retain_cacheable`), so the
///     preview recomputes the record's calls (rrl/rrs/3'-end SNP hit, the first pncA hit).
/// 70: `NNNNNN-YY` lab numbers with `YY` ≥ 90 are in the 1900s (`900002-98` → `1998900002`, was
///     `2098900002`).
/// 71: `NNNNNN-YY` lab numbers only in names with a run suffix and with `YY` a year up to the
///     run (`900003-65kDa_2008-…` was `2065900003` with no gene, now the stem and hsp65).
/// 72: `NNNNNN-…` lab numbers take the year of the run date, never the digits after the dash
///     (`900003-65kDa_2008-…` → `2008900003`, hsp65; `900009-05…_2011-…` → `2011900009`).
/// 73: six-digit lab numbers before a run suffix need no dash (`900005k_2008-…` →
///     `2008900005`, `900007_12w_hsp65_2010-…` → `2010900007`), only in runs up to 2012.
/// 74: NCBI rpoB *M. abscessus* / *M. chelonae* references are only the four type strains of
///     `rpob::ABSCESSUS_CHELONAE_RPOB_PANEL` (drops the partials, e.g. AB548600, JCM 15300
///     labelled bolletii).
/// 76: the poor-read reason is stored as data ([`PoorRead`]), no longer as English text.
/// 77: the *M. tuberculosis* complex is no longer differentiated by pncA in the sample summary
///     (GenoType MTBC does it, handbook 32.43502), and the rpoB/hsp65 species call prefers a
///     clearly longer reference of practically the same identity ([`prefer_long_reference`]).
/// 78: a tied 16S species in no species group counts as a taxon of its own, so a tie between a
///     group and an ungrouped species reads "Mycobacterium sp." instead of naming the group
///     ([`mycobacterial_call`]).
/// 79: *M. tuberculosis* complex rrs reads (#289/#261) name no species ([`NO_SPECIES_ASSAY`],
///     [`identifying_assay`]), and a 16S species call needs an alignment of 400 bases
///     ([`MIN_SPECIES_SPAN_16S`]), not 100.
/// 80: reads with second peaks across the trace carry a [`MixedTrace`] warning
///     ([`mixed_trace`]).
/// 81: no *M. tuberculosis* complex resistance assay identifies
///     ([`Ab1Gene::is_mtbc_resistance_assay`]: rpoB RRDR, 5' and Xpert, rrs Mtb, 23S Mtb, pncA, inhA,
///     katG, Rv0678, atpE);
///     instead their reads warn when they don't look like the complex ([`NotMtbc`]).
/// 82: 5'-part 16S alignments are end-trimmed by `TrimRule::STRICT_16S` (removed in 95), and a 16S
///     culture read needs an alignment of [`MIN_SPECIES_SPAN_16S_CULTURE`] bases.
/// 83: inhA (with the fabG1 promoter) and katG reads are analysed, with WHO-catalogue calls of
///     their own ([`crate::inha`], [`crate::katg`]); resistant or undetermined only.
/// 84: the same for Rv0678 / mmpR5 and atpE ([`crate::rv0678`], [`crate::atpe`]).
/// 85: a 5'-part 16S read whose best hit is below [`MIN_SPECIES_IDENTITY_16S`] (99 %) names the
///     genus only ([`genus_call`]), and hits within half a mismatch of the best are tied
///     ([`TIE_MISMATCHES`]), not only those of exactly the best identity.
/// 86: ethA and ddn / Rv3547 reads are analysed ([`crate::etha`], [`crate::ddn`]), and every
///     WHO-catalogue coding gene calls the catalogue's loss-of-function classes
///     ([`crate::catalogue_cds::LofKind`]): an unlisted frameshift, premature stop or lost start
///     codon now carries the grade the catalogue gives that class.
/// 87: a single-base indel carries the frameshift grade only where the chromatogram supports it
///     ([`crate::indel_trace`], [`check_gap_traces`]). Cached records of version 86 hold such
///     calls unchecked, so they would keep a grade the trace speaks against.
/// 88: the same check now also covers a single-base indel that matches a catalogue indel row, which
///     then carries neither its row's grade nor the frameshift class's. Version 87 left those
///     unchecked. A gap in a run of one base is judged over the whole run, an insertion also by
///     the quality of the calls beside it, and pncA reads cut at a primer at the right peaks.
/// 90: embB reads are analysed ([`crate::embb`]), with WHO-catalogue ethambutol calls of their own;
///     resistant or undetermined only.
/// 91: gyrA reads are analysed ([`crate::gyra`]), with WHO-catalogue fluoroquinolone calls of
///     their own; resistant or undetermined only.
/// 92: rpsL reads are analysed ([`crate::rpsl`]), with WHO-catalogue streptomycin calls of their
///     own; resistant or undetermined only.
/// 93: tlyA reads are analysed ([`crate::tlya`]), with WHO-catalogue capreomycin calls of their
///     own; resistant or undetermined only.
/// 94: a read's ends are trimmed by Mott's trailing sum over its own quality instead of a 15-base
///     window mean ([`crate::trim_to_min_quality`]), so the usable extent is shorter and a handful
///     of unusable end bases no longer survive among good ones.
/// 95: nothing trims an alignment's ends by their agreement with the reference any more
///     (`trim_alignment_ends`, `trim_alignment_ends_with` and `TrimRule` are gone, version 82's
///     strict 16S rule with them). A hit's identity is computed over every column it aligns, so
///     the boundary no longer depends on which reference the read is compared to, and the
///     catalogue sites a read can be called at no longer shrink where a reference disagrees.
/// 96: a read that ends in front of a graded catalogue site of its own PCR product carries the
///     cut-site warning and names those sites ([`crate::catalogue_cds::cut_graded_sites`],
///     `CdsSusceptibilityCalls::cut_sites`), so a gene left unjudged is told apart from one read
///     as wild type; pncA records `sites_read` like the other ten catalogue genes.
/// 97: the pncA pool keeps the whole GTDB pncA-Ber amplicon file instead of its one complex
///     entry, so the contamination check ([`not_mtbc`]) names the organism an off-target read
///     matches rather than falling back to the complex. The calls are unchanged — they come
///     from the NCBI hits — but the stored hits are not.
/// 98: a pncA read is judged on the catalogue's graded sites instead of all 191 listed ones
///     ([`crate::pnca::is_susceptible_pnca`]), so a read short of only sites whose alleles can
///     never make it resistant keeps its susceptible verdict; the sites it missed are named
///     (`PncaSusceptibilityCalls::ungraded_sites_missed`).
/// 99: a pncA call is a difference, as every other catalogue gene's: the calls no longer hold
///     the sites read as wild type or not reached, so a record of 98 would read as one with no
///     site covered. The verdict, `sites_read` and the ungraded sites missed are folded from the
///     site readings ([`crate::catalogue_cds::site_readings`]) and the last is stored.
///
/// Changes to the embedded reference data (FASTAs, ntm-db `variants.csv`, the WHO catalogue)
/// don't need a bump: [`REF_FINGERPRINT`] covers them. Bump for changes to the calls' code.
pub(crate) const ANALYSIS_VERSION: u32 = 99;

/// Hash of the reference data the analysis embeds, computed by `build.rs`
/// (`reference_fingerprint`). Part of the disk-cache key next to [`ANALYSIS_VERSION`], so a
/// refetched or edited reference file re-analyses every cached AB1 file.
pub(crate) const REF_FINGERPRINT: &str = env!("REF_FINGERPRINT");

/// The disk-cache key's reference part: [`REF_FINGERPRINT`], with `+iupac` when
/// [`crate::set_iupac_alignment`] is on, so rows of the other alignment mode miss and are redone.
pub(crate) fn analysis_fingerprint() -> String {
    if crate::iupac_alignment() {
        format!("{REF_FINGERPRINT}+iupac")
    } else {
        REF_FINGERPRINT.to_owned()
    }
}

/// How many columns of a hit's alignment differ, over how many reference bases.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlignmentCounts {
    /// Columns without the same base on both sides: mismatches, and every inserted or deleted
    /// base. An ambiguity code opposite another base counts as one, also with IUPAC-aware
    /// alignment, whose identity counts it in part.
    pub differences: usize,
    /// Reference bases covered ([`SeqIdHit::ref_span`]), what the identity is measured on.
    pub aligned_bp: usize,
}

impl AlignmentCounts {
    fn of(hit: &SeqIdHit) -> Self {
        Self {
            // Over the columns `aligned_bp` counts, so the pair reads as the fraction the
            // reports print it as (`99.8 % (1/641)`). A column the reference has no base in is
            // an insertion in the read: it is left out of `ref_span`, out of `identity`, and so
            // out of this count too. A deletion (a gap against a reference base) still counts.
            //
            // The column *set* matches `identity`; the scoring does not. This counts a column as
            // a difference unless it matches outright, while with the `iupac_alignment` setting
            // on `identity` scores a partly agreeing column (read `R` against reference `A`) as
            // half a match. A mixed basecall is therefore a whole difference here and half a
            // match there. `SeqIdHit` does not carry the alignment's `iupac` flag, so this
            // cannot be reconciled without widening the stored record.
            differences: hit
                .aligned_query
                .iter()
                .zip(&hit.aligned_ref)
                .filter(|&(_, &r)| r != b'-')
                .filter(|&(&q, &r)| crate::column_match(q, r, false) == 0.0)
                .count(),
            aligned_bp: hit.ref_span(),
        }
    }
}

impl SampleSusceptibilityRecord {
    /// Highest identity over both reference sources; the report filters on this, so targets
    /// with only GTDB references (Mtb rpoB regions) are still reported.
    #[must_use]
    pub fn best_identity(&self) -> Option<f32> {
        match (self.identity, self.identity_gtdb) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    /// `true` if the PDF and CSV reports list the record (before their age limit): a known gene,
    /// and a poor read, so that a failed run shows, a read that doesn't look like the
    /// *M. tuberculosis* complex its assay is for ([`NotMtbc`]), so that the warning shows, or an
    /// identity of at least [`MIN_SEQ_ID_IDENTITY`].
    #[must_use]
    pub fn is_listed(&self) -> bool {
        self.gene.is_some()
            && (self.poor_read.is_some()
                || self.not_mtbc.is_some()
                || self
                    .best_identity()
                    .is_some_and(|i| i >= MIN_SEQ_ID_IDENTITY))
    }

    /// Differences and aligned length of the alignment behind the identity of `source`
    /// (`identity` or `identity_gtdb`), from the stored hits. `None` when that hit isn't stored:
    /// without an identity (a poor read) and generally below [`MIN_SEQ_ID_IDENTITY`].
    #[must_use]
    pub fn alignment_counts(&self, source: RefSource) -> Option<AlignmentCounts> {
        let label = self.gene.as_deref()?;
        let gene = Ab1Gene::ALL.into_iter().find(|g| g.label() == label);
        let (identity, hits) = match source {
            RefSource::Ncbi => (self.identity?, hits_from(&self.seq_id_hits, source)),
            RefSource::Gtdb => (self.identity_gtdb?, gtdb_hits_for(gene, &self.seq_id_hits)),
        };
        let minimum = min_species_span_of(gene, &self.file_name);
        // With the record's own hit cut, another one would come first: its counts would not
        // belong to the identity shown.
        species_identity_hit(gene, minimum, &hits)
            .filter(|hit| (hit.identity - identity).abs() < 0.001)
            .map(AlignmentCounts::of)
            .filter(|counts| counts.aligned_bp > 0)
    }

    /// The warnings the reports show: why a poor read has no results, else the warning of a read
    /// that doesn't look like the *M. tuberculosis* complex ([`NotMtbc`]), the mixed-trace
    /// warning ([`MixedTrace`]) and the mixed-read warnings of its calls.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        self.warnings_in(Lang::english())
    }

    /// [`Self::warnings`] in `lang`.
    #[must_use]
    pub fn warnings_in(&self, lang: Lang) -> Vec<String> {
        match self.poor_read {
            Some(reason) => vec![fl_in!(
                lang,
                "call-poor-read-warning",
                reason = reason.text(lang)
            )],
            None => self
                .not_mtbc
                .as_ref()
                .map(|n| n.warning_in(lang))
                .into_iter()
                .chain(self.mixed_trace.map(|m| m.warning_in(lang)))
                .chain(crate::catalogue_cds::cut_sites_warning_in(
                    &self.cut_sites,
                    lang,
                ))
                .chain(self.susceptibility_calls.warnings_in(lang))
                .collect(),
        }
    }

    /// The listed catalogue sites a **susceptible** verdict passed over: the ones the read never
    /// reached whose alleles no grade could have made it resistant by
    /// ([`crate::pnca::PncaSusceptibilityCalls::ungraded_sites_missed`]). Empty for every other
    /// read.
    ///
    /// The sibling of [`Self::cut_sites`]: both answer "which catalogue sites did this read not
    /// reach", split by whether reading one could have changed the verdict. The conditions are
    /// the mirror of each other — `cut_sites` fires where the gene has **no** verdict, since a
    /// judged gene has nothing left for a longer read to decide, this one only where the gene
    /// *is* judged susceptible, since that is the verdict that passed a site over. A read with
    /// neither is one that reached every site it is judged on.
    ///
    /// pncA is the only gene that can fill it, and unlike [`cut_catalogue_sites`] this needs no
    /// `gene` to be sure of that: [`crate::pnca::pnca_susceptibility_calls`] reads the sites only
    /// on a hit against one of pncA's own references, so a read of any other target (16S,
    /// rpoB, erm(41) or one of the ten other catalogue genes) has no pncA site to pass over in
    /// the first place. (That the ten
    /// others are resistant-or-undetermined, and so have no susceptible verdict either, is a
    /// second reason, not the one this rests on.)
    ///
    /// Stored in the record (`PncaSusceptibilityCalls::ungraded_sites_missed`, since
    /// `ANALYSIS_VERSION` 99), folded from the site readings when the record is made, since
    /// the calls hold differences only (`tickets/mtbc-assays/15`). The grades it rests on come
    /// from the catalogue, which is part of [`REF_FINGERPRINT`], so a `just tbdb-pin` drops the cache rather than leaving
    /// a verdict resting on grades it never saw.
    #[must_use]
    pub fn ungraded_cut_sites(&self) -> Vec<String> {
        // `record_from_hits` already empties a poor read's calls, so this only restates that
        // invariant where the cell is read: a record that carries both must not report sites.
        if self.poor_read.is_some() {
            return Vec::new();
        }
        self.susceptibility_calls
            .pnca
            .ungraded_sites_missed_under_verdict()
    }

    /// The note naming [`Self::ungraded_cut_sites`] for the PDF report, in `lang`; `None` when
    /// the verdict passed no site over. The counterpart of
    /// [`crate::catalogue_cds::cut_sites_note_in`], for the verdict that was given rather than
    /// the one that was withheld.
    #[must_use]
    pub fn ungraded_cut_sites_note_in(&self, lang: Lang) -> Option<String> {
        let sites = self.ungraded_cut_sites();
        (!sites.is_empty()).then(|| {
            fl_in!(
                lang,
                "call-ungraded-cut-sites-note",
                sites = sites.join(", ")
            )
        })
    }
}

/// Species call of a source whose best hit is below [`MIN_SEQ_ID_IDENTITY`]: the closest
/// reference is too far from the read to name it. ASCII, for the PDF's built-in font.
pub const NO_SPECIES_MATCH: &str = "no match >= 96%";

/// Fewest reference bases ([`SeqIdHit::ref_span`]) a hit's alignment must cover to count for a
/// species call, for every gene but 16S ([`MIN_SPECIES_SPAN_16S`]). Identity is matches /
/// reference span, so a hit covering only a short stretch of the read can reach 100 % and
/// outrank the full-length matches. Equal to the shortest reportable read
/// (`MIN_REPORT_READ_LEN`) and below the shortest amplicon reference (Xpert, 146 bp).
pub(crate) const MIN_SPECIES_SPAN: usize = 100;

/// Fewest reference bases a 16S hit's alignment must cover to count for a species call
/// ([`min_species_span`]). The 5'-part 16S assay (Mbak283f/Mbak264r, handbook 32.43304,
/// sequenced with Mbak14) is read out over 400 bases and more; of the reads of the laboratory
/// comparison (`just lab-id-test`) only 9 of 2,323 fell below this, where 500 bp would
/// have silenced a sixth of them. A floor under the routine read, not a diagnostic threshold:
/// a shorter 16S read names no species rather than the wrong one.
///
/// Moving it is governed by `docs/adr/0002-withheld-identification-beats-a-wrong-one.md`: a
/// withheld call beats a wrong one, but a floor earns its cost only where it is shown to prevent
/// wrong calls at the height it sits.
pub(crate) const MIN_SPECIES_SPAN_16S: usize = 400;

/// Identity (percent) the best hit of a 5'-part 16S read needs for a species or complex call;
/// below it, down to [`MIN_SEQ_ID_IDENTITY`], the read names the genus only ([`genus_call`]).
/// The usual 16S convention (99 % for a species). In the laboratory comparison
/// (`just lab-id-test`) the reads below it were mostly reads whose first ~200 bases, the
/// hypervariable stretch that separates the species, are of poor quality, and that tie
/// several unrelated species there.
pub const MIN_SPECIES_IDENTITY_16S: f32 = 99.0;

/// Fewest reference bases a 16S hit of a **culture** read (`LC…`, [`Ab1Origin::Culture`]) must
/// cover ([`min_species_span_for`]). Culture reads of the 1026 bp Mbak283f/Mbak264r product run
/// far past this: of the 2,022 culture 16S reads of the laboratory comparison only 48 had a
/// best NCBI alignment under 600 bp (33 under 500). A call resting on less leaves out much of
/// the read that separates species, so such a read names none. Direct-detection reads (`MTB…`)
/// are of the 566 bp IMM F/IMM R2 product, almost all 450-500 bp aligned, and keep
/// [`MIN_SPECIES_SPAN_16S`], as do untagged reads, whose product is unknown.
pub(crate) const MIN_SPECIES_SPAN_16S_CULTURE: usize = 600;

/// Fewest reference bases a hit of a `gene` read must span to count for its species call:
/// [`MIN_SPECIES_SPAN_16S`] for the 5'-part 16S, [`MIN_SPECIES_SPAN`] for every other gene.
/// The 16S 3'-end and Mtb rrs assays read out much shorter products and are judged by their own
/// rules ([`species_from_16s3end`], [`identifying_assay`]).
pub(crate) fn min_species_span(gene: Option<Ab1Gene>) -> usize {
    match gene {
        Some(Ab1Gene::Rrs16S) => MIN_SPECIES_SPAN_16S,
        _ => MIN_SPECIES_SPAN,
    }
}

/// [`min_species_span`] for a read of `origin`: [`MIN_SPECIES_SPAN_16S_CULTURE`] for a 16S
/// culture read.
pub fn min_species_span_for(gene: Option<Ab1Gene>, origin: Ab1Origin) -> usize {
    match (gene, origin) {
        (Some(Ab1Gene::Rrs16S), Ab1Origin::Culture) => MIN_SPECIES_SPAN_16S_CULTURE,
        _ => min_species_span(gene),
    }
}

/// [`min_species_span_for`] the read named `file_name` ([`ab1_origin`]).
pub fn min_species_span_of(gene: Option<Ab1Gene>, file_name: &str) -> usize {
    min_species_span_for(gene, ab1_origin(file_name).0)
}

/// Start of the species call of a source with hits, none of them spanning
/// [`min_species_span`]; the call itself is [`no_species_span`]. ASCII, for the PDF's built-in
/// font.
pub(crate) const NO_SPECIES_SPAN_PREFIX: &str = "no alignment >= ";

/// Species call of a source with hits, none of them spanning `minimum` reference bases.
pub(crate) fn no_species_span(minimum: usize) -> String {
    format!("{NO_SPECIES_SPAN_PREFIX}{minimum} bp")
}

/// Species call of a read whose assay doesn't identify ([`identifying_assay`]). ASCII, for the
/// PDF's built-in font.
pub const NO_SPECIES_ASSAY: &str = "not used for identification";

/// A species call as the preview and the PDFs show it in `lang`: the markers
/// [`NO_SPECIES_MATCH`], [`no_species_span`] and [`NO_SPECIES_ASSAY`] translated, species names
/// as they are. The records and the CSV keep the English markers.
pub fn species_label(species: &str, lang: Lang) -> String {
    if let Some(minimum) = species
        .strip_prefix(NO_SPECIES_SPAN_PREFIX)
        .and_then(|rest| rest.strip_suffix(" bp"))
    {
        return fl_in!(lang, "call-no-species-span", minimum = minimum.to_string());
    }
    match species {
        NO_SPECIES_MATCH => fl_in!(
            lang,
            "call-no-species-match",
            minimum = format!("{MIN_SEQ_ID_IDENTITY:.0}")
        ),
        NO_SPECIES_ASSAY => fl_in!(lang, "call-no-species-assay"),
        _ => species.to_string(),
    }
}

/// The hits of one source that count for the species call of a `gene` read, in their existing
/// (identity) order: those spanning at least [`min_species_span`] reference bases, and for the
/// genes of [`needs_covering_hits`] only those that also cover the read ([`covering_hits`]).
/// For the other genes (rpoB, hsp65), [`prefer_long_reference`] puts a clearly longer reference
/// of practically the same identity first.
pub(crate) fn species_hits<'a>(gene: Option<Ab1Gene>, hits: &[&'a SeqIdHit]) -> Vec<&'a SeqIdHit> {
    species_hits_spanning(gene, min_species_span(gene), hits)
}

/// [`species_hits`] with `minimum` reference bases in place of [`min_species_span`].
pub(crate) fn species_hits_spanning<'a>(
    gene: Option<Ab1Gene>,
    minimum: usize,
    hits: &[&'a SeqIdHit],
) -> Vec<&'a SeqIdHit> {
    let long: Vec<&SeqIdHit> = hits
        .iter()
        .copied()
        .filter(|hit| hit.ref_span() >= minimum)
        .collect();
    if needs_covering_hits(gene) {
        covering_hits(&long)
    } else {
        prefer_long_reference(long)
    }
}

/// How much lower than the best identity a hit may be and still be named instead of it, when its
/// reference is the clearly longer one ([`prefer_long_reference`]). Below one mismatch in a short
/// read (0.5 % of 200 bp), so a species that really matches better is never demoted.
pub(crate) const LONG_REFERENCE_MARGIN: f32 = 0.5;

/// `hits` with the longest reference among those within [`LONG_REFERENCE_MARGIN`] of the best
/// identity moved to the front, if the leading hit covers less than [`MIN_SPECIES_SPAN_SHARE`]
/// of it.
///
/// Identity is matches per reference span, so a reference that stops inside the read is judged
/// on the part it covers: mismatches in the rest of the read don't count and the partial record
/// can outscore the full-length reference of the species the read really is. The genes of
/// [`needs_covering_hits`] drop such hits outright; rpoB and hsp65 keep them (many species have
/// only a partial record) and order them behind an equally good full-length reference instead.
/// Found in the comparison with the laboratory's identifications (`just lab-id-test`): an
/// *M. septicum* rpoB read was named *M. nivoides*, whose only NCBI record covers 481 of the
/// read's 710 bases, by 0.08 % over the *M. septicum* type-strain complete cds.
fn prefer_long_reference(mut hits: Vec<&SeqIdHit>) -> Vec<&SeqIdHit> {
    let Some(first) = hits.first().copied() else {
        return hits;
    };
    let longest = hits
        .iter()
        .copied()
        .filter(|hit| hit.identity >= first.identity - LONG_REFERENCE_MARGIN)
        .max_by_key(|hit| hit.ref_span());
    if let Some(longest) = longest
        && let Some(index) = hits.iter().position(|hit| std::ptr::eq(*hit, longest))
        && index > 0
        && (first.ref_span() as f32) < longest.ref_span() as f32 * MIN_SPECIES_SPAN_SHARE
    {
        let promoted = hits.remove(index);
        hits.insert(0, promoted);
    }
    hits
}

/// `true` for the genes whose species call counts only hits that cover the read
/// ([`covering_hits`]). Their reference pools are full length (NCBI 16S and 23S ≥ 1,200 bp,
/// pncA ≥ 500 bp, the three erm(41) references) or amplicons of the read's own primers, so a
/// hit that covers much less than the others is a truncated or off-target reference. Not
/// hsp65 and rpoB: many species have only partial NCBI records there (most hsp65 records are
/// the ~401 bp Telenti fragment, paper `telenti-1993-hsp65-pra`, shorter than a good
/// TB11/TB12 read), which the rule would drop in favour of a neighbouring species with a
/// full-length record.
fn needs_covering_hits(gene: Option<Ab1Gene>) -> bool {
    matches!(
        gene,
        Some(
            Ab1Gene::Erm41
                | Ab1Gene::Rrs16S
                | Ab1Gene::Rrs3End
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
                | Ab1Gene::TlyA
        )
    )
}

/// `true` for the genes whose assay identifies the organism; `false` for the resistance assays of
/// the *M. tuberculosis* complex ([`Ab1Gene::is_mtbc_resistance_assay`]: rpoB RRDR, 5' and Xpert
/// region, rrs #289/#261, 23S SP1 F / SP2 R mod, pncA, inhA, katG, Rv0678, atpE, ethA, ddn,
/// embB), whose reads
/// name no species
/// ([`NO_SPECIES_ASSAY`]). Those assays belong to the handbook's *Spezielle Untersuchungen*
/// (32.43600) and are run once the complex is known, from the LightCycler MTB probe (32.43522),
/// the MPT64 antigen test or GenoType MTBC (32.43502). The app sees none of these, so a read of
/// them can't stand for the identification; it only checks that the read looks like the complex
/// ([`not_mtbc`]). The rrs assay in addition sits in a stretch the complex shares with the
/// *M. kansasii* complex and others (`h37rv_amplicon_does_not_separate_species_groups`). The
/// 16S 3'-end assay (Bact-1098s/Bact-1525a, 32.43506) does identify: it is the handbook's own
/// identification protocol and the only read that separates *M. marinum* from *M. ulcerans*
/// (position 1248), which its calls are already restricted to ([`species_from_16s3end`]).
pub fn identifying_assay(gene: Option<Ab1Gene>) -> bool {
    !gene.is_some_and(Ab1Gene::is_mtbc_resistance_assay)
}

/// The best match of a read of an *M. tuberculosis* complex resistance assay
/// ([`Ab1Gene::is_mtbc_resistance_assay`]) that doesn't look like the complex: a possible
/// contamination of the culture or extract, or another organism sent in as the complex.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NotMtbc {
    /// The best hit, as species calls name it ([`display_description`]): the first one of the
    /// tie that isn't the complex, else the first one.
    pub best: String,
    /// Its identity (percent).
    pub identity: f32,
}

impl NotMtbc {
    /// The warning of the reports and the preview, in `lang`.
    #[must_use]
    pub fn warning_in(&self, lang: Lang) -> String {
        fl_in!(
            lang,
            "call-not-mtbc-warning",
            best = self.best.as_str(),
            identity = format!("{:.1}", self.identity),
            minimum = format!("{MIN_SEQ_ID_IDENTITY:.0}")
        )
    }
}

/// For a read of an *M. tuberculosis* complex resistance assay
/// ([`Ab1Gene::is_mtbc_resistance_assay`]): its best match over both reference sources when that
/// isn't the complex at [`MIN_SEQ_ID_IDENTITY`] or more, i.e. when no hit tied for the best is a
/// complex member ([`is_mtbc`]) or the best identity is lower. `None` for other genes, for a read
/// without hits and for one that looks like the complex. For the Mtb rpoB regions the GTDB
/// amplicons are the only references, so they are what this check names the other organism by.
#[must_use]
pub fn not_mtbc(gene: Option<Ab1Gene>, hits: &[SeqIdHit]) -> Option<NotMtbc> {
    if !gene.is_some_and(Ab1Gene::is_mtbc_resistance_assay) {
        return None;
    }
    let mut by_identity: Vec<&SeqIdHit> = hits.iter().collect();
    by_identity.sort_by(|a, b| b.identity.total_cmp(&a.identity));
    let ties = tied_hits(&by_identity);
    let first = ties.first()?;
    if first.identity >= MIN_SEQ_ID_IDENTITY && ties.iter().any(|h| is_mtbc(&h.description)) {
        return None;
    }
    let best = ties
        .iter()
        .find(|h| !is_mtbc(&h.description))
        .unwrap_or(first);
    Some(NotMtbc {
        best: display_description(&best.description).into_owned(),
        identity: first.identity,
    })
}

/// The catalogue gene a read of `gene` is called against, or `None` for a read that carries no
/// catalogue calls.
fn cds_gene_of(gene: Ab1Gene) -> Option<crate::catalogue_cds::CdsGene> {
    use crate::catalogue_cds::CdsGene;
    Some(match gene {
        Ab1Gene::PncA => CdsGene::PncA,
        Ab1Gene::InhA => CdsGene::InhA,
        Ab1Gene::KatG => CdsGene::KatG,
        Ab1Gene::Rv0678 => CdsGene::Rv0678,
        Ab1Gene::AtpE => CdsGene::AtpE,
        Ab1Gene::EthA => CdsGene::EthA,
        Ab1Gene::Ddn => CdsGene::Ddn,
        Ab1Gene::EmbB => CdsGene::EmbB,
        Ab1Gene::GyrA => CdsGene::GyrA,
        Ab1Gene::RpsL => CdsGene::RpsL,
        Ab1Gene::TlyA => CdsGene::TlyA,
        _ => return None,
    })
}

/// The graded catalogue sites inside the read's own PCR product that it ended in front of, for
/// a read whose gene came out without a verdict: the reason the gene went unjudged, and the
/// sites a repeat of the read would recover
/// ([`crate::catalogue_cds::cut_graded_sites`]). Empty for every other read.
///
/// Takes `gene` from the file name rather than reading it off the calls, because
/// [`susceptibility_from_hits`] computes every gene's calls from the same hit: only the read's
/// own gene has an alignment in the frame its catalogue is numbered in, so asking the others
/// would name sites of genes the read never covered. The calls sit on the first hit, the NCBI
/// one, which is the alignment the calls were made against.
#[must_use]
pub fn cut_catalogue_sites(
    gene: Option<Ab1Gene>,
    hits: &[SeqIdHit],
    calls: &SusceptibilityCalls,
) -> Vec<String> {
    let Some(cds) = gene.and_then(cds_gene_of) else {
        return Vec::new();
    };
    // A gene with a verdict has nothing left for a longer read to decide.
    if calls.cds_verdict(cds).is_some() {
        return Vec::new();
    }
    let Some(hit) = hits.first() else {
        return Vec::new();
    };
    let ga = crate::GappedAlignment {
        identity: hit.identity,
        gapped_query: hit.aligned_query.clone(),
        gapped_ref: hit.aligned_ref.clone(),
        ref_start: hit.ref_start,
        query_start: hit.query_start,
        iupac: crate::iupac_alignment(),
    };
    crate::catalogue_cds::cut_graded_sites(cds, &ga)
}

/// The hit a source's species call is named from: the best one of [`species_hits`], else (the
/// call is [`no_species_span`]) the best one, so the record stays listed with the identity the
/// preview shows.
fn species_identity_hit<'a>(
    gene: Option<Ab1Gene>,
    minimum: usize,
    hits: &[&'a SeqIdHit],
) -> Option<&'a SeqIdHit> {
    species_hits_spanning(gene, minimum, hits)
        .first()
        .or(hits.first())
        .copied()
}

/// Identity of [`species_identity_hit`].
fn species_identity(gene: Option<Ab1Gene>, minimum: usize, hits: &[&SeqIdHit]) -> Option<f32> {
    species_identity_hit(gene, minimum, hits).map(|hit| hit.identity)
}

/// Species call for `gene` from the hits of one reference source (sorted by identity, best
/// first), counting only the hits of [`species_hits`]. `None` without hits,
/// [`NO_SPECIES_ASSAY`] for a gene that doesn't identify ([`identifying_assay`]),
/// [`no_species_span`] if none spans [`min_species_span`], [`NO_SPECIES_MATCH`] if the best
/// one that counts is below [`MIN_SEQ_ID_IDENTITY`].
pub fn species_call(gene: Option<Ab1Gene>, hits: &[&SeqIdHit]) -> Option<String> {
    species_call_spanning(gene, min_species_span(gene), hits)
}

/// [`species_call`] of the read named `file_name`, with its minimum span
/// ([`min_species_span_of`]: longer for 16S culture reads). The record, the preview and the
/// reports call this one.
pub fn species_call_of(
    gene: Option<Ab1Gene>,
    file_name: &str,
    hits: &[&SeqIdHit],
) -> Option<String> {
    species_call_spanning(gene, min_species_span_of(gene, file_name), hits)
}

/// [`species_call`] with `minimum` reference bases in place of [`min_species_span`].
pub(crate) fn species_call_spanning(
    gene: Option<Ab1Gene>,
    minimum: usize,
    hits: &[&SeqIdHit],
) -> Option<String> {
    if hits.is_empty() {
        return None;
    }
    if !identifying_assay(gene) {
        return Some(NO_SPECIES_ASSAY.to_string());
    }
    let hits = &species_hits_spanning(gene, minimum, hits)[..];
    let Some(first) = hits.first() else {
        return Some(no_species_span(minimum));
    };
    if first.identity < MIN_SEQ_ID_IDENTITY {
        return Some(NO_SPECIES_MATCH.to_string());
    }
    match gene {
        Some(Ab1Gene::Rrs16S) if first.identity < MIN_SPECIES_IDENTITY_16S => genus_call(hits),
        Some(Ab1Gene::Rrs16S) => {
            m_intracellulare_call(hits).or_else(|| species_from_16s_hits(hits))
        }
        // Without the sample's 16S read; `resolve_rrs3end_species` adds it after the scan.
        Some(Ab1Gene::Rrs3End) => species_from_16s3end(hits, &[]),
        Some(Ab1Gene::RpoB(_)) => species_from_rpob_hits(hits),
        Some(_) if named_from_all_hits(gene) => species_from_16s_hits(hits),
        _ => m_avium_call(hits).or_else(|| {
            hits.first()
                .map(|h| display_description(&h.description).into_owned())
        }),
    }
}

/// "Mycobacterium avium" if every top tied hit ([`tied_hits`]) is *M. avium* (NCBI taxid 1764,
/// any subspecies; [`is_m_avium`]), whatever the gene. `None` otherwise, e.g. for a tie that
/// also holds another *M. avium* complex species.
fn m_avium_call(hits: &[&SeqIdHit]) -> Option<String> {
    let ties = tied_hits(hits);
    (!ties.is_empty() && ties.iter().all(|hit| is_m_avium(&hit.description)))
        .then(|| "Mycobacterium avium".to_string())
}

/// rpoB call for top tied hits ([`tied_hits`]) that are all of the *M. avium* complex (NCBI
/// taxid 120793; [`species_group`] of *M. avium*): a single hit is named as written
/// ([`display_description`]), several hits that are all *M. avium* (taxid 1764, [`is_m_avium`])
/// give "Mycobacterium avium", and any other tie gives the complex label, "M. avium complex
/// (MAC)". `None` if a tied hit is outside the complex.
fn mac_rpob_call(hits: &[&SeqIdHit]) -> Option<String> {
    let mac = species_group("Mycobacterium avium")?;
    let ties = tied_hits(hits);
    if ties.is_empty()
        || !ties
            .iter()
            .all(|hit| species_group(&hit.description) == Some(mac))
    {
        return None;
    }
    Some(match ties.as_slice() {
        [single] => display_description(&single.description).into_owned(),
        _ if ties.iter().all(|hit| is_m_avium(&hit.description)) => {
            "Mycobacterium avium".to_string()
        }
        _ => mac.to_string(),
    })
}

/// *M. intracellulare* (NCBI taxid 1767) call of a 16S read, by subspecies from position 403
/// ([`RrsPosition403`]). `None` unless every top tied hit ([`tied_hits`]) is in taxid 1767
/// ([`is_m_intracellulare`], any subspecies; like [`m_avium_call`], a tie with another species
/// keeps the complex label); the read is then named:
///
/// - [`DESC_SUBSP_CHIMAERA`] for T403 with a top tied hit that supports chimaera: subsp.
///   *chimaera* (NCBI), or, from GTDB, whose *M. intracellulare* includes chimaera, a hit of
///   subsp. *intracellulare*;
/// - [`DESC_SUBSP_INTRACELLULARE`] for C403 with a top tied NCBI subsp. *intracellulare* hit;
/// - the complex label of *M. intracellulare* ([`species_group`], "M. avium complex (MAC)")
///   otherwise, for both sources: the base is mixed, `N`, A or G, or the read lacks the
///   anchors; the base disagrees with the hits (e.g. T403 on an NCBI subsp. *intracellulare*
///   hit, C403 on a chimaera hit); the hits are subsp. *yongonense*; or C403 on GTDB hits.
///   Without a subspecies from position 403, 16S doesn't separate *M. intracellulare* from
///   other MAC species: GTDB's only *M. intracellulare* 16S (GCF_000277125.1), for one, is
///   identical over the Mbak283f/264r amplicon to both the *M. intracellulare* ATCC 13950
///   (NR_117223.1) and the *M. paraintracellulare* MOTT64 (NR_146658.1) type-strain 16S.
///
/// The base alone names nothing: other *M. avium* complex species carry T or C as well, and
/// in GTDB genomes the alleles don't follow the NCBI subspecies labels throughout.
fn m_intracellulare_call(hits: &[&SeqIdHit]) -> Option<String> {
    let ties = tied_hits(hits);
    if ties.is_empty() || !ties.iter().all(|hit| is_m_intracellulare(&hit.description)) {
        return None;
    }
    let supports_chimaera = |hit: &&SeqIdHit| {
        is_m_chimaera(&hit.description)
            || (hit.source == RefSource::Gtdb
                && is_m_intracellulare_subsp_intracellulare(&hit.description))
    };
    let supports_intracellulare = |hit: &&SeqIdHit| {
        hit.source == RefSource::Ncbi && is_m_intracellulare_subsp_intracellulare(&hit.description)
    };
    let name = match ties.first()?.rrs_position_403_opt {
        Some(RrsPosition403::T403) if ties.iter().any(supports_chimaera) => DESC_SUBSP_CHIMAERA,
        Some(RrsPosition403::C403) if ties.iter().any(supports_intracellulare) => {
            DESC_SUBSP_INTRACELLULARE
        }
        _ => species_group(DESC_M_INTRACELLULARE).unwrap_or(DESC_M_INTRACELLULARE),
    };
    Some(name.to_string())
}

/// `true` for the genes whose species call (the 16S rule over [`species_hits`]) needs all hits
/// of the alignment, not only the top [`MAX_HITS_PER_SOURCE`] per source: more species than
/// that can tie. Not the Mtb rrs read, whose short product ties across whole groups but which
/// names no species at all ([`identifying_assay`]).
fn named_from_all_hits(gene: Option<Ab1Gene>) -> bool {
    matches!(gene, Some(Ab1Gene::Rrl | Ab1Gene::RrlMtb))
}

/// Hits behind the record's GTDB species call (`species_gtdb`, `identity_gtdb`). erm(41) has
/// no GTDB references of its own: the erm41 amplicons of `res/sequences/references/` are left out, like NCBI's
/// `myco_erm41.fasta`, and both sources use the three `REF_ERM41_*` subspecies references, so
/// the GTDB call is the NCBI one.
fn gtdb_hits_for(gene: Option<Ab1Gene>, hits: &[SeqIdHit]) -> Vec<&SeqIdHit> {
    if gene == Some(Ab1Gene::Erm41) {
        hits_from(hits, RefSource::Ncbi)
    } else {
        hits_from(hits, RefSource::Gtdb)
    }
}

/// `true` if a disk-cached record can be reused: it was written by the current
/// [`ANALYSIS_VERSION`] in the current alignment mode ([`crate::iupac_alignment`]) and still carries the gene the current filename parser assigns (so
/// records written by an older parser, e.g. `erm39` labelled erm(41), are re-analysed).
fn cached_record_current(record: &SampleSusceptibilityRecord) -> bool {
    record.analysis_version == ANALYSIS_VERSION
        && record.iupac_alignment == crate::iupac_alignment()
        && record.gene.as_deref() == parse_ab1_filename(&record.file_name).1.map(Ab1Gene::label)
}

/// rpoB rifampicin calls for the summary record, flagged when the read's species isn't
/// *M. tuberculosis* (the WHO catalogue applies only to the MTB complex).
pub(crate) fn rpob_susceptibility_calls(hit: &SeqIdHit) -> RpobSusceptibilityCalls {
    RpobSusceptibilityCalls {
        snp_calls: hit.rpob_snp_calls.clone(),
        is_susceptible: is_susceptible_rpob(&hit.rpob_snp_calls),
        species_validated: hit.description.starts_with("Mycobacterium tuberculosis"),
    }
}

/// Per-gene susceptibility calls and the combined verdict for one file's alignment hits
/// (sorted by identity, best first). Shared by the batch scan and the preview, so both always
/// agree.
///
/// The calls come from the top hit, except the rrl/rrs/rrs3end catalogue SNPs, which come from
/// the best same-species hit that has them ([`best_snp_hit`]). A *massiliense* top hit is
/// erm(41)-susceptible, since its erm(41) is non-functional. The combined verdict is the first
/// per-gene verdict that is `Some`, in the order erm41 → rrl → rrs → rrs3end → rrs_mtb →
/// rrl_mtb → pncA → rpoB.
#[must_use]
pub fn susceptibility_from_hits(hits: &[SeqIdHit]) -> (Option<bool>, SusceptibilityCalls) {
    let Some(hit) = hits.first() else {
        return (None, SusceptibilityCalls::default());
    };
    let rrl_hit = best_snp_hit(hits, |h| !h.rrl_snp_calls.is_empty()).unwrap_or(hit);
    let rrs_hit = best_snp_hit(hits, |h| !h.rrs_snp_calls.is_empty()).unwrap_or(hit);
    let rrs3end_hit = best_snp_hit(hits, |h| !h.rrs_snp_calls_3end.is_empty()).unwrap_or(hit);
    // Mtb rrs and rrl calls sit on the top hit itself.
    let top_is_mtbc = {
        let all: Vec<&SeqIdHit> = hits.iter().collect();
        tied_hits(&all).iter().any(|h| is_mtbc(&h.description))
    };
    let rrl_pos = hit.rrl_position_2058_2059_opt.as_ref();

    let calls = SusceptibilityCalls {
        erm41: Erm41SusceptibilityCalls {
            position_28: hit.erm41_position_28_opt,
            lof_snp_calls: hit.erm41_snp_calls.clone(),
            is_susceptible: if hit.description == DESC_MASSILIENSE {
                Some(true)
            } else {
                is_susceptible_erm41(hit.erm41_position_28_opt.as_ref(), &hit.erm41_snp_calls)
            },
        },
        rrl: RrlSusceptibilityCalls {
            position_2058_2059: hit.rrl_position_2058_2059_opt,
            snp_calls: rrl_hit.rrl_snp_calls.clone(),
            is_susceptible: is_susceptible_rrl(rrl_pos, &rrl_hit.rrl_snp_calls),
            is_susceptible_rare: is_susceptible_rrl_by_snp_calls_rare(
                rrl_pos,
                &rrl_hit.rrl_snp_calls,
            ),
            hidden_peak: hit.rrl_hidden_peak_opt,
        },
        rrs: RrsSusceptibilityCalls {
            snp_calls: rrs_hit.rrs_snp_calls.clone(),
            is_susceptible: is_susceptible_rrs(&rrs_hit.rrs_snp_calls),
            is_susceptible_rare: is_susceptible_rrs_by_snp_calls_rare(&rrs_hit.rrs_snp_calls),
        },
        rrs3end: RrsSusceptibilityCalls3End {
            position_1248: hit.rrs3end_position_1248_opt,
            snp_calls: rrs3end_hit.rrs_snp_calls_3end.clone(),
            is_susceptible: is_susceptible_rrs_3end(&rrs3end_hit.rrs_snp_calls_3end),
            is_susceptible_rare: is_susceptible_rrs_by_snp_calls_rare_3end(
                &rrs3end_hit.rrs_snp_calls_3end,
            ),
        },
        rrs_mtb: RrsMtbSusceptibilityCalls {
            snp_calls: hit.rrs_mtb_snp_calls.clone(),
            is_susceptible: is_susceptible_rrs_mtb(&hit.rrs_mtb_snp_calls),
            species_validated: !hit.rrs_mtb_snp_calls.is_empty() && top_is_mtbc,
        },
        rrl_mtb: RrlMtbSusceptibilityCalls {
            snp_calls: hit.rrl_mtb_snp_calls.clone(),
            is_susceptible: is_susceptible_rrl_mtb(&hit.rrl_mtb_snp_calls),
            species_validated: !hit.rrl_mtb_snp_calls.is_empty() && top_is_mtbc,
        },
        pnca: crate::pnca::pnca_susceptibility_calls(hit),
        inha: inha_susceptibility_calls(hit, top_is_mtbc),
        katg: katg_susceptibility_calls(hit, top_is_mtbc),
        rv0678: rv0678_susceptibility_calls(hit, top_is_mtbc),
        atpe: atpe_susceptibility_calls(hit, top_is_mtbc),
        etha: etha_susceptibility_calls(hit, top_is_mtbc),
        ddn: ddn_susceptibility_calls(hit, top_is_mtbc),
        embb: embb_susceptibility_calls(hit, top_is_mtbc),
        gyra: gyra_susceptibility_calls(hit, top_is_mtbc),
        rpsl: rpsl_susceptibility_calls(hit, top_is_mtbc),
        tlya: tlya_susceptibility_calls(hit, top_is_mtbc),
        rpob: rpob_susceptibility_calls(hit),
    };
    let verdict = calls
        .erm41
        .is_susceptible
        .or(calls.rrl.is_susceptible)
        .or(calls.rrs.is_susceptible)
        .or(calls.rrs3end.is_susceptible)
        .or(calls.rrs_mtb.is_susceptible)
        .or(calls.rrl_mtb.is_susceptible)
        .or(calls.pnca.is_susceptible)
        .or(calls.inha.is_susceptible)
        .or(calls.katg.is_susceptible)
        .or(calls.rv0678.is_susceptible)
        .or(calls.atpe.is_susceptible)
        .or(calls.etha.is_susceptible)
        .or(calls.ddn.is_susceptible)
        .or(calls.embb.is_susceptible)
        .or(calls.gyra.is_susceptible)
        .or(calls.rpsl.is_susceptible)
        .or(calls.tlya.is_susceptible)
        .or(calls.rpob.is_susceptible);
    (verdict, calls)
}

/// Identity window of a tie, in mismatches over the best hit's aligned reference span
/// ([`SeqIdHit::ref_span`]): hits within half a mismatch of the best identity are reported
/// together. Identity is matches / reference span, so two references with the same number of
/// differences from the read but spans one base apart differ in the third decimal (840/860 =
/// 97.674 %, 839/859 = 97.672 %) and an exact comparison would name one of them alone. Half a
/// mismatch joins those, and a hit over the same span with one difference more stays out.
pub(crate) const TIE_MISMATCHES: f32 = 0.5;

/// The best hit and the hits tied with it (`hits` sorted by identity, best first).
pub(crate) fn tied_hits<'a>(hits: &[&'a SeqIdHit]) -> Vec<&'a SeqIdHit> {
    let Some(first) = hits.first() else {
        return Vec::new();
    };
    let window = match first.ref_span() {
        0 => 0.0,
        span => 100.0 * TIE_MISMATCHES / span as f32,
    };
    hits.iter()
        .copied()
        .take_while(|hit| (hit.identity - first.identity).abs() <= window)
        .collect()
}

/// Species epithets of tied hits joined after the first hit's genus, e.g.
/// "Mycobacterium gastri/kansasii"; the first description alone when all hits share it.
fn join_epithets(ties: &[&SeqIdHit]) -> Option<String> {
    let first = ties.first()?;
    let (prefix, first_epithet) = first
        .description
        .rsplit_once(' ')
        .unwrap_or(("", first.description.as_str()));
    let mut epithets: Vec<&str> = vec![first_epithet];
    for hit in &ties[1..] {
        if let Some((_, epithet)) = hit.description.rsplit_once(' ')
            && !epithets.contains(&epithet)
        {
            epithets.push(epithet);
        }
    }
    Some(if epithets.len() == 1 {
        first.description.clone()
    } else {
        format!("{} {}", prefix, epithets.join("/"))
    })
}

/// Reference genomes that give a 16S call no species group although their species name has one.
/// GCF_003284975.1 is GTDB's *M. europaeum_A*: [`super::parse_multi_fasta`] strips the suffix, so
/// it would count as *M. europaeum* (simiae complex), but its 16S differs from that species' and
/// matches MAC references.
const UNGROUPED_16S_ACCESSIONS: &[&str] = &["GCF_003284975.1"];

/// For 16S hits: the tied Mycobacteriaceae hits are named by [`mycobacterial_call`], tied hits of
/// other families by genus alone ([`display_description`], e.g. "Corynebacterium sp."), and all
/// names are joined by "/", Mycobacteriaceae first.
pub(crate) fn species_from_16s_hits(hits: &[&SeqIdHit]) -> Option<String> {
    if let Some(avium) = m_avium_call(hits) {
        return Some(avium);
    }
    let (family, others): (Vec<&SeqIdHit>, Vec<&SeqIdHit>) = tied_hits(hits)
        .into_iter()
        .partition(|hit| is_mycobacteriaceae(&hit.description));
    let mut names: Vec<String> = mycobacterial_call(&family).into_iter().collect();
    for hit in others {
        let name = display_description(&hit.description).into_owned();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    (!names.is_empty()).then(|| names.join("/"))
}

/// Genus call of a 16S read below [`MIN_SPECIES_IDENTITY_16S`]: "Mycobacterium sp." for tied
/// Mycobacteriaceae hits (the genus of `species_groups.tsv`, which spells NCBI's split genera
/// *Mycobacterium*), other families' tied hits by their own genus ([`display_description`]),
/// joined by "/", Mycobacteriaceae first, as in [`species_from_16s_hits`].
fn genus_call(hits: &[&SeqIdHit]) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    let ties = tied_hits(hits);
    let (family, others): (Vec<&SeqIdHit>, Vec<&SeqIdHit>) = ties
        .into_iter()
        .partition(|hit| is_mycobacteriaceae(&hit.description));
    if !family.is_empty() {
        names.push("Mycobacterium sp.".to_string());
    }
    for hit in others {
        let name = display_description(&hit.description).into_owned();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    (!names.is_empty()).then(|| names.join("/"))
}

/// Species of a hit for telling tied species apart: *M. avium* (taxid 1764) and
/// *M. intracellulare* (taxid 1767) count as one species whatever subspecies or former species
/// name the defline uses; others by [`canonical_binomial`].
fn species_key(hit: &SeqIdHit) -> Option<String> {
    if is_m_avium(&hit.description) {
        Some("Mycobacterium avium".to_string())
    } else if is_m_intracellulare(&hit.description) {
        Some(DESC_M_INTRACELLULARE.to_string())
    } else {
        canonical_binomial(&hit.description)
    }
}

/// Species groups (each given by one member species) whose label is only the fallback for an
/// tie ([`tied_hits`]) between different species: a single species of the group is named.
const FALLBACK_ONLY_GROUPS: &[&str] = &["Mycobacterium avium", "Mycobacterium fortuitum"];

/// Name of tied Mycobacteriaceae hits (ties within [`TIE_MISMATCHES`]). If they are all one
/// species ([`species_key`]) of the *M. avium* or *M. fortuitum* complex
/// ([`FALLBACK_ONLY_GROUPS`]), that species is named, e.g. "Mycobacterium colombiense": these
/// complex labels are only the fallback for a tie between different species. Otherwise, since 16S does not separate the members of a complex, if any of them
/// belongs to a species group ([`species_group`], `species_groups.tsv`), the call is
/// the group alone, e.g. "M. kansasii complex". A tied species in no group counts as a taxon of
/// its own ([`species_key`]), so a tie that spans several groups, or one group and an ungrouped
/// species, reads "Mycobacterium sp." rather than naming the one group: NCBI leaves many species
/// directly under the genus, and dropping them made a tie look decided. Ties without any group
/// are joined by epithet as in [`join_epithets`]. Two kinds of hit are left out of the tie
/// altogether, since neither is a named species of its own: those in
/// [`UNGROUPED_16S_ACCESSIONS`], and GTDB placeholders ([`super::is_placeholder_species`]).
fn mycobacterial_call(ties: &[&SeqIdHit]) -> Option<String> {
    let mut keys: Vec<Option<String>> = ties.iter().map(|hit| species_key(hit)).collect();
    keys.dedup();
    if let [Some(key)] = keys.as_slice()
        && let Some(group) = species_group(key)
        && FALLBACK_ONLY_GROUPS
            .iter()
            .any(|species| species_group(species) == Some(group))
    {
        return Some(key.clone());
    }
    let mut groups: Vec<&str> = Vec::new();
    let mut ungrouped: Vec<Option<String>> = Vec::new();
    for hit in ties.iter().filter(|hit| {
        !UNGROUPED_16S_ACCESSIONS.contains(&hit.accession.as_str())
            && !super::is_placeholder_species(&hit.description)
    }) {
        match species_group(&hit.description) {
            Some(label) => {
                if !groups.contains(&label) {
                    groups.push(label);
                }
            }
            None => {
                let key = species_key(hit);
                if !ungrouped.contains(&key) {
                    ungrouped.push(key);
                }
            }
        }
    }
    match (groups.as_slice(), ungrouped.is_empty()) {
        ([], _) => join_epithets(ties),
        ([group], true) => Some((*group).to_string()),
        _ => Some("Mycobacterium sp.".to_string()),
    }
}

/// Share of the longest aligned reference span that a hit needs to count for the species of
/// a read ([`covering_hits`]). Low enough that full-length references of the right species
/// stay in although end trimming and indels shorten their alignments by a fixed number of
/// bases (a 15-column trimming step, 16S variable regions differing by 10–15 bp), which is a
/// large share of a short read (rrs Mtb, ~170 bp); high enough to drop off-target fragments
/// and partial records covering a fraction of the read.
pub(crate) const MIN_SPECIES_SPAN_SHARE: f32 = 0.80;

/// The hit that sets the span [`covering_hits`] measures against: the one with the longest
/// reference span among the hits of at least [`MIN_SEQ_ID_IDENTITY`]. Weaker hits don't
/// count: a distant species aligned across the whole read must not push out the real matches.
/// Of equally long hits the first (best ranked), so cache trimming keeps no extra hit.
pub(crate) fn longest_close_hit<'a>(hits: &[&'a SeqIdHit]) -> Option<&'a SeqIdHit> {
    hits.iter()
        .copied()
        .filter(|hit| hit.identity >= MIN_SEQ_ID_IDENTITY)
        .reduce(|best, hit| {
            if hit.ref_span() > best.ref_span() {
                hit
            } else {
                best
            }
        })
}

/// The hits that cover the read, in their existing order. Identity is matches / reference
/// span, so a truncated reference can score 100 % on the part it covers and rank first; hits
/// spanning less than [`MIN_SPECIES_SPAN_SHARE`] of the span of [`longest_close_hit`] are left
/// out. Without a hit of at least [`MIN_SEQ_ID_IDENTITY`], all hits are kept (no species is
/// named then anyway).
fn covering_hits<'a>(hits: &[&'a SeqIdHit]) -> Vec<&'a SeqIdHit> {
    let Some(longest) = longest_close_hit(hits) else {
        return hits.to_vec();
    };
    let min_span = longest.ref_span() as f32 * MIN_SPECIES_SPAN_SHARE;
    hits.iter()
        .copied()
        .filter(|hit| hit.ref_span() as f32 >= min_span)
        .collect()
}

/// `true` for a hit of the *M. marinum* / *M. ulcerans* pair.
pub(crate) fn is_marinum_or_ulcerans(hit: &SeqIdHit) -> bool {
    matches!(
        canonical_binomial(&hit.description).as_deref(),
        Some("Mycobacterium marinum" | "Mycobacterium ulcerans")
    )
}

/// Species call of a 16S 3'-end read from the hits of one reference source; `sibling` are the
/// hits of the same source of the sample's 16S read (empty: there is none).
///
/// The amplicon only separates *M. marinum* (A1248) from *M. ulcerans* (G1248), so one of the
/// two is named, by position 1248, if the pair is supported: by a top tied hit of the 16S read,
/// or, without a 16S read, by a hit of this read above [`MIN_RRS3END_SPECIES_IDENTITY`].
/// Otherwise the call says that the read is not diagnostic and names its top hit. `None`
/// without hits.
fn species_from_16s3end(hits: &[&SeqIdHit], sibling: &[&SeqIdHit]) -> Option<String> {
    let first = hits.first()?;
    let supported = if sibling.is_empty() {
        hits.iter()
            .any(|h| h.identity > MIN_RRS3END_SPECIES_IDENTITY && is_marinum_or_ulcerans(h))
    } else {
        tied_hits(sibling).into_iter().any(is_marinum_or_ulcerans)
    };
    let name = match first.rrs3end_position_1248_opt {
        Some(Rrs3EndPosition1248::A1248) if supported => "Mycobacterium marinum",
        Some(Rrs3EndPosition1248::G1248) if supported => "Mycobacterium ulcerans",
        _ => {
            let top = display_description(&first.description).replacen("Mycobacterium ", "M. ", 1);
            return Some(format!("not diagnostic (top: {top})"));
        }
    };
    Some(name.to_string())
}

/// Redoes the species calls of the 16S 3'-end records with the 16S read of their sample
/// ([`species_from_16s3end`]). That read is taken from `records` (several: per source the one
/// with the best hit), else from [`SIXTEEN_S_HITS_CACHE`] (another scan directory). Run on the
/// complete scan result, since files are analysed in any order and a 16S read can arrive after
/// the 3'-end record was cached.
fn resolve_rrs3end_species(records: &mut [SampleSusceptibilityRecord]) {
    let mut siblings: HashMap<(String, RefSource), Vec<SeqIdHit>> = HashMap::new();
    for record in records.iter() {
        if record.gene.as_deref() != Some(Ab1Gene::Rrs16S.label()) || record.poor_read.is_some() {
            continue;
        }
        for source in RefSource::ALL {
            let hits: Vec<SeqIdHit> = hits_from(&record.seq_id_hits, source)
                .into_iter()
                .cloned()
                .collect();
            let Some(identity) = hits.first().map(|h| h.identity) else {
                continue;
            };
            let best = siblings
                .entry((record.sample_id.clone(), source))
                .or_default();
            if best.first().is_none_or(|h| identity > h.identity) {
                *best = hits;
            }
        }
    }

    for record in records {
        if record.gene.as_deref() != Some(Ab1Gene::Rrs3End.label()) || record.poor_read.is_some() {
            continue;
        }
        let cached = sixteen_s_hits_for_sample(&record.sample_id).unwrap_or_default();
        let call = |source| {
            let sibling = siblings
                .get(&(record.sample_id.clone(), source))
                .map_or_else(|| hits_from(&cached, source), |hits| hits.iter().collect());
            species_from_16s3end(
                &species_hits(
                    Some(Ab1Gene::Rrs3End),
                    &hits_from(&record.seq_id_hits, source),
                ),
                &species_hits(Some(Ab1Gene::Rrs16S), &sibling),
            )
        };
        let (ncbi, gtdb) = (call(RefSource::Ncbi), call(RefSource::Gtdb));
        // A source without cached hits (all below the identity filter) keeps its call.
        record.species = ncbi.or_else(|| record.species.take());
        record.species_gtdb = gtdb.or_else(|| record.species_gtdb.take());
    }
}

/// For rpoB hits, the best hit's description as the reference writes it: rpoB resolves species
/// and subspecies, so ties are not joined and no complex label is used. *M. abscessus*
/// subspecies are named like erm(41) ([`super::abscessus_subspecies_desc`]), hits outside
/// Mycobacteriaceae by genus alone ([`display_description`]). Ties within the *M. avium*
/// complex are named by [`mac_rpob_call`].
pub(crate) fn species_from_rpob_hits(hits: &[&SeqIdHit]) -> Option<String> {
    if let Some(mac) = mac_rpob_call(hits) {
        return Some(mac);
    }
    hits.first().map(|hit| {
        super::abscessus_subspecies_desc(&hit.description).map_or_else(
            || display_description(&hit.description).into_owned(),
            str::to_string,
        )
    })
}

/// Walk `scan_path` recursively, analyse every `.ab1` file, and return a
/// `SampleSusceptibilityRecord` per file sorted reverse-alphabetically by
/// `sample_id` (highest first).
///
/// `cache_path` — the SQLite disk cache ([`DiskCache`], see [`scan_cache_file`]); `None`
/// disables disk caching. Rows for files under `scan_path` that this scan didn't see are pruned.
/// `max_age_days` — files whose creation time is older than this many days are skipped
/// (mirrors the PDF report window). Pass `0` to disable age filtering.
pub fn scan_ab1_directory(
    scan_path: PathBuf,
    cache_path: Option<PathBuf>,
    max_age_days: u32,
) -> Vec<SampleSusceptibilityRecord> {
    log::debug!(
        "ab1_scan: starting scan of {} (max_age_days={}, cache_path={:?})",
        scan_path.display(),
        max_age_days,
        cache_path
    );

    let mut disk_cache = cache_path.as_deref().and_then(DiskCache::open);
    // Keys (canonical paths) of every file seen, for pruning the cache afterwards.
    let mut seen: HashSet<String> = HashSet::new();

    let now = SystemTime::now();
    let max_age = (max_age_days > 0).then(|| Duration::from_secs(u64::from(max_age_days) * 86_400));

    let mut records = Vec::new();
    // Files without a current disk-cache row, aligned after the walk so every cached result
    // reaches `AB1_SEQ_CACHE` (and the preview) before the first slow alignment starts.
    let mut misses: Vec<(PathBuf, String, u64, u64, Option<SystemTime>)> = Vec::new();
    // For `SAMPLE_READS_INDEX`.
    let mut sample_reads: HashMap<String, Vec<PathBuf>> = HashMap::default();

    for entry in WalkDir::new(&scan_path).into_iter().filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if !path
            .extension()
            .map(|e| e.eq_ignore_ascii_case("ab1"))
            .unwrap_or(false)
        {
            continue;
        }

        // Every read of a sample, before the age filter.
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some((sample_id, _)) = super::ab1_filename::lab_number(name)
        {
            sample_reads
                .entry(sample_id)
                .or_default()
                .push(path.to_path_buf());
        }

        let meta = std::fs::metadata(path).ok();
        let file_created: Option<SystemTime> = meta.as_ref().and_then(|m| m.created().ok());

        // Skip files outside the reporting window (same filter as the PDF report).
        if let (Some(max_age), Some(created)) = (&max_age, file_created)
            && now.duration_since(created).is_ok_and(|age| age > *max_age)
        {
            log::debug!("ab1_scan: skipping old file: {}", path.display());
            continue;
        }

        let (mtime_secs, file_size) = file_stamp(meta.as_ref());

        // Canonicalize so the key matches the \\?\ -prefixed paths the file manager uses.
        let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let key = canonical_path.to_string_lossy().into_owned();
        seen.insert(key.clone());

        // Disk cache hit: mtime/size unchanged and the record current → reuse previous result.
        // A record without hits is reused too: its hits were all below the cache's identity filter
        // (`retain_cacheable`), and re-aligning on every scan would only give the same.
        if let Some(cache) = &disk_cache {
            match cache.get(&key, mtime_secs, file_size) {
                Some(cached) if cached_record_current(&cached) => {
                    log::debug!(
                        "ab1_scan: disk cache hit for {} ({} hits)",
                        path.display(),
                        cached.seq_id_hits.len(),
                    );
                    insert_cached_record(canonical_path, (mtime_secs, file_size), &cached);
                    records.push(cached);
                    continue;
                }
                Some(_) => {
                    log::debug!("ab1_scan: disk cache entry outdated for {}", path.display())
                }
                None => log::debug!(
                    "ab1_scan: no current disk cache entry for {}",
                    path.display()
                ),
            }
        }

        misses.push((path.to_path_buf(), key, mtime_secs, file_size, file_created));
    }

    log::debug!(
        "ab1_scan: {} disk cache hits, {} files to align",
        records.len(),
        misses.len()
    );

    // Cache misses — run the full alignment pipeline on the bounded worker pool. Workers send
    // finished records back here; this thread alone owns the (non-`Sync`) disk cache, so rows
    // are still written in groups as they arrive and an interrupted scan keeps its progress.
    let started = std::time::Instant::now();
    let n_misses = misses.len();
    let mut store = |key: String, mtime_secs: u64, file_size: u64, record| {
        if let Some(cache) = &mut disk_cache {
            cache.queue(&key, mtime_secs, file_size, &record);
        }
        records.push(record);
    };
    let analyse = |(path, key, mtime_secs, file_size, file_created): (
        PathBuf,
        String,
        u64,
        u64,
        Option<SystemTime>,
    )| {
        analyse_ab1_file(&path, file_created, (mtime_secs, file_size))
            .map(|record| (key, mtime_secs, file_size, record))
    };
    match SCAN_POOL.as_ref() {
        Some(pool) if n_misses > 1 => {
            use rayon::iter::{IntoParallelIterator, ParallelIterator};
            log::debug!(
                "ab1_scan: aligning {n_misses} files on {} threads",
                pool.current_num_threads()
            );
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::scope(|s| {
                s.spawn(|| {
                    pool.install(|| {
                        misses.into_par_iter().for_each_with(tx, |tx, miss| {
                            if let Some(done) = analyse(miss) {
                                let _ = tx.send(done);
                            }
                        });
                    });
                });
                for (key, mtime_secs, file_size, record) in rx {
                    store(key, mtime_secs, file_size, record);
                }
            });
        }
        _ => {
            for miss in misses {
                if let Some((key, mtime_secs, file_size, record)) = analyse(miss) {
                    store(key, mtime_secs, file_size, record);
                }
            }
        }
    }
    if n_misses > 0 {
        log::debug!(
            "ab1_scan: aligned {n_misses} files in {:.1?}",
            started.elapsed()
        );
    }

    if let Ok(mut guard) = SAMPLE_READS_INDEX.write() {
        let root = scan_path
            .canonicalize()
            .unwrap_or_else(|_| scan_path.clone());
        for reads in sample_reads.values_mut() {
            reads.sort();
        }
        guard.insert(root, sample_reads);
    }

    if let Some(cache) = &mut disk_cache {
        cache.flush();
        let root = scan_path
            .canonicalize()
            .unwrap_or_else(|_| scan_path.clone());
        let pruned = cache.prune_under(&root, &seen);
        if pruned > 0 {
            log::debug!("ab1_scan: pruned {pruned} stale disk cache entries");
        }
    }

    let mem_cache_size = AB1_SEQ_CACHE.read().map(|g| g.len()).unwrap_or(0);
    log::debug!(
        "ab1_scan: finished: {} records, AB1_SEQ_CACHE has {} entries",
        records.len(),
        mem_cache_size
    );

    resolve_rrs3end_species(&mut records);

    // Reverse-alphabetical by sample_id (highest first)
    records.sort_by(|a, b| b.sample_id.cmp(&a.sample_id));
    records
}

/// The alignment step of the pipeline for one AB1 file: infer the gene from the filename and
/// align the quality-trimmed read against that gene's references. Returns
/// `(sample_id, gene, file_name, poor_read, mixed_trace, hits)` ([`poor_read_reason`],
/// [`mixed_trace`]: `None` for a poor read), with all hits: callers cut them to the top
/// [`MAX_HITS_PER_SOURCE`] per source ([`truncate_per_source`]). Writes no cache. Returns `None` if the file can't be read.
#[allow(clippy::type_complexity)]
fn align_ab1(
    path: &Path,
) -> Option<(
    String,
    Option<Ab1Gene>,
    String,
    Option<PoorRead>,
    Option<MixedTrace>,
    Vec<SeqIdHit>,
)> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let (sample_id, gene) = parse_ab1_filename(&file_name);

    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            log::warn!("ab1 analysis: failed to read {}: {e}", path.display());
            return None;
        }
    };

    // Dispatch on the gene `parse_ab1_filename` inferred, so the gene label in the record and
    // the analysis that runs can never disagree (it is the single source of keyword matching).

    let ab1_seq = parse_ab1_sequence(&bytes);
    let ab1_qual = parse_ab1_quality(&bytes);

    // Only the trace can show a mixed position that the basecaller wrote as a single base.
    let chrom = gene.and_then(|_| Ab1Channels::from_bytes(&bytes));
    let rrl_hidden_peak = matches!(gene, Some(Ab1Gene::Rrl))
        .then_some(chrom.as_ref())
        .flatten()
        .and_then(secondary_peak_2058_2059);

    let mut seq_id_hits = match (ab1_seq.as_ref(), gene) {
        (Some(seq), Some(gene)) => {
            let kept = match &ab1_qual {
                Some(qual) => trim_to_min_quality_range(seq, qual, 20).unwrap_or(0..seq.len()),
                None => 0..seq.len(),
            };
            let mut hits = hits_for_read(gene, &seq[kept.clone()]);
            // Only here is the trace at hand, so this is where a single-base indel is judged.
            if let Some(chrom) = chrom.as_ref() {
                check_gap_traces(&mut hits, chrom, ab1_qual.as_deref(), &kept);
            }
            hits
        }
        _ => Vec::new(),
    };
    for hit in &mut seq_id_hits {
        hit.rrl_hidden_peak_opt = rrl_hidden_peak;
    }
    let poor_read = poor_read_reason(ab1_seq.as_deref(), ab1_qual.as_deref());
    let mixed_trace = chrom
        .filter(|_| poor_read.is_none())
        .and_then(|chrom| mixed_trace(&chrom, ab1_qual.as_deref()));
    Some((
        sample_id,
        gene,
        file_name,
        poor_read,
        mixed_trace,
        seq_id_hits,
    ))
}

/// Asks the chromatogram about every single-base indel the catalogue-gene calls of `hits` rest on,
/// whether or not the catalogue lists the gap by name, and records its verdict on the call
/// ([`crate::indel_trace`], [`crate::catalogue_cds::CdsSnpCall::set_gap_trace`]).
///
/// `kept` is the range of the full basecalls that `hits` were aligned from, so a column can be
/// traced back to the peak it holds: the alignment's `query_start` plus the columns before it
/// give the index in the trimmed read, which `kept` and `is_reverse` turn into an index into the
/// basecalls themselves.
fn check_gap_traces(
    hits: &mut [SeqIdHit],
    chrom: &Ab1Channels,
    qual: Option<&[u8]>,
    kept: &std::ops::Range<usize>,
) {
    let read_len = kept.len();
    for hit in hits {
        if hit.cds_calls_mut().next().is_none() {
            continue;
        }
        // A read base's index among the basecalls, from its index in the aligned query. The
        // aligner may have taken the reverse complement, where the two run opposite ways.
        let is_reverse = hit.is_reverse;
        let start = kept.start;
        let to_read = move |qi: usize| -> Option<usize> {
            let within = if is_reverse {
                read_len.checked_sub(qi + 1)?
            } else {
                qi
            };
            (within < read_len).then_some(start + within)
        };
        let runs: Vec<crate::GapRun> = crate::gap_runs(
            &hit.aligned_query,
            &hit.aligned_ref,
            hit.ref_start,
            hit.query_start,
        )
        .into_iter()
        .filter(|run| run.bases.len() == 1)
        .collect();
        for call in hit.cds_calls_mut() {
            let Some((ref_pos, deletion)) = call.single_gap() else {
                continue;
            };
            let Some(run) = runs
                .iter()
                .find(|run| run.ref_pos == ref_pos && run.deletion == deletion)
            else {
                continue;
            };
            let query_pos = run.query_pos;
            let supported = if deletion {
                // The gap sits between the calls on either side of it.
                let flanks = query_pos
                    .checked_sub(1)
                    .and_then(|before| Some((to_read(before)?, to_read(query_pos)?)));
                // The missing base as the read's own strand would show it.
                let base = if is_reverse {
                    crate::reverse_complement(run.bases.as_bytes())[0]
                } else {
                    run.bases.as_bytes()[0]
                };
                match flanks {
                    Some((a, b)) => indel_trace::supports_deletion(chrom, qual, a.min(b), base),
                    None => continue,
                }
            } else {
                match to_read(query_pos) {
                    Some(at) => indel_trace::supports_insertion(chrom, qual, at),
                    None => continue,
                }
            };
            call.set_gap_trace(if supported {
                GapTrace::Supported
            } else {
                GapTrace::Unsupported
            });
        }
    }
}

/// Every hit of a (Q20-trimmed) read of `gene`: the alignment step of [`align_ab1`], without
/// the parts that need the AB1 file (quality trimming, the rrl trace check).
pub(crate) fn hits_for_read(gene: Ab1Gene, read: &[u8]) -> Vec<SeqIdHit> {
    let mut hits = match gene {
        Ab1Gene::Erm41 => identify_sequence_erm41(read),
        Ab1Gene::Hsp65 => identify_sequence_hsp65(read),
        Ab1Gene::RpoB(region) => identify_sequence_rpob(read, region),
        Ab1Gene::Rrl => identify_sequence_rrl_ntm(read),
        Ab1Gene::Rrs16S => identify_sequence_16s(read),
        Ab1Gene::Rrs3End => identify_sequence_16s3end(read),
        Ab1Gene::RrsMtb => identify_sequence_rrs_mtb(read),
        Ab1Gene::RrlMtb => identify_sequence_rrl_mtb(read),
        Ab1Gene::PncA => identify_sequence_pnca(read),
        Ab1Gene::InhA => identify_sequence_inha(read),
        Ab1Gene::KatG => identify_sequence_katg(read),
        Ab1Gene::Rv0678 => identify_sequence_rv0678(read),
        Ab1Gene::AtpE => identify_sequence_atpe(read),
        Ab1Gene::EthA => identify_sequence_etha(read),
        Ab1Gene::Ddn => identify_sequence_ddn(read),
        Ab1Gene::EmbB => identify_sequence_embb(read),
        Ab1Gene::GyrA => identify_sequence_gyra(read),
        Ab1Gene::RpsL => identify_sequence_rpsl(read),
        Ab1Gene::TlyA => identify_sequence_tlya(read),
    };
    // pncA calls (~190 catalogue sites per hit) are only ever read from the top hit — here and
    // in the preview's `ab1_susceptibility` — so drop them from the rest.
    for hit in hits.iter_mut().skip(1) {
        hit.pnca_snp_calls = Vec::new();
        hit.inha_snp_calls = Vec::new();
        hit.katg_snp_calls = Vec::new();
        hit.rv0678_snp_calls = Vec::new();
        hit.atpe_snp_calls = Vec::new();
        hit.etha_snp_calls = Vec::new();
        hit.ddn_snp_calls = Vec::new();
        hit.embb_snp_calls = Vec::new();
        hit.gyra_snp_calls = Vec::new();
        hit.rpsl_snp_calls = Vec::new();
        hit.tlya_snp_calls = Vec::new();
    }
    hits
}

/// What the alignment PDFs ([`alignment_pdf`](super::alignment_pdf)) need of one read.
pub(crate) struct ReadAnalysis {
    pub sample_id: String,
    pub file_name: String,
    pub poor_read: Option<PoorRead>,
    /// Best first.
    pub hits: Vec<SeqIdHit>,
    pub species: Option<String>,
    pub species_gtdb: Option<String>,
    pub is_susceptible: Option<bool>,
    pub calls: SusceptibilityCalls,
}

impl ReadAnalysis {
    /// The results of a scan, without aligning again.
    pub(crate) fn from_record(record: &SampleSusceptibilityRecord) -> Self {
        Self {
            sample_id: record.sample_id.clone(),
            file_name: record.file_name.clone(),
            poor_read: record.poor_read,
            hits: record.seq_id_hits.clone(),
            species: record.species.clone(),
            species_gtdb: record.species_gtdb.clone(),
            is_susceptible: record.is_susceptible,
            calls: record.susceptibility_calls.clone(),
        }
    }
}

/// Run the full pipeline on one AB1 file: align it ([`align_ab1`]) and derive the species and
/// susceptibility calls from the unfiltered hits.
///
/// Only the hits that pass [`retain_cacheable`] (identity ≥ [`MIN_SEQ_ID_IDENTITY`] and the
/// hits the calls rest on, cut by [`truncate_per_source`]) are stored: in [`AB1_SEQ_CACHE`] (with `stamp`, the
/// file's [`file_stamp`]), for 16S reads in [`SIXTEEN_S_HITS_CACHE`], and in the returned
/// record's `seq_id_hits`. The record's species, identity and calls still come from all hits,
/// so the reports don't depend on the filter. Returns `None` if the file can't be read.
fn analyse_ab1_file(
    path: &Path,
    file_created: Option<SystemTime>,
    stamp: (u64, u64),
) -> Option<SampleSusceptibilityRecord> {
    // Canonicalize so the key matches the \\?\ -prefixed paths the file manager uses.
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let (sample_id, gene, file_name, poor_read, mixed_trace, all_hits) = align_ab1(path)?;
    let record = SampleSusceptibilityRecord {
        mixed_trace,
        ..record_from_hits(
            sample_id,
            gene,
            file_name,
            path.to_path_buf(),
            file_created,
            poor_read,
            all_hits,
        )
    };

    // Populate the in-memory cache using the canonical path so it matches what item_from_entry() uses.
    log::debug!(
        "ab1_scan: alignment done for {} → {} cached hits (top: {:?}, canonical={})",
        path.display(),
        record.seq_id_hits.len(),
        record
            .seq_id_hits
            .first()
            .map(|h| (&h.description, h.identity)),
        canonical_path.display()
    );
    insert_hits(canonical_path, stamp, record_analysis(&record));
    if gene == Some(Ab1Gene::Rrs16S) && record.poor_read.is_none() {
        insert_16s_hits(&record.sample_id, &record.seq_id_hits);
    }
    Some(record)
}

/// The record of one read from all its hits ([`align_ab1`] or [`hits_for_read`]): species,
/// identities and calls from the unfiltered hits, then the hits cut to what the caches keep
/// ([`retain_cacheable`]). A poor read keeps its hits but gets no calls. No cache is touched.
pub(crate) fn record_from_hits(
    sample_id: String,
    gene: Option<Ab1Gene>,
    file_name: String,
    file_path: PathBuf,
    file_created: Option<SystemTime>,
    poor_read: Option<PoorRead>,
    mut all_hits: Vec<SeqIdHit>,
) -> SampleSusceptibilityRecord {
    // Like these species calls, the check needs every hit, so both come before the cut below.
    let not_mtbc = not_mtbc(gene, &all_hits);
    let minimum = min_species_span_of(gene, &file_name);
    let uncut_species = named_from_all_hits(gene).then(|| {
        [RefSource::Ncbi, RefSource::Gtdb]
            .map(|source| species_call_spanning(gene, minimum, &hits_from(&all_hits, source)))
    });
    // Each identify_sequence_* function returns hits already sorted descending by identity;
    // keep only the top MAX_HITS_PER_SOURCE per reference source (plus the hits the calls
    // need, see `truncate_per_source`), since scanning directories with many AB1 files
    // otherwise accumulates one full (unbounded) hit list per file. Per source, so one
    // database can't crowd the other out.
    truncate_per_source(&mut all_hits, MAX_HITS_PER_SOURCE, gene);

    let (is_susceptible, susceptibility_calls) = susceptibility_from_hits(&all_hits);
    let cut_sites = cut_catalogue_sites(gene, &all_hits, &susceptibility_calls);
    let ncbi_hits = hits_from(&all_hits, RefSource::Ncbi);
    let gtdb_hits = gtdb_hits_for(gene, &all_hits);
    let [species, species_gtdb] = uncut_species.unwrap_or_else(|| {
        [
            species_call_spanning(gene, minimum, &ncbi_hits),
            species_call_spanning(gene, minimum, &gtdb_hits),
        ]
    });
    let identity = species_identity(gene, minimum, &ncbi_hits);
    let identity_gtdb = species_identity(gene, minimum, &gtdb_hits);

    let mut seq_id_hits = all_hits;
    retain_cacheable(&mut seq_id_hits, gene);

    let record = SampleSusceptibilityRecord {
        sample_id,
        gene: gene.map(|g| g.label().to_string()),
        file_name,
        file_path,
        file_created,
        susceptibility_calls,
        species,
        identity,
        species_gtdb,
        identity_gtdb,
        is_susceptible,
        seq_id_hits,
        analysis_version: ANALYSIS_VERSION,
        iupac_alignment: crate::iupac_alignment(),
        poor_read: None,
        mixed_trace: None,
        not_mtbc,
        cut_sites,
    };
    match poor_read {
        Some(reason) => SampleSusceptibilityRecord {
            susceptibility_calls: SusceptibilityCalls::default(),
            species: None,
            identity: None,
            species_gtdb: None,
            identity_gtdb: None,
            is_susceptible: None,
            poor_read: Some(reason),
            not_mtbc: None,
            cut_sites: Vec::new(),
            ..record
        },
        None => record,
    }
}

/// All hits for one AB1 file for the preview's "show alignments below [`MIN_SEQ_ID_IDENTITY`]" request: the top
/// [`MAX_HITS_PER_SOURCE`] per source ([`truncate_per_source`]) without the cache's identity
/// filter, with the poor-read reason. Nothing is cached.
/// Blocking: call from a worker thread.
pub fn analyse_ab1_all_hits(path: &Path) -> Ab1Analysis {
    let Some((_, gene, _, poor_read, _, mut hits)) = align_ab1(path) else {
        return Ab1Analysis::default();
    };
    let not_mtbc = poor_read.is_none().then(|| not_mtbc(gene, &hits)).flatten();
    truncate_per_source(&mut hits, MAX_HITS_PER_SOURCE, gene);
    let cut_sites = poor_read.map_or_else(
        || cut_catalogue_sites(gene, &hits, &susceptibility_from_hits(&hits).1),
        |_| Vec::new(),
    );
    Ab1Analysis {
        hits,
        poor_read,
        not_mtbc,
        cut_sites,
    }
}

/// Put a disk-cached record's hits into the in-memory caches the preview reads from. `stamp`
/// is the stamp the record was stored under (and checked against the file).
fn insert_cached_record(
    canonical_path: PathBuf,
    stamp: (u64, u64),
    record: &SampleSusceptibilityRecord,
) {
    insert_hits(canonical_path, stamp, record_analysis(record));
    if record.gene.as_deref() == Some(Ab1Gene::Rrs16S.label()) && record.poor_read.is_none() {
        insert_16s_hits(&record.sample_id, &record.seq_id_hits);
    }
}

/// The hits and poor-read reason of a record.
fn record_analysis(record: &SampleSusceptibilityRecord) -> Ab1Analysis {
    Ab1Analysis {
        hits: record.seq_id_hits.clone(),
        poor_read: record.poor_read,
        not_mtbc: record.not_mtbc.clone(),
        cut_sites: record.cut_sites.clone(),
    }
}

/// Stores a 16S read's hits for its sample in [`SIXTEEN_S_HITS_CACHE`]. A read without hits is
/// skipped, so it can't replace the hits of another 16S read of the sample.
fn insert_16s_hits(sample_id: &str, hits: &[SeqIdHit]) {
    if !hits.is_empty()
        && let Ok(mut guard) = SIXTEEN_S_HITS_CACHE.write()
    {
        guard.insert(sample_id.to_string(), hits.to_vec());
    }
}

/// Location of the preview disk cache for the `ab1_cache_path` setting, which (as for the scan)
/// may name either a directory or a cache file; in the latter case its directory is used.
/// Falls back to the user cache directory when the setting is empty.
pub fn preview_cache_file(ab1_cache_path: &str) -> PathBuf {
    // Inside a configured directory, or next to a configured cache file.
    scan_cache_file(ab1_cache_path, PREVIEW_CACHE_FILE_NAME).with_file_name(PREVIEW_CACHE_FILE_NAME)
}

/// Loads every still-current row of the scan cache at `cache_file` into [`AB1_SEQ_CACHE`] (and
/// [`SIXTEEN_S_HITS_CACHE`]) in one query, so the preview has the previous scan's results right
/// after startup instead of waiting for the next scan (which may first wait for a Microsynth
/// sync) to walk the tree. A row counts as current when its file still exists with the same
/// mtime and size, and [`cached_record_current`] holds. The database is opened read-only.
/// Returns the number of files loaded. Blocking: call from a worker thread.
pub fn preload_disk_cache(cache_file: &Path) -> usize {
    let Some(cache) = DiskCache::open_existing(cache_file) else {
        return 0;
    };
    let mut loaded = 0;
    for (key, mtime_secs, file_size, record) in cache.load_current() {
        let path = PathBuf::from(&key);
        let meta = std::fs::metadata(&path).ok();
        if meta.is_none()
            || file_stamp(meta.as_ref()) != (mtime_secs, file_size)
            || record.seq_id_hits.is_empty()
            || !cached_record_current(&record)
        {
            continue;
        }
        insert_cached_record(path, (mtime_secs, file_size), &record);
        loaded += 1;
    }
    log::debug!(
        "ab1_preload: {loaded} records from {}",
        cache_file.display()
    );
    loaded
}

/// Results for one AB1 file for the preview panel: from [`AB1_SEQ_CACHE`], otherwise as
/// [`ab1_record`] finds or computes them. Either way the hits end up in [`AB1_SEQ_CACHE`],
/// keyed by canonical path. Blocking: call from a worker thread.
pub fn analyse_ab1_for_preview(
    path: &Path,
    cache_file: &Path,
    scan_cache_files: &[PathBuf],
) -> Ab1Analysis {
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Some(analysis) = std::fs::metadata(path)
        .ok()
        .and_then(|m| cached_hits(&canonical_path, &m))
    {
        log::debug!("ab1_preview: memory cache hit for {}", path.display());
        return analysis;
    }
    ab1_record(path, cache_file, scan_cache_files)
        .map(|record| record_analysis(&record))
        .unwrap_or_default()
}

/// The record of one AB1 file, from the scan caches `scan_cache_files` (opened read-only, only
/// if they exist) or the preview cache `cache_file`, each only while the file's mtime and size
/// are unchanged. Only when none has it does it run [`analyse_ab1_file`] and store the record
/// (cached hits only: [`retain_cacheable`]) in `cache_file`. The
/// hits end up in [`AB1_SEQ_CACHE`] too. `None` if the file can't be read.
/// Blocking: call from a worker thread.
pub(crate) fn ab1_record(
    path: &Path,
    cache_file: &Path,
    scan_cache_files: &[PathBuf],
) -> Option<SampleSusceptibilityRecord> {
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let meta = std::fs::metadata(path).ok();
    let file_created = meta.as_ref().and_then(|m| m.created().ok());
    let (mtime_secs, file_size) = file_stamp(meta.as_ref());
    let stamp = (mtime_secs, file_size);
    let key = canonical_path.to_string_lossy().into_owned();

    for scan_cache_file in scan_cache_files {
        if let Some(cache) = DiskCache::open_existing(scan_cache_file)
            // A current record with no hits counts too: its hits were all below the cache's
            // identity filter, and aligning again would only give the same.
            && let Some(record) = cache.get(&key, mtime_secs, file_size)
            && cached_record_current(&record)
        {
            log::debug!(
                "ab1_record: scan cache hit for {} in {}",
                path.display(),
                scan_cache_file.display()
            );
            insert_cached_record(canonical_path, stamp, &record);
            return Some(record);
        }
    }

    {
        let mut guard = PREVIEW_DISK_CACHE
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.as_ref().is_none_or(|c| c.path() != cache_file) {
            *guard = DiskCache::open(cache_file);
        }
        if let Some(cache) = guard.as_ref()
            && let Some(record) = cache.get(&key, mtime_secs, file_size)
            && cached_record_current(&record)
        {
            log::debug!("ab1_record: disk cache hit for {}", path.display());
            insert_cached_record(canonical_path, stamp, &record);
            return Some(record);
        }
    }

    // Not cached: align without holding the lock, so other previews' cache hits aren't blocked.
    let record = analyse_ab1_file(path, file_created, stamp)?;

    let mut guard = PREVIEW_DISK_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(cache) = guard.as_mut()
        && cache.path() == cache_file
    {
        cache.put(&key, mtime_secs, file_size, &record);
    }
    Some(record)
}

/// The records of `paths` (the reads of one sample), each as [`ab1_record`] gives it: from the
/// scan or preview caches, aligned only on a miss. Files that can't be read are left out.
/// Blocking: call from a worker thread.
pub fn sample_records(
    paths: &[PathBuf],
    cache_file: &Path,
    scan_cache_files: &[PathBuf],
) -> Vec<SampleSusceptibilityRecord> {
    paths
        .iter()
        .filter_map(|path| ab1_record(path, cache_file, scan_cache_files))
        .collect()
}

/// Whether a record passes the report age filter. `0` days means no limit; an unknown
/// creation time always passes, and so does one after `now` (a file server's clock running
/// ahead), as in the scan's age filter.
pub fn within_report_age(created: Option<SystemTime>, max_age_days: u32, now: SystemTime) -> bool {
    if max_age_days == 0 {
        return true;
    }
    let max_age = Duration::from_secs(u64::from(max_age_days) * 86_400);
    created.is_none_or(|created| {
        now.duration_since(created)
            .map_or(true, |age| age <= max_age)
    })
}

/// The columns of [`write_ab1_csv`], one per cell of [`ab1_csv_row`].
pub(crate) const AB1_CSV_HEADER: [&str; 69] = [
    "file_name",
    "sample_id",
    "gene",
    "overall_susceptible",
    "species",
    "identity_pct",
    "erm41_position_28",
    "erm41_lof_snp_calls",
    "erm41_susceptible",
    "rrl_position_2058_2059",
    "rrl_snp_calls",
    "rrl_susceptible",
    "rrs_snp_calls",
    "rrs_susceptible",
    "rrs3end_position_1248",
    "rrs3end_snp_calls",
    "rrs3end_susceptible",
    "pnca_snp_calls",
    "pnca_susceptible",
    "file_created",
    "rpob_snp_calls",
    "rpob_susceptible",
    "rpob_species_validated",
    "species_gtdb",
    "identity_gtdb_pct",
    "rrs_mtb_snp_calls",
    "rrs_mtb_susceptible",
    "rrs_mtb_species_validated",
    "rrl_mtb_snp_calls",
    "rrl_mtb_susceptible",
    "rrl_mtb_species_validated",
    "warning",
    "cut_sites",
    "mixed_trace_sites",
    "differences",
    "aligned_bp",
    "differences_gtdb",
    "aligned_bp_gtdb",
    "inha_snp_calls",
    "inha_susceptible",
    "inha_species_validated",
    "katg_snp_calls",
    "katg_susceptible",
    "katg_species_validated",
    "rv0678_snp_calls",
    "rv0678_susceptible",
    "rv0678_species_validated",
    "atpe_snp_calls",
    "atpe_susceptible",
    "atpe_species_validated",
    "etha_snp_calls",
    "etha_susceptible",
    "etha_species_validated",
    "ddn_snp_calls",
    "ddn_susceptible",
    "ddn_species_validated",
    "embb_snp_calls",
    "embb_susceptible",
    "embb_species_validated",
    "gyra_snp_calls",
    "gyra_susceptible",
    "gyra_species_validated",
    "rpsl_snp_calls",
    "rpsl_susceptible",
    "rpsl_species_validated",
    "tlya_snp_calls",
    "tlya_susceptible",
    "tlya_species_validated",
    "ungraded_cut_sites",
];

/// One record's row of [`write_ab1_csv`], under [`AB1_CSV_HEADER`].
pub(crate) fn ab1_csv_row(rec: &SampleSusceptibilityRecord) -> [String; 69] {
    let file_created = rec
        .file_created
        .map(system_time_to_iso8601)
        .unwrap_or_default();

    let erm41_pos = rec
        .susceptibility_calls
        .erm41
        .position_28
        .map(|p| p.to_string())
        .unwrap_or_default();
    let erm41_sus = fmt_susceptible(rec.susceptibility_calls.erm41.is_susceptible);
    let erm41_lof = snp_calls_str(
        rec.susceptibility_calls
            .erm41
            .lof_snp_calls
            .iter()
            .map(|s| (s.ref_pos, s.report_tag())),
    );

    let rrl_pos = rec
        .susceptibility_calls
        .rrl
        .position_2058_2059
        .map(|p| p.to_string())
        .unwrap_or_default();
    let rrl_sus = fmt_susceptible(rec.susceptibility_calls.rrl.is_susceptible);
    let rrl_snps = snp_calls_str(
        rec.susceptibility_calls
            .rrl
            .snp_calls
            .iter()
            .map(|s| (s.ref_pos, s.report_tag())),
    );

    let rrs_sus = fmt_susceptible(rec.susceptibility_calls.rrs.is_susceptible);
    let rrs_snps = snp_calls_str(
        rec.susceptibility_calls
            .rrs
            .snp_calls
            .iter()
            .map(|s| (s.ref_pos, s.report_tag())),
    );

    let rrs3end_pos = rec
        .susceptibility_calls
        .rrs3end
        .position_1248
        .map(|p| p.to_string())
        .unwrap_or_default();
    let rrs3end_sus = fmt_susceptible(rec.susceptibility_calls.rrs3end.is_susceptible);
    let rrs3end_snps = snp_calls_str(
        rec.susceptibility_calls
            .rrs3end
            .snp_calls
            .iter()
            .map(|s| (s.ref_pos, s.report_tag())),
    );

    let pnca_sus = fmt_susceptible(rec.susceptibility_calls.pnca.is_susceptible);
    let pnca_snps = pnca_snp_calls_str(&rec.susceptibility_calls.pnca.snp_calls);

    let rpob = &rec.susceptibility_calls.rpob;
    let rpob_sus = fmt_susceptible(rpob.is_susceptible);
    let rpob_snps = rpob_snp_calls_str(&rpob.snp_calls);
    // Only meaningful when rifampicin calls were made at all.
    let rpob_validated = fmt_species_validated(!rpob.snp_calls.is_empty(), rpob.species_validated);

    let rrs_mtb = &rec.susceptibility_calls.rrs_mtb;
    let rrs_mtb_sus = fmt_susceptible(rrs_mtb.is_susceptible);
    let rrs_mtb_snps = snp_calls_str(
        rrs_mtb
            .snp_calls
            .iter()
            .map(|s| (s.ref_pos, s.report_tag())),
    );
    let rrs_mtb_validated =
        fmt_species_validated(!rrs_mtb.snp_calls.is_empty(), rrs_mtb.species_validated);

    let rrl_mtb = &rec.susceptibility_calls.rrl_mtb;
    let rrl_mtb_sus = fmt_susceptible(rrl_mtb.is_susceptible);
    let rrl_mtb_snps = snp_calls_str(
        rrl_mtb
            .snp_calls
            .iter()
            .map(|s| (s.ref_pos, s.report_tag())),
    );
    let rrl_mtb_validated =
        fmt_species_validated(!rrl_mtb.snp_calls.is_empty(), rrl_mtb.species_validated);

    let [
        (inha_snps, inha_sus, inha_validated),
        (katg_snps, katg_sus, katg_validated),
        (rv0678_snps, rv0678_sus, rv0678_validated),
        (atpe_snps, atpe_sus, atpe_validated),
        (etha_snps, etha_sus, etha_validated),
        (ddn_snps, ddn_sus, ddn_validated),
        (embb_snps, embb_sus, embb_validated),
        (gyra_snps, gyra_sus, gyra_validated),
        (rpsl_snps, rpsl_sus, rpsl_validated),
        (tlya_snps, tlya_sus, tlya_validated),
    ] = [
        &rec.susceptibility_calls.inha,
        &rec.susceptibility_calls.katg,
        &rec.susceptibility_calls.rv0678,
        &rec.susceptibility_calls.atpe,
        &rec.susceptibility_calls.etha,
        &rec.susceptibility_calls.ddn,
        &rec.susceptibility_calls.embb,
        &rec.susceptibility_calls.gyra,
        &rec.susceptibility_calls.rpsl,
        &rec.susceptibility_calls.tlya,
    ]
    .map(cds_csv_cells);

    let overall = fmt_susceptible(rec.is_susceptible);
    // The graded sites the read stopped short of, the note behind the `warning` cell.
    let cut_sites = rec.cut_sites.join(", ");
    // And the listed sites a susceptible verdict passed over, which carry no warning: the
    // verdict was given, so there is nothing to repeat, only something to see.
    let ungraded_cut_sites = rec.ungraded_cut_sites().join(", ");
    let mixed_trace_sites = rec
        .mixed_trace
        .map(|m| m.sites.to_string())
        .unwrap_or_default();
    let [
        (differences, aligned_bp),
        (differences_gtdb, aligned_bp_gtdb),
    ] = [RefSource::Ncbi, RefSource::Gtdb].map(|source| {
        rec.alignment_counts(source)
            .map(|c| (c.differences.to_string(), c.aligned_bp.to_string()))
            .unwrap_or_default()
    });

    [
        rec.file_name.as_str(),
        rec.sample_id.as_str(),
        rec.gene.as_deref().unwrap_or(""),
        overall.as_str(),
        rec.species.as_deref().unwrap_or(""),
        &rec.identity
            .map(|i| format!("{:.1}", i))
            .unwrap_or_default(),
        erm41_pos.as_str(),
        erm41_lof.as_str(),
        erm41_sus.as_str(),
        rrl_pos.as_str(),
        rrl_snps.as_str(),
        rrl_sus.as_str(),
        rrs_snps.as_str(),
        rrs_sus.as_str(),
        rrs3end_pos.as_str(),
        rrs3end_snps.as_str(),
        rrs3end_sus.as_str(),
        pnca_snps.as_str(),
        pnca_sus.as_str(),
        file_created.as_str(),
        rpob_snps.as_str(),
        rpob_sus.as_str(),
        rpob_validated,
        rec.species_gtdb.as_deref().unwrap_or(""),
        &rec.identity_gtdb
            .map(|i| format!("{:.1}", i))
            .unwrap_or_default(),
        rrs_mtb_snps.as_str(),
        rrs_mtb_sus.as_str(),
        rrs_mtb_validated,
        rrl_mtb_snps.as_str(),
        rrl_mtb_sus.as_str(),
        rrl_mtb_validated,
        rec.warnings().join(" ").as_str(),
        cut_sites.as_str(),
        mixed_trace_sites.as_str(),
        differences.as_str(),
        aligned_bp.as_str(),
        differences_gtdb.as_str(),
        aligned_bp_gtdb.as_str(),
        inha_snps.as_str(),
        inha_sus.as_str(),
        inha_validated,
        katg_snps.as_str(),
        katg_sus.as_str(),
        katg_validated,
        rv0678_snps.as_str(),
        rv0678_sus.as_str(),
        rv0678_validated,
        atpe_snps.as_str(),
        atpe_sus.as_str(),
        atpe_validated,
        etha_snps.as_str(),
        etha_sus.as_str(),
        etha_validated,
        ddn_snps.as_str(),
        ddn_sus.as_str(),
        ddn_validated,
        embb_snps.as_str(),
        embb_sus.as_str(),
        embb_validated,
        gyra_snps.as_str(),
        gyra_sus.as_str(),
        gyra_validated,
        rpsl_snps.as_str(),
        rpsl_sus.as_str(),
        rpsl_validated,
        tlya_snps.as_str(),
        tlya_sus.as_str(),
        tlya_validated,
        ungraded_cut_sites.as_str(),
    ]
    .map(str::to_owned)
}

/// Write `records` to a CSV file at `out_path`.
///
/// Filters the same way [`super::build_report_pdf`] does: `gene` must be known, the best
/// identity of either reference source ([`SampleSusceptibilityRecord::best_identity`]) must
/// meet [`MIN_SEQ_ID_IDENTITY`], and `file_created` (when known) must fall within
/// `report_max_age_days` (see [`within_report_age`]).
///
/// Columns: [`AB1_CSV_HEADER`]. `species`/`identity_pct` are the NCBI call; later additions
/// (rpoB, GTDB, Mtb rrs) are appended so existing column positions stay stable.
pub fn write_ab1_csv(
    records: &[SampleSusceptibilityRecord],
    out_path: &std::path::Path,
    report_max_age_days: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::now();

    let mut wtr = csv::Writer::from_writer(Vec::new());

    wtr.write_record(AB1_CSV_HEADER)?;

    for rec in records {
        if !rec.is_listed() {
            continue;
        }
        if !within_report_age(rec.file_created, report_max_age_days, now) {
            continue;
        }

        wtr.write_record(ab1_csv_row(rec))?;
    }

    let bytes = wtr.into_inner().map_err(|e| e.into_error())?;
    write_file_atomic(out_path, &bytes)?;
    Ok(())
}

/// Write records that flag a rare resistance mutation (`is_susceptible_rare == Some(false)` for
/// rrl, rrs or rrs3end, or a resistant Mtb rrs or rrl call) to `out_path`. Same leading columns as `write_ab1_csv` plus
/// `rrl_susceptible_rare` and `rrs_susceptible_rare`, then `file_created, species_gtdb,
/// identity_gtdb_pct, rrs3end_snp_calls, rrs3end_susceptible_rare, rrs_mtb_snp_calls,
/// rrs_mtb_susceptible, rrl_mtb_snp_calls, rrl_mtb_susceptible, rrl_mtb_species_validated,
/// warning, rrs_mtb_species_validated`
/// (later additions appended so existing column positions stay stable).
///
/// Filters like [`write_ab1_csv`]: known gene, best identity ≥ [`MIN_SEQ_ID_IDENTITY`], and
/// `file_created` (when known) within `report_max_age_days`. When no record qualifies, an
/// existing file at `out_path` is removed, so it never shows an earlier scan's mutations.
pub fn write_rare_mutations_csv(
    records: &[SampleSusceptibilityRecord],
    out_path: &std::path::Path,
    report_max_age_days: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::now();
    let rare: Vec<&SampleSusceptibilityRecord> = records
        .iter()
        .filter(|rec| {
            let calls = &rec.susceptibility_calls;
            rec.gene.is_some()
                && rec
                    .best_identity()
                    .is_some_and(|i| i >= MIN_SEQ_ID_IDENTITY)
                && within_report_age(rec.file_created, report_max_age_days, now)
                && (calls.rrl.is_susceptible_rare == Some(false)
                    || calls.rrs.is_susceptible_rare == Some(false)
                    || calls.rrs3end.is_susceptible_rare == Some(false)
                    || calls.rrs_mtb.is_susceptible == Some(false)
                    || calls.rrl_mtb.is_susceptible == Some(false))
        })
        .collect();

    if rare.is_empty() {
        return Ok(remove_file_if_exists(out_path)?);
    }

    let mut wtr = csv::Writer::from_writer(Vec::new());

    wtr.write_record([
        "file_name",
        "sample_id",
        "gene",
        "overall_susceptible",
        "species",
        "identity_pct",
        "erm41_position_28",
        "erm41_lof_snp_calls",
        "erm41_susceptible",
        "rrl_position_2058_2059",
        "rrl_snp_calls",
        "rrl_susceptible",
        "rrl_susceptible_rare",
        "rrs_snp_calls",
        "rrs_susceptible",
        "rrs_susceptible_rare",
        "file_created",
        "species_gtdb",
        "identity_gtdb_pct",
        "rrs3end_snp_calls",
        "rrs3end_susceptible_rare",
        "rrs_mtb_snp_calls",
        "rrs_mtb_susceptible",
        "rrl_mtb_snp_calls",
        "rrl_mtb_susceptible",
        "rrl_mtb_species_validated",
        "warning",
        "rrs_mtb_species_validated",
    ])?;

    for rec in &rare {
        let rrl_rare = rec.susceptibility_calls.rrl.is_susceptible_rare;
        let rrs_rare = rec.susceptibility_calls.rrs.is_susceptible_rare;

        let file_created = rec
            .file_created
            .map(system_time_to_iso8601)
            .unwrap_or_default();

        let erm41_pos = rec
            .susceptibility_calls
            .erm41
            .position_28
            .map(|p| p.to_string())
            .unwrap_or_default();
        let erm41_sus = fmt_susceptible(rec.susceptibility_calls.erm41.is_susceptible);
        let erm41_lof = snp_calls_str(
            rec.susceptibility_calls
                .erm41
                .lof_snp_calls
                .iter()
                .map(|s| (s.ref_pos, s.report_tag())),
        );

        let rrl_pos = rec
            .susceptibility_calls
            .rrl
            .position_2058_2059
            .map(|p| p.to_string())
            .unwrap_or_default();
        let rrl_sus = fmt_susceptible(rec.susceptibility_calls.rrl.is_susceptible);
        let rrl_sus_rare = fmt_susceptible(rrl_rare);
        let rrl_snps = snp_calls_str(
            rec.susceptibility_calls
                .rrl
                .snp_calls
                .iter()
                .map(|s| (s.ref_pos, s.report_tag())),
        );

        let rrs_sus = fmt_susceptible(rec.susceptibility_calls.rrs.is_susceptible);
        let rrs_sus_rare = fmt_susceptible(rrs_rare);
        let rrs_snps = snp_calls_str(
            rec.susceptibility_calls
                .rrs
                .snp_calls
                .iter()
                .map(|s| (s.ref_pos, s.report_tag())),
        );

        let rrs3end_sus_rare =
            fmt_susceptible(rec.susceptibility_calls.rrs3end.is_susceptible_rare);
        let rrs3end_snps = snp_calls_str(
            rec.susceptibility_calls
                .rrs3end
                .snp_calls
                .iter()
                .map(|s| (s.ref_pos, s.report_tag())),
        );

        let rrs_mtb = &rec.susceptibility_calls.rrs_mtb;
        let rrs_mtb_sus = fmt_susceptible(rrs_mtb.is_susceptible);
        let rrs_mtb_snps = snp_calls_str(
            rrs_mtb
                .snp_calls
                .iter()
                .map(|s| (s.ref_pos, s.report_tag())),
        );

        let rrl_mtb = &rec.susceptibility_calls.rrl_mtb;
        let rrl_mtb_sus = fmt_susceptible(rrl_mtb.is_susceptible);
        let rrl_mtb_snps = snp_calls_str(
            rrl_mtb
                .snp_calls
                .iter()
                .map(|s| (s.ref_pos, s.report_tag())),
        );
        let rrl_mtb_validated =
            fmt_species_validated(!rrl_mtb.snp_calls.is_empty(), rrl_mtb.species_validated);
        let rrs_mtb_validated =
            fmt_species_validated(!rrs_mtb.snp_calls.is_empty(), rrs_mtb.species_validated);

        let overall = fmt_susceptible(rec.is_susceptible);

        wtr.write_record([
            rec.file_name.as_str(),
            rec.sample_id.as_str(),
            rec.gene.as_deref().unwrap_or(""),
            overall.as_str(),
            rec.species.as_deref().unwrap_or(""),
            &rec.identity
                .map(|i| format!("{:.1}", i))
                .unwrap_or_default(),
            erm41_pos.as_str(),
            erm41_lof.as_str(),
            erm41_sus.as_str(),
            rrl_pos.as_str(),
            rrl_snps.as_str(),
            rrl_sus.as_str(),
            rrl_sus_rare.as_str(),
            rrs_snps.as_str(),
            rrs_sus.as_str(),
            rrs_sus_rare.as_str(),
            file_created.as_str(),
            rec.species_gtdb.as_deref().unwrap_or(""),
            &rec.identity_gtdb
                .map(|i| format!("{:.1}", i))
                .unwrap_or_default(),
            rrs3end_snps.as_str(),
            rrs3end_sus_rare.as_str(),
            rrs_mtb_snps.as_str(),
            rrs_mtb_sus.as_str(),
            rrl_mtb_snps.as_str(),
            rrl_mtb_sus.as_str(),
            rrl_mtb_validated,
            rec.susceptibility_calls.warnings().join(" ").as_str(),
            rrs_mtb_validated,
        ])?;
    }

    let bytes = wtr.into_inner().map_err(|e| e.into_error())?;
    write_file_atomic(out_path, &bytes)?;
    Ok(())
}

/// Renders a susceptibility verdict for CSV output: `"susceptible"`, `"resistant"`, or empty
/// for `None` (unknown).
fn fmt_susceptible(v: Option<bool>) -> String {
    match v {
        Some(true) => "susceptible".to_string(),
        Some(false) => "resistant".to_string(),
        None => String::new(),
    }
}

/// A `*_species_validated` CSV cell: `"true"` or `"false"`, empty when no calls were made.
fn fmt_species_validated(has_calls: bool, validated: bool) -> &'static str {
    match (has_calls, validated) {
        (false, _) => "",
        (true, true) => "true",
        (true, false) => "false",
    }
}

/// Joins the call tags of `(ref_pos, call_tag)` pairs into a comma-separated CSV cell, e.g.
/// `"A2059G (clarithromycin, E.coli: A2059G), C1483?"`. Calls with an empty tag (`report_tag`:
/// wild type, and uncovered rrs / rrl positions) are omitted.
fn snp_calls_str(calls: impl Iterator<Item = (usize, String)>) -> String {
    calls
        .map(|(_, tag)| tag)
        .filter(|tag| !tag.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The calls, verdict and species check of one WHO-catalogue coding gene (inhA, katG) for the
/// CSV, in the order of their columns.
fn cds_csv_cells(calls: &CdsSusceptibilityCalls) -> (String, String, &'static str) {
    (
        pnca_snp_calls_str(&calls.snp_calls),
        fmt_susceptible(calls.is_susceptible),
        fmt_species_validated(!calls.snp_calls.is_empty(), calls.species_validated),
    )
}

/// Joins pncA calls with a non-empty [`call_tag`](super::pnca::PncaSnpCall::call_tag) into a
/// semicolon-separated CSV cell, e.g. `"p.Ala102Pro: (pyrazinamide, Assoc w R)"`. Sites matching
/// wildtype (empty tag) are omitted. inhA and katG calls are the same type and use it too.
fn pnca_snp_calls_str(calls: &[super::pnca::PncaSnpCall]) -> String {
    calls
        .iter()
        .filter(|c| !c.call_tag().is_empty())
        .map(|c| format!("{}: {}", c.site_label(), c.call_tag()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The rpoB calls for the CSV "Calls" column, `<site>: <tag>` separated by `; `; calls without
/// a tag are left out.
fn rpob_snp_calls_str(calls: &[super::rpob::RpobSnpCall]) -> String {
    calls
        .iter()
        .filter(|c| !c.call_tag().is_empty())
        .map(|c| format!("{}: {}", c.site_label(), c.call_tag()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Format a `SystemTime` as `YYYY-MM-DDTHH:MM:SSZ` without any external crate.
fn system_time_to_iso8601(t: std::time::SystemTime) -> String {
    use std::time::UNIX_EPOCH;
    let Ok(dur) = t.duration_since(UNIX_EPOCH) else {
        return String::new();
    };
    let secs = dur.as_secs();

    let s = secs % 60;
    let m = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    let days = (secs / 86400) as u32;

    // Days since 1970-01-01 → Gregorian date (proleptic, ignoring leap seconds)
    let (year, month, day) = days_to_ymd(days);

    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Converts days since the Unix epoch (1970-01-01) to a proleptic Gregorian `(year, month,
/// day)`, ignoring leap seconds, via the standard Julian Day Number algorithm.
fn days_to_ymd(days: u32) -> (u32, u32, u32) {
    // Algorithm: Julian Day Number from Unix epoch, then Gregorian conversion
    // Unix epoch = JDN 2440588
    let jdn = days + 2_440_588;
    let a = jdn + 32044;
    let b = (4 * a + 3) / 146097;
    let c = a - (146097 * b) / 4;
    let d = (4 * c + 3) / 1461;
    let e = c - (1461 * d) / 4;
    let m = (5 * e + 2) / 153;
    let day = e - (153 * m + 2) / 5 + 1;
    let month = m + 3 - 12 * (m / 10);
    let year = 100 * b + d - 4800 + m / 10;
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read overhanging its reference aligns as pure-insertion columns, which carry no
    /// reference base. They are outside `ref_span` and outside `identity`, so they are outside
    /// the difference count as well: `100.0 % (0/4)`, never `100.0 % (3/4)`. Until the read's
    /// ends stopped being trimmed against the reference (`ANALYSIS_VERSION` 95) such columns
    /// were peeled off before anything counted them, which hid the inconsistency.
    #[test]
    fn alignment_counts_leave_out_the_read_s_overhang() {
        let overhang = SeqIdHit {
            aligned_query: b"ACGTTTT".to_vec(),
            aligned_ref: b"ACGT---".to_vec(),
            ..hit("Mycobacterium kansasii", 100.0)
        };
        let counts = AlignmentCounts::of(&overhang);
        assert_eq!((counts.differences, counts.aligned_bp), (0, 4));

        // A gap against a reference base is a deletion, and still a difference.
        let deletion = SeqIdHit {
            aligned_query: b"AC-T".to_vec(),
            aligned_ref: b"ACGT".to_vec(),
            ..hit("Mycobacterium kansasii", 75.0)
        };
        let counts = AlignmentCounts::of(&deletion);
        assert_eq!((counts.differences, counts.aligned_bp), (1, 4));
    }

    #[test]
    fn alignment_counts_belong_to_the_identity_shown() {
        let read = b"ACGT".repeat(50);
        let with = |source, identity, query: Vec<u8>, reference: Vec<u8>| SeqIdHit {
            source,
            aligned_query: query,
            aligned_ref: reference,
            ..hit("Mycobacterium kansasii", identity)
        };
        // NCBI: a mismatch, a deleted and an inserted base. The insertion carries no reference
        // base, so it is outside `ref_span`, outside `identity` and outside the difference count
        // ([`alignment_counts_leave_out_the_read_s_overhang`]): two differences, not three.
        let (mut query, mut reference) = (read.clone(), read.clone());
        query[10] = b'N';
        query[20] = b'-';
        reference[30] = b'-';
        let mut record = record_from_hits(
            "1".to_owned(),
            Some(Ab1Gene::Hsp65),
            "1_hsp65.ab1".to_owned(),
            PathBuf::new(),
            None,
            None,
            vec![
                with(RefSource::Gtdb, 100.0, read.clone(), read.clone()),
                with(RefSource::Ncbi, 98.5, query, reference),
            ],
        );
        let counts = |differences, aligned_bp| {
            Some(AlignmentCounts {
                differences,
                aligned_bp,
            })
        };
        assert_eq!(record.alignment_counts(RefSource::Ncbi), counts(2, 199));
        assert_eq!(record.alignment_counts(RefSource::Gtdb), counts(0, 200));
        assert_eq!(csv_cell(&record, "differences"), "2");
        assert_eq!(csv_cell(&record, "aligned_bp"), "199");
        assert_eq!(csv_cell(&record, "differences_gtdb"), "0");
        assert_eq!(csv_cell(&record, "aligned_bp_gtdb"), "200");
        assert_eq!(
            crate::pdf_alignment_text(&record, RefSource::Ncbi).as_deref(),
            Some("98.5 % (2/199)")
        );

        // The hit behind the identity isn't stored: no counts of another one.
        record.identity = Some(95.0);
        assert_eq!(record.alignment_counts(RefSource::Ncbi), None);
        assert_eq!(csv_cell(&record, "differences"), "");
        assert_eq!(crate::pdf_alignment_text(&record, RefSource::Ncbi), None);
    }

    #[test]
    fn scan_indexes_every_read_of_a_sample() {
        // Lab numbers no other test uses: the index is shared by all tests.
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for (dir, name) in [
            (&one, "2019900018 LC1_Mbak14.ab1"),
            (&one, "2019900018 rpoB_F.ab1"),
            (&one, "2019900019 hsp65.ab1"),
            (&two, "2019900018 hsp65.ab1"),
            (&one, "QC_rpoB.ab1"),
        ] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        let sub = two.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        scan_ab1_directory(one.path().to_path_buf(), None, 0);
        scan_ab1_directory(two.path().to_path_buf(), None, 0);

        let names = |found: Option<(PathBuf, Vec<PathBuf>)>| {
            let (dir, reads) = found.unwrap();
            let names: Vec<String> = reads
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            (dir, names)
        };
        // The scan directory holding the folder wins.
        let (dir, reads) = names(sample_reads_in_scan("2019900018", one.path()));
        assert_eq!(dir, one.path().canonicalize().unwrap());
        assert_eq!(
            reads,
            ["2019900018 LC1_Mbak14.ab1", "2019900018 rpoB_F.ab1"]
        );
        let (dir, reads) = names(sample_reads_in_scan("2019900018", &sub));
        assert_eq!(dir, two.path().canonicalize().unwrap());
        assert_eq!(reads, ["2019900018 hsp65.ab1"]);
        // Only one scan directory knows the sample: that one, whatever the folder.
        let (dir, _) = names(sample_reads_in_scan("2019900019", &sub));
        assert_eq!(dir, one.path().canonicalize().unwrap());
        assert!(sample_reads_in_scan("2019900020", one.path()).is_none());
    }

    #[test]
    fn write_file_atomic_replaces_the_file_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("report.pdf");
        write_file_atomic(&path, b"old").unwrap();
        write_file_atomic(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["report.pdf"]);
    }

    #[test]
    fn write_file_atomic_failure_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.pdf");
        std::fs::write(&path, b"old").unwrap();
        // A directory at the temp path makes the write fail before the rename.
        let tmp = dir
            .path()
            .join(format!("report.pdf.{}.tmp", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        assert!(write_file_atomic(&path, b"new").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn remove_file_if_exists_ignores_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gone.pdf");
        remove_file_if_exists(&path).unwrap();
        std::fs::write(&path, b"x").unwrap();
        remove_file_if_exists(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn missing_configured_directories_are_created() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("missing").join("cache-dir");
        let setting = dir.to_string_lossy();

        let cache = scan_cache_file(&setting, SCAN_CACHE_FILE_NAME);
        assert_eq!(cache, dir.join(SCAN_CACHE_FILE_NAME));
        assert_eq!(
            preview_cache_file(&setting),
            dir.join(PREVIEW_CACHE_FILE_NAME)
        );
        assert!(DiskCache::open(&cache).is_some());
        assert!(dir.is_dir());

        let csv_dir = tmp.path().join("reports").join("csv");
        let csv = configured_output_file(&csv_dir.to_string_lossy(), "r.csv", &["csv"]);
        assert_eq!(csv, csv_dir.join("r.csv"));
        write_ab1_csv(&[], &csv, 0).unwrap();
        assert!(csv.is_file());
    }

    #[test]
    fn configured_path_with_a_file_extension_names_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("sub").join("my.SQLite");
        let setting = file.to_string_lossy();

        assert_eq!(scan_cache_file(&setting, SCAN_CACHE_FILE_NAME), file);
        assert_eq!(
            preview_cache_file(&setting),
            file.with_file_name(PREVIEW_CACHE_FILE_NAME)
        );
        let json = tmp.path().join("old.json");
        assert_eq!(
            scan_cache_file(&json.to_string_lossy(), SCAN_CACHE_FILE_NAME),
            tmp.path().join("old.sqlite")
        );
    }

    #[test]
    fn erm41_gtdb_call_mirrors_ref_erm41_hits() {
        use super::super::DESC_ABSCESSUS;
        let mut ncbi = hit(DESC_ABSCESSUS, 99.5);
        ncbi.source = RefSource::Ncbi;
        let hits = vec![ncbi, hit("Mycobacterium kansasii", 99.9)];
        let gtdb = gtdb_hits_for(Some(Ab1Gene::Erm41), &hits);
        assert_eq!(
            species_call(Some(Ab1Gene::Erm41), &gtdb).as_deref(),
            Some(DESC_ABSCESSUS)
        );
        assert_eq!(gtdb.first().map(|h| h.identity), Some(99.5));
        // Other genes keep their own GTDB hits.
        let gtdb = gtdb_hits_for(Some(Ab1Gene::Hsp65), &hits);
        assert_eq!(gtdb.first().map(|h| h.identity), Some(99.9));
    }

    #[test]
    fn test_system_time_to_iso8601() {
        use std::time::{Duration, UNIX_EPOCH};
        // 2024-01-15T00:00:00Z = 1705276800 seconds since epoch
        let t = UNIX_EPOCH + Duration::from_secs(1_705_276_800);
        assert_eq!(system_time_to_iso8601(t), "2024-01-15T00:00:00Z");
    }

    fn hit(description: &str, identity: f32) -> SeqIdHit {
        SeqIdHit {
            accession: "X".to_string(),
            description: description.to_string(),
            source: RefSource::Gtdb,
            identity,
            is_reverse: false,
            rrl_snp_calls: Vec::new(),
            rrs_snp_calls: Vec::new(),
            rrs_snp_calls_3end: Vec::new(),
            rrs_mtb_snp_calls: Vec::new(),
            rrl_mtb_snp_calls: Vec::new(),
            erm41_snp_calls: Vec::new(),
            pnca_snp_calls: Vec::new(),
            inha_snp_calls: Vec::new(),
            katg_snp_calls: Vec::new(),
            rv0678_snp_calls: Vec::new(),
            atpe_snp_calls: Vec::new(),
            etha_snp_calls: Vec::new(),
            ddn_snp_calls: Vec::new(),
            embb_snp_calls: Vec::new(),
            gyra_snp_calls: Vec::new(),
            rpsl_snp_calls: Vec::new(),
            tlya_snp_calls: Vec::new(),
            rpob_snp_calls: Vec::new(),
            aligned_query: Vec::new(),
            // Long enough to count for species calls (`MIN_SPECIES_SPAN`).
            aligned_ref: vec![b'A'; 500],
            ref_start: 0,
            query_start: 0,
            erm41_position_28_opt: None,
            rrs3end_position_1248_opt: None,
            rrs_position_403_opt: None,
            rrl_position_2058_2059_opt: None,
            rrl_hidden_peak_opt: None,
        }
    }

    #[test]
    fn short_hits_do_not_name_species() {
        let spanned = |description: &str, identity: f32, span: usize| SeqIdHit {
            aligned_ref: vec![b'A'; span],
            ..hit(description, identity)
        };
        for gene in [
            Ab1Gene::RpoB(RpoBRegion::Ntm),
            Ab1Gene::Rrs16S,
            Ab1Gene::Hsp65,
            Ab1Gene::Rrl,
        ] {
            let minimum = min_species_span(Some(gene));
            let short = spanned("Mycobacterium gordonae", 100.0, minimum - 1);
            let long = spanned("Mycobacterium kansasii", 99.0, minimum);
            // A short perfect hit is passed over for the best one that spans enough.
            let call = species_call(Some(gene), &[&short, &long]);
            assert!(
                call.as_deref().is_some_and(|c| c.contains("kansasii")),
                "{gene:?}: {call:?}"
            );
            assert_eq!(
                species_call(Some(gene), &[&short]),
                Some(no_species_span(minimum)),
                "{gene:?}"
            );
            assert_eq!(
                species_identity(Some(gene), min_species_span(Some(gene)), &[&short, &long]),
                Some(99.0)
            );
            assert_eq!(
                species_identity(Some(gene), min_species_span(Some(gene)), &[&short]),
                Some(100.0)
            );
        }
        // The 5'-part 16S assay is read out far past the generic minimum.
        assert_eq!(min_species_span(Some(Ab1Gene::Rrs16S)), 400);
        assert_eq!(min_species_span(Some(Ab1Gene::Hsp65)), MIN_SPECIES_SPAN);
    }

    #[test]
    fn partial_hits_do_not_name_species_of_full_length_pools() {
        let spanned = |description: &str, identity: f32, span: usize| SeqIdHit {
            aligned_ref: vec![b'A'; span],
            ..hit(description, identity)
        };
        // Covers 500 of the 800 bases the full-length reference covers, and so is dropped by
        // the coverage rule, not by the span minimum (400 for 16S, 100 for the rest).
        let partial = spanned("Mycobacterium gordonae", 100.0, 500);
        let full = spanned("Mycobacterium kansasii", 99.0, 800);
        // Just within and just outside the share of the longest span (80 % of 800 = 640).
        let nearly = spanned("Mycobacterium gordonae", 100.0, 640);
        let short_of = spanned("Mycobacterium gordonae", 100.0, 630);
        // Long but too distant to set the span measured against.
        let distant = spanned("Mycobacterium tuberculosis", 90.0, 2000);
        for gene in [
            Ab1Gene::Erm41,
            Ab1Gene::Rrs16S,
            Ab1Gene::Rrs3End,
            Ab1Gene::Rrl,
        ] {
            let call = species_call(Some(gene), &[&partial, &full, &distant]);
            assert!(
                call.as_deref().is_some_and(|c| c.contains("kansasii")),
                "{gene:?}: {call:?}"
            );
            assert_eq!(
                species_identity(
                    Some(gene),
                    min_species_span(Some(gene)),
                    &[&partial, &full, &distant]
                ),
                Some(99.0),
                "{gene:?}"
            );
            let call = species_call(Some(gene), &[&nearly, &full]);
            assert!(
                call.as_deref().is_some_and(|c| c.contains("gordonae")),
                "{gene:?}: {call:?}"
            );
            let call = species_call(Some(gene), &[&short_of, &full]);
            assert!(
                call.as_deref().is_some_and(|c| c.contains("kansasii")),
                "{gene:?}: {call:?}"
            );
        }
        // Many species have only partial NCBI records of these genes: the best hit counts.
        for gene in [Ab1Gene::Hsp65, Ab1Gene::RpoB(RpoBRegion::Ntm)] {
            let call = species_call(Some(gene), &[&partial, &full]);
            assert!(
                call.as_deref().is_some_and(|c| c.contains("gordonae")),
                "{gene:?}: {call:?}"
            );
            assert_eq!(
                species_identity(Some(gene), min_species_span(Some(gene)), &[&partial, &full]),
                Some(100.0)
            );
        }
    }

    #[test]
    fn weak_best_hit_names_no_species() {
        for gene in [
            Ab1Gene::RpoB(RpoBRegion::Ntm),
            Ab1Gene::Rrs16S,
            Ab1Gene::Rrs3End,
            Ab1Gene::Hsp65,
        ] {
            let weak = hit("Mycobacterium phocaicum", MIN_SEQ_ID_IDENTITY - 0.1);
            assert_eq!(
                species_call(Some(gene), &[&weak]).as_deref(),
                Some(NO_SPECIES_MATCH),
                "{gene:?}"
            );
            assert_eq!(species_call(Some(gene), &[]), None, "{gene:?}");
        }
        let enough = hit("Mycobacterium phocaicum", MIN_SEQ_ID_IDENTITY);
        assert_eq!(
            species_call(Some(Ab1Gene::RpoB(RpoBRegion::Ntm)), &[&enough]).as_deref(),
            Some("Mycobacterium phocaicum")
        );
        assert!(NO_SPECIES_MATCH.contains(&format!("{MIN_SEQ_ID_IDENTITY:.0}%")));
    }

    #[test]
    fn species_named_by_group_over_covering_hits() {
        // `span`: reference bases the alignment covers.
        let spanned = |description: &str, identity: f32, span: usize| SeqIdHit {
            aligned_ref: vec![b'A'; span],
            ..hit(description, identity)
        };
        {
            let gene = Ab1Gene::Rrl;
            let call =
                |hits: &[SeqIdHit]| species_call(Some(gene), &hits.iter().collect::<Vec<_>>());
            assert_eq!(
                call(&[
                    spanned("Mycobacterium avium", 100.0, 400),
                    spanned("Mycobacterium intracellulare", 100.0, 400),
                ])
                .as_deref(),
                Some("M. avium complex (MAC)")
            );
            assert_eq!(
                call(&[
                    spanned("Mycobacterium avium", 100.0, 400),
                    spanned("Mycobacterium kansasii", 100.0, 400),
                ])
                .as_deref(),
                Some("Mycobacterium sp.")
            );
            assert_eq!(
                call(&[
                    spanned("Mycobacterium malmoense", 100.0, 400),
                    spanned("Mycobacterium szulgai", 100.0, 400),
                ])
                .as_deref(),
                Some("Mycobacterium malmoense/szulgai")
            );
        }
        // Short alignments, as of the Mtb rrl product (whose reads name no species, but the
        // rule is the gene's): a partial reference must not outscore the full-length ones.
        let call =
            |hits: &[SeqIdHit]| species_call(Some(Ab1Gene::Rrl), &hits.iter().collect::<Vec<_>>());
        assert_eq!(
            call(&[
                spanned("Mycobacterium tuberculosis", 100.0, 170),
                // NCBI's spelling of taxid 78331, as the group table carries it.
                spanned("Mycobacterium canetti", 100.0, 165),
                // Truncated references don't join the tie.
                spanned("Mycobacterium intracellulare", 100.0, 90),
                spanned("Mycobacterium kansasii", 99.0, 170),
            ])
            .as_deref(),
            Some("M. tuberculosis complex")
        );
        assert_eq!(
            call(&[
                spanned("Mycobacterium intracellulare", 98.3, 172),
                spanned("Mycobacterium paraffinicum", 98.3, 172),
                spanned("Mycobacterium europaeum", 98.3, 172),
            ])
            .as_deref(),
            Some("Mycobacterium sp.")
        );
        assert_eq!(call(&[]), None);
        // A truncated reference ranked first neither sets the span to cover nor names the
        // read; a long alignment below the identity threshold doesn't set it either.
        assert_eq!(
            call(&[
                spanned("Mycobacterium kansasii", 100.0, 100),
                spanned("Mycobacterium avium", 99.8, 170),
                spanned("Mycobacterium intracellulare", 99.8, 170),
                spanned("Mycobacterium szulgai", 90.0, 200),
            ])
            .as_deref(),
            Some("M. avium complex (MAC)")
        );
    }

    #[test]
    fn truncation_keeps_the_whole_16s_tie() {
        let mut hits = vec![hit("Mycobacterium avium", 100.0); MAX_HITS_PER_SOURCE];
        hits.push(hit("Mycobacterium kansasii", 100.0));
        hits.push(hit("Mycobacterium szulgai", 99.0));
        let mut other_gene = hits.clone();

        truncate_per_source(&mut hits, MAX_HITS_PER_SOURCE, Some(Ab1Gene::Rrs16S));
        assert_eq!(hits.len(), MAX_HITS_PER_SOURCE + 1);
        assert_eq!(
            species_call(Some(Ab1Gene::Rrs16S), &hits.iter().collect::<Vec<_>>()).as_deref(),
            Some("Mycobacterium sp.")
        );

        truncate_per_source(&mut other_gene, MAX_HITS_PER_SOURCE, Some(Ab1Gene::Hsp65));
        assert_eq!(other_gene.len(), MAX_HITS_PER_SOURCE);
    }

    #[test]
    fn truncation_keeps_the_snp_and_3end_support_hits() {
        use Rrs3EndPosition1248::A1248;
        let ncbi = |description: &str, identity: f32| SeqIdHit {
            source: RefSource::Ncbi,
            ..hit_3end(description, identity, A1248)
        };
        let mut hits = vec![ncbi("Mycobacterium decipiens", 99.9); MAX_HITS_PER_SOURCE];
        hits.push(ncbi("Mycobacterium marinum", 99.5));
        let mut with_calls = ncbi("Mycobacterium decipiens", 98.0);
        with_calls.accession = "calls".to_string();
        with_calls.rrs_snp_calls_3end = vec![super::super::rrs3end::RrsSnpCall3End {
            ref_pos: 0,
            query_base: Some(b'A'),
            wt_base: b'A',
            resistance_bases: std::collections::BTreeMap::new(),
            deleted: false,
        }];
        hits.push(with_calls);

        truncate_per_source(&mut hits, MAX_HITS_PER_SOURCE, Some(Ab1Gene::Rrs3End));
        assert!(
            hits.iter()
                .any(|h| h.description == "Mycobacterium marinum")
        );
        assert!(hits.iter().any(|h| h.accession == "calls"));
        assert_eq!(
            species_call(Some(Ab1Gene::Rrs3End), &hits.iter().collect::<Vec<_>>()).as_deref(),
            Some("Mycobacterium marinum")
        );
    }

    /// The #289/#261 product of *M. tuberculosis* is identical to that of *M. kansasii* complex
    /// and other species, so the tie spans several groups: the read names no species at all
    /// ([`identifying_assay`]), and would name only the genus if it did.
    #[test]
    fn h37rv_amplicon_does_not_separate_species_groups() {
        let h37rv = super::super::parse_fasta_seq(super::super::REF_RRS_H37RV);
        let hits = identify_sequence_rrs_mtb(&h37rv.to_ascii_uppercase()[1323..1535]);
        for source in RefSource::ALL {
            let of_source = hits_from(&hits, source);
            assert_eq!(
                species_call(Some(Ab1Gene::RrsMtb), &of_source).as_deref(),
                Some(NO_SPECIES_ASSAY),
                "{source:?}"
            );
            assert_eq!(
                species_from_16s_hits(&species_hits(Some(Ab1Gene::RrsMtb), &of_source)).as_deref(),
                Some("Mycobacterium sp."),
                "{source:?}"
            );
        }
    }

    /// The Mtb rrs assay (#289/#261) is a resistance assay and identifies nothing, whatever its
    /// hits say; every other gene names what it matches.
    #[test]
    fn mtb_rrs_reads_name_no_species() {
        let perfect = SeqIdHit {
            aligned_ref: vec![b'A'; 200],
            ..hit("Mycobacterium tuberculosis", 100.0)
        };
        assert_eq!(
            species_call(Some(Ab1Gene::RrsMtb), &[&perfect]).as_deref(),
            Some(NO_SPECIES_ASSAY)
        );
        // Not even a hit list that would otherwise read "no match >= 96%".
        let weak = hit("Mycobacterium tuberculosis", 50.0);
        assert_eq!(
            species_call(Some(Ab1Gene::RrsMtb), &[&weak]).as_deref(),
            Some(NO_SPECIES_ASSAY)
        );
        assert_eq!(species_call(Some(Ab1Gene::RrsMtb), &[]), None);
        // The 16S 3'-end assay (Bact-1098s/Bact-1525a) does identify: handbook 32.43506.
        assert!(identifying_assay(Some(Ab1Gene::Rrs3End)));
        assert!(!identifying_assay(Some(Ab1Gene::RrsMtb)));
    }

    /// Every resistance assay of the *M. tuberculosis* complex (handbook 32.43600) is run once the
    /// complex is known by other means, so none of them identifies; the identification assays
    /// and the NTM resistance assays do.
    #[test]
    fn culture_16s_reads_need_the_longer_alignment() {
        let gene = Some(Ab1Gene::Rrs16S);
        assert_eq!(min_species_span_of(gene, "2023900050LC-8_Mbak14.ab1"), 600);
        assert_eq!(min_species_span_of(gene, "2024900064 LC2_Mbak14.ab1"), 600);
        assert_eq!(
            min_species_span_of(gene, "2024900064 MTB A5_Mbak14.ab1"),
            400
        );
        assert_eq!(min_species_span_of(gene, "2024900064_Mbak14.ab1"), 400);
        assert_eq!(
            min_species_span_of(Some(Ab1Gene::Hsp65), "2024900064 LC2_hsp65_TB-11.ab1"),
            MIN_SPECIES_SPAN
        );
        let spanned = |span: usize| SeqIdHit {
            aligned_ref: vec![b'A'; span],
            ..hit("Mycobacterium kansasii", 99.5)
        };
        let short = spanned(550);
        for (name, call) in [
            ("2024900064 LC2_Mbak14.ab1", "no alignment >= 600 bp"),
            ("2024900064 MTB_Mbak14.ab1", "M. kansasii complex"),
        ] {
            assert_eq!(
                species_call_of(gene, name, &[&short]).as_deref(),
                Some(call),
                "{name}"
            );
        }
    }

    #[test]
    fn mtbc_resistance_assays_name_no_species() {
        use crate::ab1_filename::RpoBRegion;
        let perfect = hit("Mycobacterium tuberculosis", 100.0);
        let resistance = [
            Ab1Gene::RpoB(RpoBRegion::MtbRrdr),
            Ab1Gene::RpoB(RpoBRegion::Mtb5Prime),
            Ab1Gene::RpoB(RpoBRegion::MtbXpert),
            Ab1Gene::RrsMtb,
            Ab1Gene::RrlMtb,
            Ab1Gene::PncA,
            Ab1Gene::InhA,
            Ab1Gene::KatG,
            Ab1Gene::Rv0678,
            Ab1Gene::AtpE,
            Ab1Gene::EthA,
            Ab1Gene::Ddn,
            Ab1Gene::EmbB,
            Ab1Gene::GyrA,
            Ab1Gene::RpsL,
            Ab1Gene::TlyA,
        ];
        let identifying = [
            Ab1Gene::RpoB(RpoBRegion::Ntm),
            Ab1Gene::Rrs16S,
            Ab1Gene::Rrs3End,
            Ab1Gene::Hsp65,
            Ab1Gene::Erm41,
            Ab1Gene::Rrl,
        ];
        // Both lists together are every gene, so a new one has to be classified here.
        for gene in Ab1Gene::ALL {
            assert!(
                resistance.contains(&gene) || identifying.contains(&gene),
                "{gene:?} is in neither list"
            );
        }
        for gene in resistance {
            assert!(gene.is_mtbc_resistance_assay(), "{gene:?}");
            assert!(!identifying_assay(Some(gene)), "{gene:?}");
            assert_eq!(
                species_call(Some(gene), &[&perfect]).as_deref(),
                Some(NO_SPECIES_ASSAY),
                "{gene:?}"
            );
        }
        for gene in identifying {
            assert!(!gene.is_mtbc_resistance_assay(), "{gene:?}");
            assert!(identifying_assay(Some(gene)), "{gene:?}");
        }
        assert!(identifying_assay(None));
    }

    /// A read of an MTBC resistance assay warns when it doesn't look like the complex: another
    /// organism on top, or the complex only below 96 %. Complex reads, ties that include the
    /// complex and other genes don't.
    #[test]
    fn mtbc_assay_reads_warn_when_not_the_complex() {
        use crate::ab1_filename::RpoBRegion;
        let rrdr = Some(Ab1Gene::RpoB(RpoBRegion::MtbRrdr));
        // The complex: no warning, also when tied with another species.
        let mtb = [
            hit("Mycobacterium tuberculosis", 100.0),
            hit("Mycobacterium kansasii", 97.0),
        ];
        assert_eq!(not_mtbc(rrdr, &mtb), None);
        let tie = [
            hit("Mycobacterium kansasii", 99.0),
            hit("Mycobacterium tuberculosis", 99.0),
        ];
        assert_eq!(not_mtbc(rrdr, &tie), None);
        // Another organism on top: named as species calls name it.
        let other = [
            hit("Tsukamurella tyrosinosolvens", 92.5),
            hit("Mycobacterium tuberculosis", 88.0),
        ];
        assert_eq!(
            not_mtbc(rrdr, &other),
            Some(NotMtbc {
                best: "Tsukamurella sp.".to_string(),
                identity: 92.5
            })
        );
        // Unsorted input is sorted first.
        let unsorted = [
            hit("Mycobacterium tuberculosis", 80.0),
            hit("Mycobacterium avium", 98.0),
        ];
        assert_eq!(
            not_mtbc(rrdr, &unsorted).unwrap().best,
            "Mycobacterium avium"
        );
        // pncA has only complex references: a weak best match is not the complex either.
        let weak = [hit("Mycobacterium tuberculosis", 85.0)];
        assert_eq!(
            not_mtbc(Some(Ab1Gene::PncA), &weak),
            Some(NotMtbc {
                best: "Mycobacterium tuberculosis".to_string(),
                identity: 85.0
            })
        );
        // No hits, and genes that identify: nothing to warn about.
        assert_eq!(not_mtbc(rrdr, &[]), None);
        assert_eq!(not_mtbc(Some(Ab1Gene::Rrs16S), &other), None);
        assert_eq!(not_mtbc(None, &other), None);
    }

    /// The warning comes first in the reports, keeps such a read listed although no hit reaches
    /// 96 %, and follows the language.
    #[test]
    fn not_mtbc_is_warned_and_listed() {
        let mut record = cached_record(Path::new("2024900053 pncA_pncA-Ber-fw.ab1"));
        record.identity = Some(85.0);
        record.identity_gtdb = None;
        assert!(!record.is_listed());
        record.not_mtbc = Some(NotMtbc {
            best: "Mycobacterium avium".to_string(),
            identity: 85.0,
        });
        assert!(record.is_listed());
        let warning = "NOT THE M. TUBERCULOSIS COMPLEX: best match Mycobacterium avium (85.0 %), \
                       no complex match >= 96 % - contamination? The assay is for the complex only.";
        assert_eq!(record.warnings()[0], warning);
        assert_eq!(csv_cell(&record, "warning"), warning);
        let de = crate::localize::Lang::for_test("de");
        assert!(record.warnings_in(de)[0].starts_with("NICHT DER M. TUBERCULOSIS-KOMPLEX"));
    }

    #[test]
    fn species_m_avium_when_all_top_hits_are_taxid_1764() {
        let call = |gene: Ab1Gene, hits: &[(&str, f32)]| {
            let hits: Vec<SeqIdHit> = hits.iter().map(|&(d, i)| hit(d, i)).collect();
            species_call(Some(gene), &hits.iter().collect::<Vec<_>>())
        };
        let avium = Some("Mycobacterium avium".to_string());
        assert_eq!(
            call(
                Ab1Gene::Rrs16S,
                &[
                    ("Mycobacterium avium", 100.0),
                    ("Mycobacterium avium subsp. paratuberculosis", 100.0),
                    ("Mycobacterium intracellulare", 99.0),
                ]
            ),
            avium
        );
        // Another MAC species in the tie keeps the complex.
        assert_eq!(
            call(
                Ab1Gene::Rrs16S,
                &[
                    ("Mycobacterium avium", 100.0),
                    ("Mycobacterium intracellulare", 100.0),
                ]
            ),
            Some("M. avium complex (MAC)".to_string())
        );
        assert_eq!(
            call(
                Ab1Gene::Hsp65,
                &[
                    ("Mycobacterium avium", 99.0),
                    ("Mycobacterium hominissuis", 99.0),
                ]
            ),
            avium
        );
        assert_eq!(
            call(
                Ab1Gene::RpoB(RpoBRegion::Ntm),
                &[
                    ("Mycobacterium avium subsp. hominissuis", 99.0),
                    ("Mycobacterium colombiense", 99.0),
                ]
            ),
            Some("M. avium complex (MAC)".to_string())
        );
    }

    #[test]
    fn rpob_species_within_mac() {
        let call = |hits: &[(&str, f32)]| {
            let hits: Vec<SeqIdHit> = hits.iter().map(|&(d, i)| hit(d, i)).collect();
            species_call(
                Some(Ab1Gene::RpoB(RpoBRegion::Ntm)),
                &hits.iter().collect::<Vec<_>>(),
            )
        };
        // A single top hit in the complex is named as written.
        assert_eq!(
            call(&[
                ("Mycobacterium avium subsp. hominissuis", 99.5),
                ("Mycobacterium colombiense", 99.0),
            ])
            .as_deref(),
            Some("Mycobacterium avium subsp. hominissuis")
        );
        assert_eq!(
            call(&[("Mycobacterium colombiense", 99.5)]).as_deref(),
            Some("Mycobacterium colombiense")
        );
        // Several M. avium (taxid 1764) hits: the species.
        assert_eq!(
            call(&[
                ("Mycobacterium avium subsp. hominissuis", 99.5),
                ("Mycobacterium avium subsp. paratuberculosis", 99.5),
            ])
            .as_deref(),
            Some("Mycobacterium avium")
        );
        // Several MAC hits, not all M. avium: the complex, also for one other species.
        assert_eq!(
            call(&[
                ("Mycobacterium intracellulare", 99.5),
                ("Mycobacterium intracellulare subsp. chimaera", 99.5),
            ])
            .as_deref(),
            Some("M. avium complex (MAC)")
        );
        // A tie reaching outside the complex keeps the best-hit name.
        assert_eq!(
            call(&[
                ("Mycobacterium avium", 99.5),
                ("Mycobacterium kansasii", 99.5),
            ])
            .as_deref(),
            Some("Mycobacterium avium")
        );
        assert_eq!(
            call(&[
                ("Mycobacterium kansasii", 99.5),
                ("Mycobacterium avium", 99.5),
            ])
            .as_deref(),
            Some("Mycobacterium kansasii")
        );
    }

    /// A 16S hit of `source` with the given position-403 call.
    fn hit_403(
        description: &str,
        source: RefSource,
        position_403: Option<RrsPosition403>,
    ) -> SeqIdHit {
        SeqIdHit {
            source,
            rrs_position_403_opt: position_403,
            ..hit(description, 99.9)
        }
    }

    #[test]
    fn m_intracellulare_named_by_subspecies_from_position_403() {
        use RrsPosition403::{A403, C403, T403, Undetermined};
        let call = |hits: &[SeqIdHit]| {
            species_call(Some(Ab1Gene::Rrs16S), &hits.iter().collect::<Vec<_>>())
        };
        let ncbi =
            |description: &str, position_403| hit_403(description, RefSource::Ncbi, position_403);
        let gtdb =
            |description: &str, position_403| hit_403(description, RefSource::Gtdb, position_403);
        let chimaera = Some(DESC_SUBSP_CHIMAERA);
        let intracellulare = Some(DESC_SUBSP_INTRACELLULARE);
        // Without a subspecies from position 403: the complex.
        let mac = Some("M. avium complex (MAC)");

        // NCBI: the top hit and the base must agree, else the complex.
        for desc in [
            "Mycobacterium chimaera",
            "Mycobacterium intracellulare subsp. chimaera",
        ] {
            assert_eq!(
                call(&[ncbi(desc, Some(T403))]).as_deref(),
                chimaera,
                "{desc}"
            );
            assert_eq!(call(&[ncbi(desc, Some(C403))]).as_deref(), mac, "{desc}");
        }
        for desc in [
            "Mycobacterium intracellulare",
            "Mycobacterium intracellulare subsp. intracellulare",
        ] {
            assert_eq!(
                call(&[ncbi(desc, Some(C403))]).as_deref(),
                intracellulare,
                "{desc}"
            );
            assert_eq!(call(&[ncbi(desc, Some(T403))]).as_deref(), mac, "{desc}");
        }
        // A tie of both subspecies: the base decides.
        let tie = |position_403| {
            [
                ncbi("Mycobacterium intracellulare", position_403),
                ncbi("Mycobacterium chimaera", position_403),
            ]
        };
        assert_eq!(call(&tie(Some(T403))).as_deref(), chimaera);
        assert_eq!(call(&tie(Some(C403))).as_deref(), intracellulare);
        // Mixed / N, another base or no anchors: the complex.
        for position_403 in [Some(Undetermined), Some(A403), None] {
            assert_eq!(call(&tie(position_403)).as_deref(), mac, "{position_403:?}");
        }
        // Subsp. yongonense gives the complex, whatever the base.
        assert_eq!(
            call(&[ncbi(
                "Mycobacterium intracellulare subsp. yongonense",
                Some(C403)
            )])
            .as_deref(),
            mac
        );

        // GTDB's M. intracellulare includes chimaera: the base decides.
        assert_eq!(
            call(&[gtdb("Mycobacterium intracellulare", Some(T403))]).as_deref(),
            chimaera
        );
        // C403 on GTDB's M. intracellulare (also the M. paraintracellulare 16S): the complex.
        assert_eq!(
            call(&[gtdb("Mycobacterium intracellulare", Some(C403))]).as_deref(),
            mac
        );
        assert_eq!(
            call(&[gtdb("Mycobacterium intracellulare", None)]).as_deref(),
            mac
        );

        // Other MAC species: named alone, the complex when tied with M. intracellulare.
        for other in [
            "Mycobacterium paraintracellulare",
            "Mycobacterium marseillense",
        ] {
            assert_eq!(
                call(&[ncbi(other, Some(T403))]).as_deref(),
                Some(other),
                "{other}"
            );
            assert_eq!(
                call(&[
                    ncbi("Mycobacterium chimaera", Some(T403)),
                    ncbi(other, Some(T403))
                ])
                .as_deref(),
                mac,
                "{other}"
            );
        }
        // A weaker M. intracellulare hit doesn't count.
        let mut second = ncbi("Mycobacterium chimaera", Some(T403));
        second.identity = 99.0;
        assert_eq!(
            call(&[ncbi("Mycobacterium marseillense", Some(T403)), second]).as_deref(),
            Some("Mycobacterium marseillense")
        );
        // Other genes name the species, without the subspecies.
        let hits = [ncbi("Mycobacterium chimaera", Some(T403))];
        assert_eq!(
            species_call(Some(Ab1Gene::Rrl), &hits.iter().collect::<Vec<_>>()).as_deref(),
            Some(DESC_M_INTRACELLULARE)
        );
    }

    #[test]
    fn a_16s_read_below_99_percent_names_the_genus_only() {
        let call = |gene: Ab1Gene, hits: &[(&str, f32)]| {
            let hits: Vec<SeqIdHit> = hits.iter().map(|&(d, i)| hit(d, i)).collect();
            species_call(Some(gene), &hits.iter().collect::<Vec<_>>())
        };
        let nebraskense = [("Mycobacterium nebraskense", 97.67)];
        assert_eq!(
            call(Ab1Gene::Rrs16S, &nebraskense).as_deref(),
            Some("Mycobacterium sp.")
        );
        // NCBI's split genera are Mycobacteriaceae too.
        assert_eq!(
            call(Ab1Gene::Rrs16S, &[("Mycolicibacterium fortuitum", 98.9)]).as_deref(),
            Some("Mycobacterium sp.")
        );
        assert_eq!(
            call(Ab1Gene::Rrs16S, &[("Corynebacterium amycolatum", 98.5)]).as_deref(),
            Some("Corynebacterium sp.")
        );
        assert_eq!(
            call(
                Ab1Gene::Rrs16S,
                &[("Mycobacterium nebraskense", MIN_SPECIES_IDENTITY_16S)]
            )
            .as_deref(),
            call(Ab1Gene::Rrs16S, &[("Mycobacterium nebraskense", 99.5)]).as_deref()
        );
        // Below 96 % there is no call at all, as before.
        assert_eq!(
            call(Ab1Gene::Rrs16S, &[("Mycobacterium nebraskense", 95.9)]).as_deref(),
            Some(NO_SPECIES_MATCH)
        );
        // Other genes keep naming the species.
        assert_eq!(
            call(Ab1Gene::Rrl, &nebraskense),
            call(Ab1Gene::Rrl, &[("Mycobacterium nebraskense", 99.5)])
        );
    }

    #[test]
    fn hits_within_half_a_mismatch_are_tied() {
        // The test hits span 500 bases: one mismatch is 0.2 points, half a mismatch 0.1.
        let hits = [
            hit("Mycobacterium colombiense", 99.60),
            hit("Mycobacterium marseillense", 99.55),
            hit("Mycobacterium arosiense", 99.40),
        ];
        let refs: Vec<&SeqIdHit> = hits.iter().collect();
        let ties = tied_hits(&refs);
        assert_eq!(ties.len(), 2);
        assert_eq!(
            species_call(Some(Ab1Gene::Rrs16S), &refs).as_deref(),
            Some("M. avium complex (MAC)")
        );
    }

    #[test]
    fn mac_label_only_for_ties_of_different_species() {
        let mac = Some("M. avium complex (MAC)");
        for gene in [Ab1Gene::Rrs16S, Ab1Gene::Rrl] {
            let call = |hits: &[(&str, f32)]| {
                let hits: Vec<SeqIdHit> = hits.iter().map(|&(d, i)| hit(d, i)).collect();
                species_call(Some(gene), &hits.iter().collect::<Vec<_>>())
            };
            for species in [
                "Mycobacterium colombiense",
                "Mycobacterium marseillense",
                "Mycobacterium paraintracellulare",
            ] {
                assert_eq!(
                    call(&[(species, 99.5)]).as_deref(),
                    Some(species),
                    "{gene:?}"
                );
                // The same species twice is still one species.
                assert_eq!(
                    call(&[(species, 99.5), (species, 99.5)]).as_deref(),
                    Some(species),
                    "{gene:?}"
                );
                // A weaker second MAC species doesn't make a tie (one mismatch over the
                // test hits' 500 bases is 0.2 points; half a mismatch still ties).
                assert_eq!(
                    call(&[(species, 99.5), ("Mycobacterium arosiense", 99.3)]).as_deref(),
                    Some(species),
                    "{gene:?}"
                );
            }
            assert_eq!(
                call(&[
                    ("Mycobacterium colombiense", 99.5),
                    ("Mycobacterium marseillense", 99.5),
                ])
                .as_deref(),
                mac,
                "{gene:?}"
            );
            // Other complexes keep their label for a single species.
            assert_eq!(
                call(&[("Mycobacterium kansasii", 99.5)]).as_deref(),
                Some("M. kansasii complex"),
                "{gene:?}"
            );
        }
    }

    fn call_16s(hits: &[(&str, f32)]) -> Option<String> {
        let hits: Vec<SeqIdHit> = hits.iter().map(|&(d, i)| hit(d, i)).collect();
        species_from_16s_hits(&hits.iter().collect::<Vec<_>>())
    }

    #[test]
    fn species_16s_named_by_group() {
        assert_eq!(
            call_16s(&[
                ("Mycobacterium gastri", 100.0),
                ("Mycobacterium kansasii", 100.0)
            ]),
            Some("M. kansasii complex".to_string())
        );
        // A single best MAC species is named; the MAC label is for ties of different species.
        assert_eq!(
            call_16s(&[
                ("Mycobacterium intracellulare", 99.5),
                ("Mycobacterium szulgai", 98.0)
            ]),
            Some(DESC_M_INTRACELLULARE.to_string())
        );
        // NCBI subspecies still named as species in old deflines count as their species.
        assert_eq!(
            call_16s(&[
                ("Mycobacterium intracellulare", 99.6),
                ("Mycobacterium chimaera", 99.6)
            ]),
            Some(DESC_M_INTRACELLULARE.to_string())
        );
        assert_eq!(
            call_16s(&[("Mycobacterium yongonense", 99.0)]),
            Some(DESC_M_INTRACELLULARE.to_string())
        );
        // The 16S species call goes through `m_intracellulare_call` first: without a base at
        // position 403 it gives the complex.
        let hits: Vec<SeqIdHit> = vec![hit("Mycobacterium yongonense", 99.0)];
        assert_eq!(
            species_call(Some(Ab1Gene::Rrs16S), &hits.iter().collect::<Vec<_>>()).as_deref(),
            Some("M. avium complex (MAC)")
        );
        assert_eq!(
            call_16s(&[("Mycobacteroides abscessus subsp. massiliense", 99.0)]),
            Some("M. chelonae/abscessus complex".to_string())
        );
    }

    #[test]
    fn species_rpob_is_top_hit() {
        let call = |hits: &[(&str, f32)]| {
            let hits: Vec<SeqIdHit> = hits.iter().map(|&(d, i)| hit(d, i)).collect();
            species_from_rpob_hits(&hits.iter().collect::<Vec<_>>())
        };
        assert_eq!(
            call(&[
                ("Mycobacterium gastri", 100.0),
                ("Mycobacterium kansasii", 100.0)
            ]),
            Some("Mycobacterium gastri".to_string())
        );
        assert_eq!(
            call(&[("Mycobacteroides abscessus subsp. massiliense", 99.0)]),
            Some(super::super::DESC_MASSILIENSE.to_string())
        );
        // M. abscessus subspecies are named like erm(41), whatever the reference calls them.
        for (description, expected) in [
            ("Mycobacterium abscessus", super::super::DESC_ABSCESSUS),
            ("Mycobacteroides abscessus", super::super::DESC_ABSCESSUS),
            (
                "Mycobacteroides abscessus subsp. abscessus",
                super::super::DESC_ABSCESSUS,
            ),
            ("Mycobacterium bolletii", super::super::DESC_BOLLETII),
            (
                "Mycobacterium abscessus subsp. bolletii",
                super::super::DESC_BOLLETII,
            ),
            ("Mycobacterium massiliense", super::super::DESC_MASSILIENSE),
        ] {
            assert_eq!(
                call(&[(description, 99.0)]),
                Some(expected.to_string()),
                "{description}"
            );
        }
        assert_eq!(
            call(&[("Nocardia abscessus", 99.0)]),
            Some("Nocardia sp.".to_string())
        );
        assert_eq!(call(&[]), None);
    }

    #[test]
    fn species_16s_group_ignores_genus_synonyms() {
        let label = Some("M. chelonae/abscessus complex".to_string());
        // NCBI split genus, GTDB genus, and NCBI's bracketed misplaced genus all match.
        for description in [
            "Mycobacteroides stephanolepidis",
            "Mycobacterium stephanolepidis",
            "[Mycobacterium] chelonae subsp. bovistauri",
            "Mycobacteroides chelonae",
        ] {
            assert_eq!(call_16s(&[(description, 99.0)]), label, "{description}");
        }
        // A tie of two spellings of the same species is one group.
        assert_eq!(
            call_16s(&[
                ("Mycobacteroides chelonae", 99.0),
                ("Mycobacterium chelonae", 99.0)
            ]),
            label
        );
        // Split genera without a group keep their own name.
        assert_eq!(
            call_16s(&[("Mycolicibacter terrae", 99.0)]),
            Some("Mycolicibacter terrae".to_string())
        );
    }

    #[test]
    fn species_16s_fortuitum_complex() {
        // NCBI subgenus Mycolicibacterium (1866885): a single species is named, in either genus
        // spelling.
        for (description, expected) in [
            ("Mycolicibacterium fortuitum", "Mycobacterium fortuitum"),
            (
                "Mycobacterium fortuitum subsp. acetamidolyticum",
                "Mycobacterium fortuitum",
            ),
            ("Mycolicibacterium peregrinum", "Mycobacterium peregrinum"),
            ("Mycolicibacterium smegmatis", "Mycobacterium smegmatis"),
        ] {
            assert_eq!(
                call_16s(&[(description, 99.0)]),
                Some(expected.to_string()),
                "{description}"
            );
        }
        // Two spellings or subspecies of one species are one species.
        assert_eq!(
            call_16s(&[
                ("Mycolicibacterium fortuitum", 99.0),
                ("Mycobacterium fortuitum subsp. acetamidolyticum", 99.0)
            ]),
            Some("Mycobacterium fortuitum".to_string())
        );
        // The complex label is the fallback for an exact tie between different species.
        assert_eq!(
            call_16s(&[
                ("Mycolicibacterium fortuitum", 99.0),
                ("Mycolicibacterium peregrinum", 99.0)
            ]),
            Some("M. fortuitum complex".to_string())
        );
        // A weaker second species doesn't make a tie.
        assert_eq!(
            call_16s(&[
                ("Mycolicibacterium fortuitum", 99.5),
                ("Mycolicibacterium peregrinum", 98.0)
            ]),
            Some("Mycobacterium fortuitum".to_string())
        );
    }

    #[test]
    fn species_outside_mycobacteriaceae_is_genus_sp() {
        let corynebacterium = Some("Corynebacterium sp.".to_string());
        assert_eq!(
            call_16s(&[
                ("Corynebacterium striatum", 99.5),
                ("Corynebacterium simulans", 99.5)
            ]),
            corynebacterium
        );
        // Old defline that abbreviates the genus.
        assert_eq!(call_16s(&[("C.otitidis gene", 99.5)]), corynebacterium);
        // GTDB genus suffix.
        assert_eq!(
            call_16s(&[("Rhodococcus_F wratislaviensis", 99.5)]),
            Some("Rhodococcus sp.".to_string())
        );
        // Tied genera are all listed, Mycobacteriaceae first.
        assert_eq!(
            call_16s(&[
                ("Corynebacterium striatum", 99.5),
                ("Nocardia asteroides", 99.5)
            ]),
            Some("Corynebacterium sp./Nocardia sp.".to_string())
        );
        assert_eq!(
            call_16s(&[
                ("Nocardia asteroides", 99.5),
                ("Mycobacterium kansasii", 99.5)
            ]),
            Some("M. kansasii complex/Nocardia sp.".to_string())
        );
        // rpoB, hsp65, erm(41) and the 3'-end "top:" text.
        let hits = [hit("Corynebacterium mastitidis", 99.0)];
        let refs: Vec<&SeqIdHit> = hits.iter().collect();
        for gene in [
            Ab1Gene::RpoB(RpoBRegion::Ntm),
            Ab1Gene::Hsp65,
            Ab1Gene::Erm41,
        ] {
            assert_eq!(species_call(Some(gene), &refs), corynebacterium);
        }
        assert_eq!(
            species_from_16s3end(&refs, &[]).as_deref(),
            Some("not diagnostic (top: Corynebacterium sp.)")
        );
        // Mycobacteriaceae keep their species.
        for description in [
            "Mycobacteroides chelonae",
            "[Mycobacterium] chelonae",
            "Mycolicibacter terrae",
            "M.vaccae 16S",
        ] {
            assert_eq!(super::super::display_description(description), description);
        }
    }

    #[test]
    fn species_16s_marinum_ulcerans_group() {
        assert_eq!(
            call_16s(&[
                ("Mycobacterium marinum", 99.0),
                ("Mycobacterium ulcerans", 99.0)
            ]),
            Some("M. marinum/ulcerans group".to_string())
        );
    }

    #[test]
    fn species_16s_ungrouped_and_mixed_ties() {
        assert_eq!(
            call_16s(&[("Mycobacterium szulgai", 99.0)]),
            Some("Mycobacterium szulgai".to_string())
        );
        assert_eq!(
            call_16s(&[
                ("Mycobacterium szulgai", 99.0),
                ("Mycobacterium malmoense", 99.0),
                ("Mycobacterium xenopi", 98.0),
            ]),
            Some("Mycobacterium szulgai/malmoense".to_string())
        );
        assert_eq!(
            call_16s(&[
                ("Mycobacterium kansasii", 99.0),
                ("Mycobacterium persicum", 99.0),
            ]),
            Some("M. kansasii complex".to_string())
        );
        // M. szulgai is in no group, so it stays in the tie and the complex is not named.
        assert_eq!(
            call_16s(&[
                ("Mycobacterium kansasii", 99.0),
                ("Mycobacterium szulgai", 99.0),
                ("Mycobacterium persicum", 99.0),
            ]),
            Some("Mycobacterium sp.".to_string())
        );
        // An unnamed GTDB species tied with a complex member is left out.
        assert_eq!(
            call_16s(&[
                ("Mycobacterium lentiflavum", 99.2),
                ("Mycobacterium sp041287235", 99.2),
            ]),
            Some("M. simiae complex".to_string())
        );
        // A tie across two complexes names neither.
        assert_eq!(
            call_16s(&[
                ("Mycobacterium sp001672975", 99.1),
                ("Mycobacterium colombiense", 99.1),
                ("Mycobacterium europaeum", 99.1),
            ]),
            Some("Mycobacterium sp.".to_string())
        );
        // Both are MAC members (M. vulneris by the curated override of NCBI's subgenus).
        assert_eq!(
            call_16s(&[
                ("Mycobacterium vulneris", 100.0),
                ("Mycobacterium colombiense", 100.0),
            ]),
            Some("M. avium complex (MAC)".to_string())
        );
        // GTDB's M. europaeum_A, read as "europaeum", adds no simiae complex.
        let colombiense = hit("Mycobacterium colombiense", 99.1);
        let mut europaeum_a = hit("Mycobacterium europaeum", 99.1);
        europaeum_a.accession = "GCF_003284975.1".to_string();
        assert_eq!(
            species_from_16s_hits(&[&colombiense, &europaeum_a]),
            Some("M. avium complex (MAC)".to_string())
        );
        // "abscessus" in another genus is no longer caught by a substring rule.
        assert_eq!(
            call_16s(&[("Gordonia abscessus", 99.0)]),
            Some("Gordonia sp.".to_string())
        );
        assert_eq!(call_16s(&[]), None);
    }

    /// A 3'-end hit with the given position-1248 call.
    fn hit_3end(description: &str, identity: f32, position_1248: Rrs3EndPosition1248) -> SeqIdHit {
        let mut h = hit(description, identity);
        h.rrs3end_position_1248_opt = Some(position_1248);
        h
    }

    fn call_3end(hits: &[SeqIdHit], sibling: &[SeqIdHit]) -> Option<String> {
        species_from_16s3end(
            &hits.iter().collect::<Vec<_>>(),
            &sibling.iter().collect::<Vec<_>>(),
        )
    }

    #[test]
    fn species_16s3end_supported_by_16s_read() {
        use Rrs3EndPosition1248::{A1248, G1248, Undetermined};
        let read = |pos| {
            [
                hit_3end("Mycobacterium decipiens", 99.7, pos),
                hit_3end("Mycobacterium marinum", 99.5, pos),
            ]
        };
        // marinum or ulcerans among the tied 16S hits; position 1248 picks the name.
        let sibling = [
            hit("Mycobacterium pseudoshottsii", 99.9),
            hit("Mycobacterium ulcerans", 99.9),
        ];
        assert_eq!(
            call_3end(&read(A1248), &sibling).as_deref(),
            Some("Mycobacterium marinum")
        );
        assert_eq!(
            call_3end(&read(G1248), &sibling).as_deref(),
            Some("Mycobacterium ulcerans")
        );
        let not_diagnostic = Some("not diagnostic (top: M. decipiens)");
        assert_eq!(
            call_3end(&read(Undetermined), &sibling).as_deref(),
            not_diagnostic
        );
        // The 16S read decides, even though a marinum hit of this read is above 99 %.
        let other = [
            hit("Mycobacterium szulgai", 100.0),
            hit("Mycobacterium marinum", 99.0),
        ];
        assert_eq!(call_3end(&read(A1248), &other).as_deref(), not_diagnostic);
    }

    #[test]
    fn species_16s3end_without_16s_read() {
        use Rrs3EndPosition1248::A1248;
        let read = |marinum| {
            [
                hit_3end("Mycobacterium decipiens", 99.7, A1248),
                hit_3end("Mycobacterium marinum", marinum, A1248),
            ]
        };
        assert_eq!(
            call_3end(&read(99.5), &[]).as_deref(),
            Some("Mycobacterium marinum")
        );
        // The identity must be above the threshold.
        assert_eq!(
            call_3end(&read(MIN_RRS3END_SPECIES_IDENTITY), &[]).as_deref(),
            Some("not diagnostic (top: M. decipiens)")
        );
        assert_eq!(call_3end(&[], &[]), None);
    }

    #[test]
    fn rrs3end_species_resolved_per_source_in_any_order() {
        use Rrs3EndPosition1248::A1248;
        let record = |name: &str, hits: Vec<SeqIdHit>| {
            let mut r = cached_record(Path::new(name));
            r.seq_id_hits = hits;
            r
        };
        let from = |source, mut h: SeqIdHit| {
            h.source = source;
            h
        };
        let end = || {
            record(
                "2099000044 16S_Bact-1098s.ab1",
                RefSource::ALL
                    .map(|s| from(s, hit_3end("Mycobacterium marinum", 98.0, A1248)))
                    .to_vec(),
            )
        };
        // Only the NCBI hits of the 16S read show marinum; GTDB's show another species.
        let five_prime = || {
            record(
                "2099000044 a_Mbak14.ab1",
                vec![
                    from(RefSource::Ncbi, hit("Mycobacterium marinum", 100.0)),
                    from(RefSource::Gtdb, hit("Mycobacterium szulgai", 100.0)),
                ],
            )
        };
        for mut records in [[end(), five_prime()], [five_prime(), end()]] {
            resolve_rrs3end_species(&mut records);
            let resolved = records
                .iter()
                .find(|r| r.gene.as_deref() == Some(Ab1Gene::Rrs3End.label()))
                .unwrap();
            assert_eq!(resolved.species.as_deref(), Some("Mycobacterium marinum"));
            assert_eq!(
                resolved.species_gtdb.as_deref(),
                Some("not diagnostic (top: M. marinum)")
            );
        }
    }

    fn cached_record(path: &Path) -> SampleSusceptibilityRecord {
        let file_name = path.file_name().unwrap().to_string_lossy().into_owned();
        let (sample_id, gene) = parse_ab1_filename(&file_name);
        SampleSusceptibilityRecord {
            sample_id,
            gene: gene.map(|g| g.label().to_string()),
            file_name,
            file_path: path.to_path_buf(),
            file_created: None,
            susceptibility_calls: SusceptibilityCalls::default(),
            species: None,
            identity: None,
            species_gtdb: None,
            identity_gtdb: None,
            is_susceptible: None,
            seq_id_hits: vec![SeqIdHit {
                accession: "X".to_string(),
                description: "Mycobacterium kansasii".to_string(),
                source: RefSource::Ncbi,
                identity: 99.0,
                is_reverse: false,
                rrl_snp_calls: Vec::new(),
                rrs_snp_calls: Vec::new(),
                rrs_snp_calls_3end: Vec::new(),
                rrs_mtb_snp_calls: Vec::new(),
                rrl_mtb_snp_calls: Vec::new(),
                erm41_snp_calls: Vec::new(),
                pnca_snp_calls: Vec::new(),
                inha_snp_calls: Vec::new(),
                katg_snp_calls: Vec::new(),
                rv0678_snp_calls: Vec::new(),
                atpe_snp_calls: Vec::new(),
                etha_snp_calls: Vec::new(),
                ddn_snp_calls: Vec::new(),
                embb_snp_calls: Vec::new(),
                gyra_snp_calls: Vec::new(),
                rpsl_snp_calls: Vec::new(),
                tlya_snp_calls: Vec::new(),
                rpob_snp_calls: Vec::new(),
                aligned_query: b"ACGT".to_vec(),
                aligned_ref: b"ACGT".to_vec(),
                ref_start: 0,
                query_start: 0,
                erm41_position_28_opt: None,
                rrs3end_position_1248_opt: None,
                rrs_position_403_opt: None,
                rrl_position_2058_2059_opt: None,
                rrl_hidden_peak_opt: None,
            }],
            analysis_version: ANALYSIS_VERSION,
            iupac_alignment: false,
            poor_read: None,
            mixed_trace: None,
            not_mtbc: None,
            cut_sites: Vec::new(),
        }
    }

    #[test]
    fn preload_loads_only_rows_matching_the_file_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("24-000001-16S.ab1");
        let changed = dir.path().join("24-000002-16S.ab1");
        let deleted = dir.path().join("24-000003-16S.ab1");
        std::fs::write(&current, b"current").unwrap();
        std::fs::write(&changed, b"changed").unwrap();
        let current = current.canonicalize().unwrap();
        let changed = changed.canonicalize().unwrap();

        let cache_file = dir.path().join("scan.sqlite");
        {
            let mut cache = DiskCache::open(&cache_file).unwrap();
            for path in [&current, &changed] {
                let (mtime, size) = file_stamp(std::fs::metadata(path).ok().as_ref());
                // `changed` is stored with a stale size, as if the file was rewritten since.
                let size = if path == &changed { size + 1 } else { size };
                let key = path.to_string_lossy().into_owned();
                cache.put(&key, mtime, size, &cached_record(path));
            }
            let key = deleted.to_string_lossy().into_owned();
            cache.put(&key, 1, 1, &cached_record(&deleted));
        }

        assert_eq!(preload_disk_cache(&cache_file), 1);
        let guard = AB1_SEQ_CACHE.read().unwrap();
        assert!(
            guard
                .get(&current)
                .is_some_and(|e| e.analysis.hits.len() == 1)
        );
        assert!(!guard.contains_key(&changed));
        assert!(!guard.contains_key(&deleted));
    }

    #[test]
    fn poor_reads_are_short_or_of_low_quality() {
        let reason = |len: usize, q: &dyn Fn(usize) -> u8| {
            let seq = vec![b'A'; len];
            let qual: Vec<u8> = (0..len).map(q).collect();
            poor_read_reason(Some(&seq), Some(&qual))
        };
        assert_eq!(reason(200, &|_| 40), None);
        assert_eq!(reason(100, &|_| 20), None);
        assert_eq!(
            reason(5, &|_| 0).map(|r| r.to_string()).as_deref(),
            Some("no part of the read reaches Phred 20")
        );
        assert_eq!(
            reason(99, &|_| 40).map(|r| r.to_string()).as_deref(),
            Some("99 bp after quality trimming (minimum 100)")
        );
        // Good ends keep the trimming from cutting a bad middle.
        assert_eq!(
            reason(300, &|i| if (40..260).contains(&i) { 10 } else { 40 })
                .map(|r| r.to_string())
                .as_deref(),
            Some("mean quality 18.0 (minimum 20)")
        );
        assert_eq!(
            poor_read_reason(None, None)
                .map(|r| r.to_string())
                .as_deref(),
            Some("no basecalls")
        );
        // Without quality scores only the length counts.
        assert_eq!(poor_read_reason(Some(&[b'A'; 100]), None), None);
        assert!(poor_read_reason(Some(&[b'A'; 99]), None).is_some());
    }

    /// The cell of `column` in `record`'s CSV row.
    fn csv_cell(record: &SampleSusceptibilityRecord, column: &str) -> String {
        let i = AB1_CSV_HEADER.iter().position(|&c| c == column).unwrap();
        ab1_csv_row(record)[i].clone()
    }

    /// A mixed trace is a warning next to the calls, and the CSV has its count.
    #[test]
    fn mixed_trace_is_warned_and_counted() {
        let mut record = cached_record(Path::new("2024900053_hsp65.ab1"));
        assert_eq!(csv_cell(&record, "mixed_trace_sites"), "");
        record.mixed_trace = Some(MixedTrace {
            sites: 12,
            examined: 800,
        });
        assert_eq!(csv_cell(&record, "mixed_trace_sites"), "12");
        let warning = "MIXED TRACE: second peak at 12 of 800 positions - mixed culture, \
                       contamination or noisy read? Check the chromatogram.";
        assert_eq!(csv_cell(&record, "warning"), warning);
        assert_eq!(record.warnings(), [warning]);
        let de = crate::localize::Lang::for_test("de");
        assert!(
            record.warnings_in(de)[0].starts_with("GEMISCHTE KURVE: zweiter Peak an 12 von 800")
        );
        // A poor read only says why it is poor.
        record.poor_read = Some(PoorRead::TooShort { len: 45 });
        assert_eq!(record.warnings().len(), 1);
        assert!(record.warnings()[0].starts_with("POOR READ"));
    }

    /// A read that ends in front of graded catalogue sites says so, after the other two read
    /// warnings, and names the sites in the CSV.
    #[test]
    fn a_read_cut_short_of_its_catalogue_sites_is_warned_and_the_sites_named() {
        let mut record = cached_record(Path::new("2024900053_pncA-Ber-fw.ab1"));
        assert_eq!(csv_cell(&record, "cut_sites"), "");
        assert!(record.warnings().is_empty());

        record.cut_sites = vec!["p.Ala102?".to_string(), "p.Tyr103?".to_string()];
        assert_eq!(csv_cell(&record, "cut_sites"), "p.Ala102?, p.Tyr103?");
        let warning = "READ STOPPED SHORT: the read ends in front of 2 graded catalogue \
                       site(s) of its product, so a resistance mutation there would not have \
                       been seen - repeat the read to cover them.";
        assert_eq!(record.warnings(), [warning]);
        assert_eq!(csv_cell(&record, "warning"), warning);
        let de = crate::localize::Lang::for_test("de");
        assert!(record.warnings_in(de)[0].starts_with("READ ZU KURZ"));

        // Behind NotMtbc and MixedTrace, which name a contamination and so come first.
        record.not_mtbc = Some(NotMtbc {
            best: "Mycobacterium avium".to_string(),
            identity: 99.0,
        });
        record.mixed_trace = Some(MixedTrace {
            sites: 12,
            examined: 800,
        });
        let warnings = record.warnings();
        assert_eq!(warnings.len(), 3);
        assert!(warnings[0].starts_with("NOT THE M. TUBERCULOSIS COMPLEX"));
        assert!(warnings[1].starts_with("MIXED TRACE"));
        assert!(warnings[2].starts_with("READ STOPPED SHORT"));

        // A poor read only says why it is poor.
        record.poor_read = Some(PoorRead::TooShort { len: 45 });
        assert_eq!(record.warnings().len(), 1);
    }

    /// A poor read has no calls, so it must carry no cut sites either: the CSV column, the
    /// sample-summary flag and the preview all read the field, not the warning list.
    #[test]
    fn a_poor_read_carries_no_cut_sites() {
        let reference = crate::pnca::PNCA_H37RV.to_vec();
        let read = reference[..reference.len() / 2].to_vec();
        let hits = identify_sequence_pnca(&read);
        let record = |poor| {
            record_from_hits(
                "2024900053".to_string(),
                Some(Ab1Gene::PncA),
                "2024900053_pncA-Ber-fw.ab1".to_string(),
                PathBuf::from("2024900053_pncA-Ber-fw.ab1"),
                None,
                poor,
                hits.clone(),
            )
        };
        assert!(!record(None).cut_sites.is_empty());
        let poor = record(Some(PoorRead::TooShort { len: 45 }));
        assert!(poor.cut_sites.is_empty());
        assert_eq!(csv_cell(&poor, "cut_sites"), "");
    }

    /// The listed sites a susceptible pncA verdict passed over reach the CSV and the PDF, not
    /// only the pane (`tickets/mtbc-assays/15`): the report of a read called susceptible says
    /// which of the 191 sites it never reached.
    #[test]
    fn a_susceptible_pnca_read_reports_the_sites_its_verdict_passed_over() {
        let reference = crate::pnca::PNCA_H37RV.to_vec();
        let read_as = |read: &[u8], poor| {
            record_from_hits(
                "2024900053".to_string(),
                Some(Ab1Gene::PncA),
                "2024900053_pncA-Ber-fw.ab1".to_string(),
                PathBuf::from("2024900053_pncA-Ber-fw.ab1"),
                None,
                poor,
                identify_sequence_pnca(read),
            )
        };
        let record = |read: &[u8]| read_as(read, None);

        // The class of `mtbc-assays/14`: susceptible, two listed sites short.
        let short = record(&reference[..596]);
        assert_eq!(short.susceptibility_calls.pnca.is_susceptible, Some(true));
        assert_eq!(short.ungraded_cut_sites(), ["p.Val183?", "c.560G>?"]);
        assert_eq!(
            csv_cell(&short, "ungraded_cut_sites"),
            "p.Val183?, c.560G>?"
        );
        let note = short.ungraded_cut_sites_note_in(Lang::english()).unwrap();
        assert!(note.contains("p.Val183?, c.560G>?"), "{note}");

        // A read of the whole called region passed nothing over, and says nothing.
        let full = record(&reference);
        assert_eq!(full.susceptibility_calls.pnca.is_susceptible, Some(true));
        assert!(full.ungraded_cut_sites().is_empty());
        assert_eq!(csv_cell(&full, "ungraded_cut_sites"), "");
        assert_eq!(full.ungraded_cut_sites_note_in(Lang::english()), None);

        // Without a susceptible verdict there is nothing that passed a site over: a half read
        // has the cut-site warning instead, and its ungraded cell stays empty even though it
        // missed dozens of ungraded sites too.
        let half = record(&reference[..reference.len() / 2]);
        assert_eq!(half.susceptibility_calls.pnca.is_susceptible, None);
        assert!(!half.cut_sites.is_empty());
        assert!(
            !half
                .susceptibility_calls
                .pnca
                .ungraded_sites_missed
                .is_empty(),
            "the half read does miss ungraded sites"
        );
        assert_eq!(csv_cell(&half, "ungraded_cut_sites"), "");

        // A poor read reports nothing at all, like every other derived cell. Built through
        // `record_from_hits`, whose own calls are already empty, and then with the verdict and
        // the calls left in place, which is what the guard in `ungraded_cut_sites` is for.
        let poor = read_as(&reference[..596], Some(PoorRead::TooShort { len: 45 }));
        assert_eq!(csv_cell(&poor, "ungraded_cut_sites"), "");
        let poor_with_calls = SampleSusceptibilityRecord {
            poor_read: Some(PoorRead::TooShort { len: 45 }),
            ..short.clone()
        };
        assert_eq!(
            poor_with_calls.susceptibility_calls.pnca.is_susceptible,
            Some(true),
            "the calls are still there, so only the poor-read guard can empty the cell"
        );
        assert!(poor_with_calls.ungraded_cut_sites().is_empty());
        assert_eq!(csv_cell(&poor_with_calls, "ungraded_cut_sites"), "");
    }

    /// A pncA read without a verdict always has something to repeat: either it stopped short of
    /// a graded site (the cut-site warning) or it holds a call with a tag of its own. Since
    /// version 98 the ungraded sites no longer withhold the verdict, so no read falls in the
    /// gap between the two scopes and says nothing at all (`tickets/mtbc-assays/14`).
    #[test]
    fn a_pnca_read_without_a_verdict_says_why() {
        let reference = crate::pnca::PNCA_H37RV.to_vec();
        for end in [200, 400, 500, 560, 580, 596, 600, reference.len()] {
            for start in [0, 40] {
                let hits = identify_sequence_pnca(&reference[start..end]);
                let calls = susceptibility_from_hits(&hits).1;
                if calls.pnca.is_susceptible.is_some() {
                    continue;
                }
                let cut = cut_catalogue_sites(Some(Ab1Gene::PncA), &hits, &calls);
                let tagged = calls
                    .pnca
                    .snp_calls
                    .iter()
                    .any(crate::pnca::PncaSnpCall::has_tag);
                let (read, _) = calls.pnca.sites_read;
                assert!(
                    !cut.is_empty() || tagged || read == 0,
                    "{start}..{end} has no verdict and nothing to say"
                );
            }
        }
        // The class of `tickets/mtbc-assays/14` is judged rather than merely explained.
        let hits = identify_sequence_pnca(&reference[..596]);
        let calls = susceptibility_from_hits(&hits).1;
        assert_eq!(calls.pnca.is_susceptible, Some(true));
        assert!(cut_catalogue_sites(Some(Ab1Gene::PncA), &hits, &calls).is_empty());
    }

    /// What the pncA reads of the laboratory set are judged as, by verdict and by what the read
    /// has to say when there is none: the measurement of `tickets/mtbc-assays/14`. The counts
    /// are printed, not asserted, so a reference or catalogue change that moves them shows up as
    /// output rather than a failure; the one thing it does assert is the ticket's result, that
    /// no read reports nothing at all. Only pncA files are analysed, so it runs in a fraction of
    /// `just lab-id-test`; nothing is cached and no lab number is printed.
    #[test]
    #[ignore = "needs the lab's reads (TB_LAB_ID_TEST_DIR); run with `just pnca-verdict-count`"]
    fn report_pnca_verdicts_on_the_lab_set() {
        let sequences = crate::sample_summary::lab_comparison::lab_test_dir().join("sequences");
        if !sequences.is_dir() {
            eprintln!(
                "pncA measurement skipped: {} not found (set TB_LAB_ID_TEST_DIR)",
                sequences.display()
            );
            return;
        }
        let mut files: Vec<PathBuf> = walkdir::WalkDir::new(&sequences)
            .into_iter()
            .filter_map(Result::ok)
            .map(walkdir::DirEntry::into_path)
            .filter(|path| {
                path.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("ab1"))
                    && matches!(
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| parse_ab1_filename(n).1),
                        Some(Some(Ab1Gene::PncA))
                    )
            })
            .collect();
        files.sort();

        let (mut poor, mut susceptible, mut resistant) = (0, 0, 0);
        let (mut silent, mut cut, mut tagged, mut no_sites) = (0, 0, 0, 0);
        let (mut two_short, mut two_short_susceptible) = (0, 0);
        for path in &files {
            let Some((sample_id, gene, file_name, poor_read, _mixed, hits)) = align_ab1(path)
            else {
                continue;
            };
            let record = record_from_hits(
                sample_id,
                gene,
                file_name,
                path.clone(),
                None,
                poor_read,
                hits,
            );
            if record.poor_read.is_some() {
                poor += 1;
                continue;
            }
            let pnca = &record.susceptibility_calls.pnca;
            let sites = pnca.sites_read;
            if sites == (189, 191) {
                two_short += 1;
                two_short_susceptible += usize::from(pnca.is_susceptible == Some(true));
            }
            match pnca.is_susceptible {
                Some(true) => susceptible += 1,
                Some(false) => resistant += 1,
                None => {
                    if sites.0 == 0 {
                        no_sites += 1;
                    } else if !record.cut_sites.is_empty() {
                        cut += 1;
                    } else if pnca.snp_calls.iter().any(crate::pnca::PncaSnpCall::has_tag) {
                        tagged += 1;
                    } else {
                        silent += 1;
                        println!("  silent: {}", pnca.ungraded_sites_missed.join(", "));
                    }
                }
            }
        }
        println!(
            "pncA reads: {} ({poor} poor, {} usable)\n  \
             susceptible {susceptible}, resistant {resistant}\n  \
             no verdict: {cut} cut short, {tagged} with a finding, {no_sites} without a site, \
             {silent} silent\n  \
             sites_read == (189, 191): {two_short}, of them susceptible {two_short_susceptible}",
            files.len(),
            files.len() - poor,
        );
        assert_eq!(silent, 0, "a pncA read reported nothing at all");
    }

    /// Every gene's calls are computed from the same hit, so the warning has to go by the
    /// read's own gene: an hsp65 read must not collect the catalogue genes' uncovered sites.
    #[test]
    fn only_the_read_s_own_gene_contributes_cut_sites() {
        let read = {
            let reference = crate::pnca::PNCA_H37RV.to_vec();
            reference[..reference.len() / 2].to_vec()
        };
        let hits = identify_sequence_pnca(&read);
        let calls = susceptibility_from_hits(&hits).1;
        // As a pncA read it stopped short of sites; as a read of any other gene it did not.
        assert!(!cut_catalogue_sites(Some(Ab1Gene::PncA), &hits, &calls).is_empty());
        for gene in [Ab1Gene::Hsp65, Ab1Gene::Rrs16S, Ab1Gene::Erm41] {
            assert_eq!(
                cut_catalogue_sites(Some(gene), &hits, &calls),
                Vec::<String>::new(),
                "{gene:?} is not a catalogue gene and has no sites of its own"
            );
        }
        assert_eq!(
            cut_catalogue_sites(None, &hits, &calls),
            Vec::<String>::new()
        );
    }

    /// The preview and the PDFs follow the language; the CSV report stays English.
    #[test]
    fn poor_read_texts_follow_the_language_but_the_csv_stays_english() {
        let de = crate::localize::Lang::for_test("de");
        let poor = PoorRead::LowQuality { mean: 19.5 };
        assert_eq!(poor.text(de), "mittlere Qualität 19.5 (Minimum 20)");
        assert_eq!(poor.to_string(), "mean quality 19.5 (minimum 20)");
        let mut record = cached_record(Path::new("2024900053_hsp65.ab1"));
        record.poor_read = Some(poor);
        assert_eq!(
            record.warnings_in(de),
            ["SCHLECHTER READ: mittlere Qualität 19.5 (Minimum 20)."]
        );
        assert_eq!(
            csv_cell(&record, "warning"),
            "POOR READ: mean quality 19.5 (minimum 20)."
        );
        assert_eq!(species_label(NO_SPECIES_MATCH, de), "kein Treffer >= 96 %");
        assert_eq!(
            species_label(NO_SPECIES_MATCH, Lang::english()),
            NO_SPECIES_MATCH
        );
        assert_eq!(
            species_label(&no_species_span(400), Lang::english()),
            "no alignment >= 400 bp"
        );
        assert_eq!(
            species_label(&no_species_span(400), de),
            "kein Alignment >= 400 bp"
        );
        assert_eq!(
            species_label(NO_SPECIES_ASSAY, de),
            "nicht zur Identifikation verwendet"
        );
    }

    #[test]
    fn poor_read_is_listed_without_results() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("2024900053_rrl.ab1");
        let seq = [b'N'; 5];
        std::fs::write(
            &path,
            super::super::abif(&[(b"PBAS", 2, &seq), (b"PCON", 2, &[0; 5])]),
        )
        .unwrap();
        let rec = analyse_ab1_file(&path, None, (0, 0)).unwrap();
        assert!(rec.poor_read.is_some());
        assert!(rec.is_listed());
        assert_eq!((&rec.species, &rec.species_gtdb), (&None, &None));
        assert_eq!((rec.identity, rec.identity_gtdb), (None, None));
        assert_eq!(rec.is_susceptible, None);
        assert_eq!(rec.susceptibility_calls.to_string(), "");

        let out = dir.path().join("report.csv");
        write_ab1_csv(std::slice::from_ref(&rec), &out, 0).unwrap();
        let csv = std::fs::read_to_string(&out).unwrap();
        assert!(csv.contains("2024900053_rrl.ab1"), "{csv}");
        assert!(csv.contains("POOR READ: "), "{csv}");

        let rare = dir.path().join("rare.csv");
        write_rare_mutations_csv(std::slice::from_ref(&rec), &rare, 0).unwrap();
        assert!(!rare.exists());
    }

    #[test]
    fn snp_calls_cell_omits_empty_tags() {
        let calls = [(0, String::new()), (1, "A".to_string()), (2, String::new())];
        assert_eq!(snp_calls_str(calls.into_iter()), "A");
    }

    #[test]
    fn rrs3end_resistance_enters_the_combined_verdict() {
        use super::super::rrs3end::RrsSnpCall3End;
        let mut h = hit("Mycobacterium abscessus", 99.0);
        h.source = RefSource::Ncbi;
        h.rrs_snp_calls_3end = vec![RrsSnpCall3End {
            ref_pos: 1400,
            query_base: Some(b'G'),
            wt_base: b'A',
            resistance_bases: [(b'G', (vec!["amikacin".to_string()], "A1408G".to_string()))]
                .into_iter()
                .collect(),
            deleted: false,
        }];
        let (verdict, calls) = susceptibility_from_hits(&[h]);
        assert_eq!(calls.rrs3end.is_susceptible, Some(false));
        assert_eq!(calls.rrs3end.is_susceptible_rare, Some(false));
        assert_eq!(verdict, Some(false));
    }

    #[test]
    fn massiliense_is_susceptible_whatever_position_28_shows() {
        use super::super::erm41::Erm41Position28;
        let mut h = hit(DESC_MASSILIENSE, 99.0);
        h.erm41_position_28_opt = Some(Erm41Position28::T28);
        let (verdict, calls) = susceptibility_from_hits(&[h]);
        assert_eq!(calls.erm41.is_susceptible, Some(true));
        assert_eq!(verdict, Some(true));
        assert_eq!(susceptibility_from_hits(&[]).0, None);
    }

    #[test]
    fn report_age_filter() {
        let now = SystemTime::now();
        let days_ago = |days: u64| Some(now - Duration::from_secs(days * 86_400));
        assert!(within_report_age(days_ago(40), 0, now));
        assert!(!within_report_age(days_ago(40), 30, now));
        assert!(within_report_age(days_ago(10), 30, now));
        assert!(within_report_age(None, 30, now));
        assert!(within_report_age(
            Some(now + Duration::from_secs(300)),
            30,
            now
        ));
    }

    #[test]
    fn rare_mutations_csv_removed_when_nothing_qualifies() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("rare_mutations.csv");
        let mut rec = cached_record(&dir.path().join("2024900053_rrl.ab1"));
        rec.identity = Some(99.0);
        rec.susceptibility_calls.rrl.is_susceptible_rare = Some(false);

        write_rare_mutations_csv(std::slice::from_ref(&rec), &out, 30).unwrap();
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("2024900053")
        );

        // 0 days is no age limit.
        rec.file_created = Some(SystemTime::now() - Duration::from_secs(40 * 86_400));
        write_rare_mutations_csv(std::slice::from_ref(&rec), &out, 0).unwrap();
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("2024900053")
        );

        // Outside the age window: the earlier file must not linger.
        write_rare_mutations_csv(&[rec], &out, 30).unwrap();
        assert!(!out.exists());
        // Nothing to remove is fine too.
        write_rare_mutations_csv(&[], &out, 30).unwrap();
    }

    #[test]
    fn resistant_mtb_rrs_read_is_in_the_rare_mutations_csv() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("rare_mutations.csv");
        let mut h = hit("Mycobacterium tuberculosis", 99.0);
        h.rrs_mtb_snp_calls = vec![super::super::rrs_mtb::RrsMtbSnpCall {
            ref_pos: 1400,
            query_base: Some(b'G'),
            wt_base: b'A',
            ecoli_pos: 1408,
            resistance_bases: [(b'G', vec!["amikacin".to_string()])].into_iter().collect(),
            uncertain_alts: Vec::new(),
            interim_drugs: Default::default(),
            deleted: false,
            outside_protocol: false,
        }];
        let (verdict, calls) = susceptibility_from_hits(&[h]);
        assert_eq!(verdict, Some(false));
        let mut rec = cached_record(&dir.path().join("2024900054_rrs289.ab1"));
        rec.identity = Some(99.0);
        rec.susceptibility_calls = calls;

        write_rare_mutations_csv(&[rec], &out, 0).unwrap();
        let csv = std::fs::read_to_string(&out).unwrap();
        assert!(csv.contains("A1401G (amikacin"), "{csv}");
        let mut lines = csv.lines();
        let header = lines.next().unwrap();
        assert!(
            header.ends_with(",warning,rrs_mtb_species_validated"),
            "{header}"
        );
        let row = lines.next().unwrap();
        assert!(row.ends_with(",true") || row.ends_with(",false"), "{row}");
    }

    #[test]
    fn memory_cache_ignores_hits_of_a_changed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("2024900055_16S.ab1");
        std::fs::write(&path, b"first").unwrap();
        let path = path.canonicalize().unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let mut record = cached_record(&path);
        record.poor_read = Some(PoorRead::TooShort { len: 45 });
        insert_hits(
            path.clone(),
            file_stamp(Some(&meta)),
            record_analysis(&record),
        );
        let cached = cached_hits(&path, &meta).unwrap();
        assert_eq!(cached.hits.len(), 1);
        assert_eq!(cached.poor_read, Some(PoorRead::TooShort { len: 45 }));

        std::fs::write(&path, b"rewritten, longer").unwrap();
        let changed = std::fs::metadata(&path).unwrap();
        assert!(cached_hits(&path, &changed).is_none());
    }

    #[test]
    fn preload_of_a_missing_cache_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cache_file = dir.path().join("none.sqlite");
        assert_eq!(preload_disk_cache(&cache_file), 0);
        assert!(!cache_file.exists());
    }

    /// Writes an `.ab1` of `bases` with the qualities `qual`, whose peaks sit `period` scans
    /// apart except between the calls `at` and `at + 1` of `widen = Some((at, factor))`, which
    /// are `factor` periods apart — the signature of a base the basecaller merged into its
    /// neighbour.
    fn ab1_with_spacing(
        dir: &std::path::Path,
        name: &str,
        bases: &[u8],
        qual: &[u8],
        period: u16,
        widen: Option<(usize, f32)>,
    ) -> std::path::PathBuf {
        let mut locs: Vec<u16> = (0..bases.len() as u16).map(|i| 100 + i * period).collect();
        if let Some((at, factor)) = widen {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a test's own small numbers"
            )]
            let extra = (f32::from(period) * (factor - 1.0)) as u16;
            for loc in &mut locs[at + 1..] {
                *loc += extra;
            }
        }
        let ploc: Vec<u8> = locs.iter().flat_map(|l| l.to_be_bytes()).collect();
        let file = crate::abif(&[(b"PBAS", 2, bases), (b"PCON", 2, qual), (b"PLOC", 2, &ploc)]);
        let path = dir.join(name);
        std::fs::write(&path, file).unwrap();
        path
    }

    /// The ethA product with the base at `drop` taken out: a single-base deletion, which without
    /// the trace check is a graded frameshift.
    fn etha_read_with_a_dropped_base(drop: usize) -> Vec<u8> {
        let mut read = etha_product();
        read.remove(drop);
        read
    }

    /// The first 600 bases of the H37Rv ethA CDS, the read the ethA tests start from.
    fn etha_product() -> Vec<u8> {
        let reference = crate::parse_multi_fasta(crate::REF_ETHA_H37RV)
            .swap_remove(0)
            .2;
        reference[crate::etha::UPSTREAM_FLANK..crate::etha::UPSTREAM_FLANK + 600].to_vec()
    }

    /// Where the test reads drop a base: `c.331del`, which the catalogue lists no row for, so
    /// the only grade it can carry is the frameshift class.
    const DROP: usize = 330;

    /// A base the catalogue *does* list a row for (`c.300del`, the row `p.His101fs`), so the
    /// grade comes from the row rather than the class.
    const LISTED_DROP: usize = 299;

    /// The verdict and the ethA calls of a read written with the given peak spacing. `poor_flank`
    /// puts the two calls around the gap below [`indel_trace::MIN_FLANK_QUALITY`].
    fn etha_verdict(
        widen: Option<(usize, f32)>,
        poor_flank: bool,
    ) -> (Option<bool>, Vec<crate::catalogue_cds::CdsSnpCall>) {
        etha_verdict_at(DROP, widen, poor_flank)
    }

    /// As [`etha_verdict`], for a read that drops the base at `drop`.
    fn etha_verdict_at(
        drop: usize,
        widen: Option<(usize, f32)>,
        poor_flank: bool,
    ) -> (Option<bool>, Vec<crate::catalogue_cds::CdsSnpCall>) {
        let dir = tempfile::tempdir().unwrap();
        let read = etha_read_with_a_dropped_base(drop);
        let mut qual = vec![40u8; read.len()];
        if poor_flank {
            qual[drop - 1] = 12;
            qual[drop] = 12;
        }
        let path = ab1_with_spacing(
            dir.path(),
            "2023900044 ethA_ethAf1mod.ab1",
            &read,
            &qual,
            12,
            widen,
        );
        let (_, _, _, poor, _, hits) = align_ab1(&path).expect("the file parses");
        assert!(poor.is_none(), "the synthetic read is not a poor read");
        let hit = hits.into_iter().next().expect("a hit");
        let calls = hit.etha_snp_calls.clone();
        (crate::etha::is_susceptible_etha(&calls), calls)
    }

    /// The gap is one base period wide, like its neighbours: the template really lacks the base.
    #[test]
    fn an_evenly_spaced_one_base_gap_is_called_a_frameshift() {
        let (verdict, calls) = etha_verdict(None, false);
        let gap = calls
            .iter()
            .find(|c| c.single_gap().is_some())
            .expect("the deletion is called");
        assert_eq!(
            verdict,
            Some(false),
            "a frameshift makes the read resistant"
        );
        assert!(
            gap.call_tag_in(Lang::english())
                .contains("loss of function"),
            "tag: {}",
            gap.call_tag_in(Lang::english())
        );
    }

    /// The trace between the flanking calls is two base periods wide, so it has room for a peak
    /// nobody called: the gap is the basecaller's, and carries no grade.
    #[test]
    fn a_compression_gives_a_finding_and_no_verdict() {
        let (verdict, calls) = etha_verdict(Some((DROP - 1, 2.0)), false);
        let gap = calls
            .iter()
            .find(|c| c.single_gap().is_some())
            .expect("the deletion is still called");
        assert_eq!(verdict, None, "no verdict rests on an unsupported gap");
        let tag = gap.call_tag_in(Lang::english());
        assert!(!tag.contains("loss of function"), "tag: {tag}");
        assert!(tag.contains("not supported by the trace"), "tag: {tag}");
    }

    /// The same compression in a read the aligner takes the reverse complement of: the trace runs
    /// the other way from the alignment there, so only a correct mapping finds the right peaks.
    #[test]
    fn a_compression_is_found_in_a_reverse_read() {
        let dir = tempfile::tempdir().unwrap();
        let read = crate::reverse_complement(&etha_read_with_a_dropped_base(DROP));
        // Reversing turns the call before the gap, DROP - 1, into this one.
        let at = read.len() - 1 - DROP;
        let path = ab1_with_spacing(
            dir.path(),
            "2023900044 ethA_ethAr1mod.ab1",
            &read,
            &vec![40u8; read.len()],
            12,
            Some((at, 2.0)),
        );
        let (_, _, _, poor, _, hits) = align_ab1(&path).expect("the file parses");
        assert!(poor.is_none());
        let hit = hits.into_iter().next().expect("a hit");
        assert!(hit.is_reverse, "the read is aligned reverse-complemented");
        let tag = hit
            .etha_snp_calls
            .iter()
            .find(|c| c.single_gap().is_some())
            .expect("the deletion is called")
            .call_tag_in(Lang::english());
        assert!(tag.contains("not supported by the trace"), "tag: {tag}");
        assert_eq!(crate::etha::is_susceptible_etha(&hit.etha_snp_calls), None);
    }

    /// Poor calls around the gap say nothing about the template either way.
    #[test]
    fn a_gap_between_poor_calls_carries_no_grade() {
        let (verdict, _) = etha_verdict(None, true);
        assert_eq!(verdict, None);
    }

    /// A gap the catalogue lists by name is judged by its row, as before the check existed.
    #[test]
    fn a_listed_gap_the_trace_supports_keeps_its_catalogue_grade() {
        let (verdict, calls) = etha_verdict_at(LISTED_DROP, None, false);
        let tag = calls
            .iter()
            .find(|c| c.single_gap().is_some())
            .expect("the deletion is called")
            .call_tag_in(Lang::english());
        assert!(tag.contains("catalogue"), "tag: {tag}");
        assert_eq!(verdict, Some(false), "the row makes the read resistant");
    }

    /// The same listed gap over a compression: a basecaller artefact falls on a catalogued
    /// position as readily as anywhere else, so the row's grade is withheld too.
    #[test]
    fn a_listed_gap_the_trace_speaks_against_carries_no_grade() {
        let (verdict, calls) = etha_verdict_at(LISTED_DROP, Some((LISTED_DROP - 1, 2.0)), false);
        let tag = calls
            .iter()
            .find(|c| c.single_gap().is_some())
            .expect("the deletion is still called")
            .call_tag_in(Lang::english());
        assert!(tag.contains("not supported by the trace"), "tag: {tag}");
        assert_eq!(verdict, None, "no verdict rests on an unsupported gap");
    }

    /// In a run of one base the aligner puts the gap at one end, but the base the caller missed
    /// may be any of the run: `c.300del` lies in the run `c.300`–`c.301`, and here the trace is
    /// wide at the junction the gap is not placed at.
    #[test]
    fn a_listed_gap_in_a_run_is_judged_over_the_whole_run() {
        let product = etha_product();
        assert_eq!(
            product[LISTED_DROP],
            product[LISTED_DROP + 1],
            "a run of two"
        );
        let (verdict, calls) = etha_verdict_at(LISTED_DROP, Some((LISTED_DROP, 2.0)), false);
        let tag = calls
            .iter()
            .find(|c| c.single_gap().is_some())
            .expect("the deletion is still called")
            .call_tag_in(Lang::english());
        assert!(tag.contains("not supported by the trace"), "tag: {tag}");
        assert_eq!(verdict, None);
    }

    /// The same for each junction of a run of four (`c.338`–`c.341`, the row `p.Asn114fs`).
    #[test]
    fn a_compression_anywhere_in_a_run_of_four_withholds_the_grade() {
        const RUN_DROP: usize = 337;
        let product = etha_product();
        assert!(
            product[RUN_DROP..RUN_DROP + 4]
                .iter()
                .all(|&b| b == product[RUN_DROP]),
            "a run of four"
        );
        // Three calls are left of the run; the junctions are before, between and after them.
        for wide in RUN_DROP - 1..=RUN_DROP + 2 {
            let (verdict, _) = etha_verdict_at(RUN_DROP, Some((wide, 2.0)), false);
            assert_eq!(verdict, None, "trace wide after call {wide}");
        }
        let (verdict, _) = etha_verdict_at(RUN_DROP, None, false);
        assert_eq!(verdict, Some(false), "an even run supports the deletion");
    }

    /// A reverse pncA read reaching past both primers: `identify_sequence_pnca` aligns only the
    /// part between them, so the gap's peaks are found only when the alignment's start is
    /// counted in the whole read.
    #[test]
    fn a_pnca_gap_is_traced_in_a_read_cut_at_its_primers() {
        let (amplicon, offset) = &*crate::pnca::PNCA_AMPLICON_H37RV;
        // c.200 of the CDS, after the 50-base promoter flank.
        let drop = offset + 50 + 199;
        let (before, after) = (
            b"ACGTTGCAAGCTTAGGCATCGATCCGTA".as_slice(),
            b"TTGACCGGTAACGTTCAGGCATAAGCTCGATCGGAT".as_slice(),
        );
        let mut forward = [before, amplicon.as_slice(), after].concat();
        forward.remove(before.len() + drop);
        let read = crate::reverse_complement(&forward);
        let cut = crate::trim_start_end_range(&read, crate::PNCA_FWD_START, crate::PNCA_FWD_END);
        assert!(
            cut.start > 0 && cut.end < read.len(),
            "the read reaches past both primers"
        );
        // The gap lies between the forward calls `before.len() + drop - 1` and the next one.
        let at = read.len() - 1 - (before.len() + drop);
        let verdict = |widen: Option<(usize, f32)>| {
            let dir = tempfile::tempdir().unwrap();
            let path = ab1_with_spacing(
                dir.path(),
                "2023900044 pncA_pncA-Ber-rv.ab1",
                &read,
                &vec![40u8; read.len()],
                12,
                widen,
            );
            let (_, _, _, poor, _, hits) = align_ab1(&path).expect("the file parses");
            assert!(poor.is_none());
            let hit = hits.into_iter().next().expect("a hit");
            assert!(hit.is_reverse, "the read is aligned reverse-complemented");
            let tag = hit
                .pnca_snp_calls
                .iter()
                .find(|c| c.single_gap().is_some())
                .expect("the deletion is called")
                .call_tag_in(Lang::english());
            (
                crate::pnca::pnca_susceptibility_calls(&hit).is_susceptible,
                tag,
            )
        };
        let (even, tag) = verdict(None);
        assert_eq!(
            even,
            Some(false),
            "a supported frameshift is resistant; tag: {tag}"
        );
        let (wide, tag) = verdict(Some((at, 2.0)));
        assert!(tag.contains("not supported by the trace"), "tag: {tag}");
        assert_eq!(wide, None);
    }
}
