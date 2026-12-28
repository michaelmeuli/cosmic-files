use std::fs::Metadata;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::sequencing::PoorRead;
use crate::sequencing::batch::Ab1Gene;
use crate::sequencing::erm41::Erm41Position28;
use crate::sequencing::rrl::RrlPosition2058_2059;
use crate::sequencing::rrs::RrsPosition403;
use crate::sequencing::rrs3end::Rrs3EndPosition1248;
use crate::sequencing::sample_summary::SampleSummary;
use crate::sequencing::tb_data::TbProfilerJson;
use crate::sequencing::{
    Ab1Channels, DESC_ABSCESSUS, DESC_BOLLETII, DESC_MASSILIENSE, SampleSusceptibilityRecord,
    SeqData, SeqIdHit, SusceptibilityCalls,
};
use crate::trash::{TrashItem, TrashItemSize};

/// The role of an item in the grouping of AB1 reads by sample ("Show as samples", the toggle
/// TB-Profiler results use too; `scan::group_ab1_samples`).
#[derive(Clone, Debug, Default)]
pub enum Ab1SampleRole {
    /// Not an AB1 read of a sample with a lab number.
    #[default]
    None,
    /// An AB1 read with a lab number and a known gene: hidden while reads are shown as samples.
    Read,
    /// The virtual item of one sample, shown only while reads are shown as samples.
    Sample(Box<Ab1Sample>),
}

/// The reads of one sample (one lab number) in a folder.
#[derive(Clone, Debug)]
pub struct Ab1Sample {
    /// The normalised 10-digit lab number.
    pub sample_id: String,
    /// The lab number as the first read writes it, for the file-name search.
    pub search_text: String,
    pub reads: Vec<PathBuf>,
    /// The genes of the reads, for the TB Lab gene filter.
    pub genes: Vec<Ab1Gene>,
    /// The reads' records, once loaded (`batch::sample_records`), sorted by gene and name.
    pub records: Option<Vec<SampleSusceptibilityRecord>>,
    /// The sample's identification from those records, in the app language.
    pub summary: Option<SampleSummary>,
    /// The scan directory whose reads of the sample the records are (every read of the lab
    /// number there, whatever its age); `None`: the reads in this folder.
    pub scan_dir: Option<PathBuf>,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ItemMetadata {
    Path {
        metadata: Metadata,
        children_opt: Option<usize>,
        tbprofilerjson_opt: Option<TbProfilerJson>,
        is_ab1: bool,
        sequence_opt: Option<SeqData>,
        is_tbprofiler_result_as_sample: bool,
        is_tbprofiler_groupable_raw_result_file: bool,
        sample_json_path_opt: Option<PathBuf>,
        sample_csv_path_opt: Option<PathBuf>,
        sample_docx_path_opt: Option<PathBuf>,
        is_susceptible: Option<bool>,
        susceptibility_calls: SusceptibilityCalls,
        /// Grouping of AB1 reads by sample ("Show as samples").
        ab1_sample: Ab1SampleRole,
    },
    Trash {
        size: TrashItemSize,
        entry: TrashItem,
    },
    SimpleDir {
        entries: u64,
    },
    SimpleFile {
        size: u64,
    },
    #[cfg(feature = "gvfs")]
    GvfsPath {
        mtime: u64,
        size_opt: Option<u64>,
        children_opt: Option<usize>,
        is_dir: bool,
    },
    #[cfg(feature = "russh")]
    RusshPath {
        mtime: u64,
        size_opt: Option<u64>,
        children_opt: Option<usize>,
        is_tbprofiler_json: bool,
        tbprofilerjson_opt: Option<TbProfilerJson>,
        is_tbprofiler_result_as_sample: bool,
        is_tbprofiler_groupable_raw_result_file: bool,
        sample_json_path_opt: Option<PathBuf>,
        sample_csv_path_opt: Option<PathBuf>,
        sample_docx_path_opt: Option<PathBuf>,
        is_susceptible: Option<bool>,
    },
}

impl ItemMetadata {
    pub fn is_dir(&self) -> bool {
        match self {
            Self::Path { metadata, .. } => metadata.is_dir(),
            Self::Trash { size, .. } => match size {
                TrashItemSize::Entries(_) => true,
                TrashItemSize::Bytes(_) => false,
            },
            Self::SimpleDir { .. } => true,
            Self::SimpleFile { .. } => false,
            #[cfg(feature = "gvfs")]
            Self::GvfsPath { is_dir, .. } => *is_dir,
            #[cfg(feature = "russh")]
            Self::RusshPath { children_opt, .. } => children_opt.is_some(),
        }
    }

    pub fn modified(&self) -> Option<SystemTime> {
        match self {
            Self::Path { metadata, .. } => metadata.modified().ok(),
            #[cfg(feature = "gvfs")]
            Self::GvfsPath { mtime, .. } => {
                SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(*mtime))
            }
            #[cfg(feature = "russh")]
            Self::RusshPath { mtime, .. } => {
                SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(*mtime))
            }
            _ => None,
        }
    }

    pub fn file_size(&self) -> Option<u64> {
        match self {
            Self::Path { metadata, .. } => (!metadata.is_dir()).then_some(metadata.len()),
            Self::Trash { size, .. } => match size {
                TrashItemSize::Bytes(size) => Some(*size),
                TrashItemSize::Entries(_) => None,
            },
            #[cfg(feature = "gvfs")]
            Self::GvfsPath { size_opt, .. } => *size_opt,
            #[cfg(feature = "russh")]
            Self::RusshPath { size_opt, .. } => *size_opt,
            _ => None,
        }
    }

    pub fn children_count(&self) -> Option<&usize> {
        match &self {
            ItemMetadata::Path { children_opt, .. } => children_opt.as_ref(),
            #[cfg(feature = "gvfs")]
            ItemMetadata::GvfsPath { children_opt, .. } => children_opt.as_ref(),
            #[cfg(feature = "russh")]
            ItemMetadata::RusshPath { children_opt, .. } => children_opt.as_ref(),
            _ => None,
        }
    }

    pub fn is_tbprofiler_json(&self) -> bool {
        match self {
            Self::Path {
                tbprofilerjson_opt, ..
            } => tbprofilerjson_opt.is_some(),
            #[cfg(feature = "russh")]
            Self::RusshPath {
                is_tbprofiler_json, ..
            } => *is_tbprofiler_json,
            _ => false,
        }
    }

    pub fn is_ab1(&self) -> bool {
        match self {
            Self::Path { is_ab1, .. } => *is_ab1,
            _ => false,
        }
    }

    pub fn erm41position28_call(&self) -> Erm41Position28 {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()
                .and_then(|s| s.seq_id_hits.first()?.erm41_position_28_opt)
                .unwrap_or(Erm41Position28::Undetermined),
            _ => Erm41Position28::Undetermined,
        }
    }

    pub fn is_erm41position28(&self) -> bool {
        !matches!(self.erm41position28_call(), Erm41Position28::Undetermined)
    }

    pub fn ab1_chromatogram(&self) -> Option<&Ab1Channels> {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()?
                .read_opt
                .as_ref()?
                .chromatogram_opt
                .as_ref(),
            _ => None,
        }
    }

    /// `true` once the preview has read the AB1 file itself (chromatogram, lengths, quality).
    pub fn ab1_read_loaded(&self) -> bool {
        matches!(
            self,
            Self::Path {
                sequence_opt: Some(SeqData {
                    read_opt: Some(_),
                    ..
                }),
                ..
            }
        )
    }

    /// `true` once this item's AB1 file has been analysed, even if no hit passed the identity
    /// filter ([`SeqData::analysed`]).
    pub fn ab1_analysed(&self) -> bool {
        matches!(
            self,
            Self::Path {
                sequence_opt: Some(SeqData { analysed: true, .. }),
                ..
            }
        )
    }

    /// State of the preview's "show alignments below [`crate::sequencing::MIN_SEQ_ID_IDENTITY`]" request; `NotLoaded` for items
    /// without AB1 data.
    pub fn ab1_more_hits(&self) -> crate::sequencing::MoreHits {
        match self {
            Self::Path {
                sequence_opt: Some(sequence),
                ..
            } => sequence.more_hits,
            _ => crate::sequencing::MoreHits::NotLoaded,
        }
    }

    pub fn rrl_position_2058_2059_call(&self) -> RrlPosition2058_2059 {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()
                .and_then(|s| s.seq_id_hits.first()?.rrl_position_2058_2059_opt)
                .unwrap_or(RrlPosition2058_2059::Undetermined),
            _ => RrlPosition2058_2059::Undetermined,
        }
    }

    pub fn is_rrl_position_2058_2059(&self) -> bool {
        !matches!(
            self.rrl_position_2058_2059_call(),
            RrlPosition2058_2059::Undetermined
        )
    }

    pub fn rrs3endposition_call(&self) -> Rrs3EndPosition1248 {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()
                .and_then(|s| s.seq_id_hits.first()?.rrs3end_position_1248_opt)
                .unwrap_or(Rrs3EndPosition1248::Undetermined),
            _ => Rrs3EndPosition1248::Undetermined,
        }
    }

    /// 16S position-403 call of the read (the same on every hit), or `None` if the read has no
    /// such site (anchors not found, not a 16S read, or no sequence data yet).
    pub fn rrs_position_403_call(&self) -> Option<RrsPosition403> {
        match self {
            Self::Path { sequence_opt, .. } => {
                sequence_opt
                    .as_ref()?
                    .seq_id_hits
                    .first()?
                    .rrs_position_403_opt
            }
            _ => None,
        }
    }

    pub fn is_rrs3endposition(&self) -> bool {
        !matches!(
            self.rrs3endposition_call(),
            Rrs3EndPosition1248::Undetermined
        )
    }

    pub fn seq_id_hits(&self) -> &[SeqIdHit] {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()
                .map(|s| s.seq_id_hits.as_slice())
                .unwrap_or(&[]),
            _ => &[],
        }
    }

    pub fn is_seq_id(&self) -> bool {
        self.seq_id_hits()
            .iter()
            .any(|h| h.identity >= crate::sequencing::MIN_SEQ_ID_IDENTITY)
    }

    pub fn sequence_length(&self) -> Option<usize> {
        match self {
            Self::Path { sequence_opt, .. } => {
                Some(sequence_opt.as_ref()?.read_opt.as_ref()?.length)
            }
            _ => None,
        }
    }

    pub fn sequence_length_trimmed(&self) -> Option<usize> {
        match self {
            Self::Path { sequence_opt, .. } => {
                Some(sequence_opt.as_ref()?.read_opt.as_ref()?.trimmed_length)
            }
            _ => None,
        }
    }

    /// Why the read is too poor to report, from its analysis or, once the preview has read
    /// the file, from the read itself; `None` for a usable or not yet known one.
    pub fn poor_read(&self) -> Option<PoorRead> {
        match self {
            Self::Path { sequence_opt, .. } => {
                let sequence = sequence_opt.as_ref()?;
                sequence
                    .poor_read
                    .or_else(|| sequence.read_opt.as_ref().and_then(|read| read.poor_read))
            }
            _ => None,
        }
    }

    /// For a read of an *M. tuberculosis* complex resistance assay: its best match when that
    /// isn't the complex ([`crate::sequencing::batch::not_mtbc`]), from the analysis.
    pub fn not_mtbc(&self) -> Option<&crate::sequencing::batch::NotMtbc> {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt.as_ref()?.not_mtbc.as_ref(),
            _ => None,
        }
    }

    /// The warning that the read ends in front of graded catalogue sites of its own PCR
    /// product, so a resistance mutation there would not have been seen
    /// ([`crate::sequencing::cut_sites_warning`]).
    pub fn cut_sites_warning(&self) -> Option<String> {
        match self {
            Self::Path { sequence_opt, .. } => {
                let sites = &sequence_opt.as_ref()?.cut_sites;
                crate::sequencing::cut_sites_warning(sites, crate::localize::Lang::app())
            }
            _ => None,
        }
    }

    /// Second peaks across the trace, once the preview has read the file
    /// ([`crate::sequencing::mixed_trace::mixed_trace`]); `None` for a clean, poor or not yet
    /// read one.
    pub fn mixed_trace(&self) -> Option<crate::sequencing::mixed_trace::MixedTrace> {
        match self {
            Self::Path { sequence_opt, .. } => {
                sequence_opt.as_ref()?.read_opt.as_ref()?.mixed_trace
            }
            _ => None,
        }
    }

    pub fn sequence_avg_quality_trimmed(&self) -> Option<f32> {
        match self {
            Self::Path { sequence_opt, .. } => {
                sequence_opt
                    .as_ref()?
                    .read_opt
                    .as_ref()?
                    .trimmed_avg_quality_opt
            }
            _ => None,
        }
    }

    pub fn is_abscessus_seq_id(&self) -> bool {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()
                .and_then(|s| s.seq_id_hits.first())
                .map(|h| h.description == DESC_ABSCESSUS)
                .unwrap_or(false),
            _ => false,
        }
    }

    pub fn is_bolletii_seq_id(&self) -> bool {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()
                .and_then(|s| s.seq_id_hits.first())
                .map(|h| h.description == DESC_BOLLETII)
                .unwrap_or(false),
            _ => false,
        }
    }

    /// Matches both spellings: erm(41) hits use [`DESC_MASSILIENSE`], NCBI hits of other genes
    /// the full genus name.
    pub fn is_massiliense_seq_id(&self) -> bool {
        match self {
            Self::Path { sequence_opt, .. } => sequence_opt
                .as_ref()
                .and_then(|s| s.seq_id_hits.first())
                .map(|h| {
                    h.description == DESC_MASSILIENSE
                        || h.description == "Mycobacteroides abscessus subsp. massiliense"
                })
                .unwrap_or(false),
            _ => false,
        }
    }

    pub fn set_json(&mut self, json: Option<TbProfilerJson>) {
        match self {
            Self::Path {
                tbprofilerjson_opt, ..
            } => *tbprofilerjson_opt = json,
            #[cfg(feature = "russh")]
            Self::RusshPath {
                tbprofilerjson_opt, ..
            } => *tbprofilerjson_opt = json,
            _ => {}
        }
    }

    pub fn is_tbprofilerjson_opt(&self) -> bool {
        match self {
            Self::Path {
                tbprofilerjson_opt, ..
            } => tbprofilerjson_opt.is_some(),
            #[cfg(feature = "russh")]
            Self::RusshPath {
                tbprofilerjson_opt, ..
            } => tbprofilerjson_opt.is_some(),
            _ => false,
        }
    }

    pub fn is_tbprofiler_result_as_sample(&self) -> bool {
        match self {
            Self::Path {
                is_tbprofiler_result_as_sample,
                ..
            } => *is_tbprofiler_result_as_sample,
            #[cfg(feature = "russh")]
            Self::RusshPath {
                is_tbprofiler_result_as_sample,
                ..
            } => *is_tbprofiler_result_as_sample,
            _ => false,
        }
    }

    /// The sample of a virtual AB1 sample item.
    pub fn ab1_sample(&self) -> Option<&Ab1Sample> {
        match self {
            Self::Path {
                ab1_sample: Ab1SampleRole::Sample(sample),
                ..
            } => Some(sample),
            _ => None,
        }
    }

    pub fn ab1_sample_mut(&mut self) -> Option<&mut Ab1Sample> {
        match self {
            Self::Path {
                ab1_sample: Ab1SampleRole::Sample(sample),
                ..
            } => Some(sample),
            _ => None,
        }
    }

    /// A virtual sample item: a TB-Profiler sample or an AB1 sample. Shown only while
    /// "Show as samples" is on.
    pub fn is_sample_item(&self) -> bool {
        self.is_tbprofiler_result_as_sample() || self.ab1_sample().is_some()
    }

    /// A file that a sample item stands for: a TB-Profiler result file or an AB1 read. Hidden
    /// while "Show as samples" is on.
    pub fn is_grouped_into_sample(&self) -> bool {
        self.is_groupable_as_sample_tbprofiler_result_item()
            || matches!(
                self,
                Self::Path {
                    ab1_sample: Ab1SampleRole::Read,
                    ..
                }
            )
    }

    pub fn is_groupable_as_sample_tbprofiler_result_item(&self) -> bool {
        match self {
            Self::Path {
                is_tbprofiler_groupable_raw_result_file,
                ..
            } => *is_tbprofiler_groupable_raw_result_file,
            #[cfg(feature = "russh")]
            Self::RusshPath {
                is_tbprofiler_groupable_raw_result_file,
                ..
            } => *is_tbprofiler_groupable_raw_result_file,
            _ => false,
        }
    }

    pub fn json_path(&self) -> Option<&PathBuf> {
        match self {
            Self::Path {
                sample_json_path_opt,
                ..
            } => sample_json_path_opt.as_ref(),
            #[cfg(feature = "russh")]
            Self::RusshPath {
                sample_json_path_opt,
                ..
            } => sample_json_path_opt.as_ref(),
            _ => None,
        }
    }

    pub fn csv_path(&self) -> Option<&PathBuf> {
        match self {
            Self::Path {
                sample_csv_path_opt,
                ..
            } => sample_csv_path_opt.as_ref(),
            #[cfg(feature = "russh")]
            Self::RusshPath {
                sample_csv_path_opt,
                ..
            } => sample_csv_path_opt.as_ref(),
            _ => None,
        }
    }

    pub fn docx_path(&self) -> Option<&PathBuf> {
        match self {
            Self::Path {
                sample_docx_path_opt,
                ..
            } => sample_docx_path_opt.as_ref(),
            #[cfg(feature = "russh")]
            Self::RusshPath {
                sample_docx_path_opt,
                ..
            } => sample_docx_path_opt.as_ref(),
            _ => None,
        }
    }

    pub fn is_susceptible(&self) -> Option<bool> {
        match self {
            Self::Path { is_susceptible, .. } => *is_susceptible,
            #[cfg(feature = "russh")]
            Self::RusshPath { is_susceptible, .. } => *is_susceptible,
            _ => None,
        }
    }

    /// `true` if a verdict of this file rests on, or may be hiding, a mixed population
    /// ([`SusceptibilityCalls::warnings`]).
    pub fn has_susceptibility_warning(&self) -> bool {
        match self {
            Self::Path {
                susceptibility_calls,
                ..
            } => !susceptibility_calls.warnings().is_empty(),
            _ => false,
        }
    }

    pub fn susceptibility_calls(&self) -> SusceptibilityCalls {
        match self {
            Self::Path {
                susceptibility_calls,
                ..
            } => susceptibility_calls.clone(),
            _ => SusceptibilityCalls::default(),
        }
    }
}
