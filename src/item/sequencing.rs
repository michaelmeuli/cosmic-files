//! TB Profiler / AB1 sequencing extensions to [`Item`]: species & resistance calls,
//! per-gene preview panes and the chromatogram canvas.

use cosmic::iced::{Color, Length, Point, Rectangle};
use cosmic::{Element, cosmic_theme, theme, widget};
use std::borrow::Cow;
use std::path::Path;

use super::{Item, ItemMetadata};
use crate::fl;
use crate::localize::Lang;
use crate::location::Location;
use crate::sequencing::ab1_filename::Ab1GeneSet;
use crate::sequencing::atpe::atpe_statement_in;
use crate::sequencing::batch::{
    Ab1Analysis, Ab1Gene, MIN_REPORT_READ_LEN, NO_SPECIES_MATCH, RpoBRegion, parse_ab1_filename,
    poor_read_reason, species_call, species_label,
};
use crate::sequencing::ddn::ddn_statement_in;
use crate::sequencing::embb::embb_statement_in;
use crate::sequencing::erm41::{Erm41SusceptibilityCalls, is_susceptible_erm41_by_lof_snps};
use crate::sequencing::etha::etha_statement_in;
use crate::sequencing::gyra::gyra_statement_in;
use crate::sequencing::inha::inha_statement_in;
use crate::sequencing::katg::katg_statement_in;
use crate::sequencing::mixed_trace::mixed_trace;
use crate::sequencing::rpsl::rpsl_statement_in;
use crate::sequencing::rrl::{RrlPosition2058_2059, RrlSusceptibilityCalls};
use crate::sequencing::rrl_mtb::rrl_mtb_statement_in;
use crate::sequencing::rrs_mtb::rrs_mtb_statement_in;
use crate::sequencing::rrs3end::Rrs3EndPosition1248;
use crate::sequencing::rv0678::rv0678_statement_in;
use crate::sequencing::tlya::tlya_statement_in;
use crate::sequencing::{
    Ab1Channels, Ab1Read, MAX_HITS_PER_SOURCE, MIN_SEQ_ID_IDENTITY, MoreHits, PoorRead, RefSource,
    SeqData, SeqIdHit, SusceptibilityCalls, best_snp_hit, display_description, hits_from,
    is_mycobacteriaceae, parse_ab1_quality, parse_ab1_sequence,
    tb_data::{DrVariant, TB_ECOLI_MAPPING},
    trim_to_min_quality,
};
use crate::tab::Message;

/// [`SeqData`] for a listed AB1 file without reading it: only the alignment hits already in
/// [`AB1_SEQ_CACHE`](crate::sequencing::batch::AB1_SEQ_CACHE) for the file as `metadata`
/// describes it (a memory lookup). The file itself is read by [`read_ab1`] when the preview
/// needs it.
pub(super) fn cached_seq_data(path: &Path, metadata: &std::fs::Metadata) -> SeqData {
    let cached = crate::sequencing::batch::cached_hits(path, metadata);
    let analysed = cached.is_some();
    let analysis = cached.unwrap_or_default();
    SeqData {
        read_opt: None,
        analysed,
        seq_id_hits: analysis.hits,
        more_hits: MoreHits::NotLoaded,
        poor_read: analysis.poor_read,
        not_mtbc: analysis.not_mtbc,
        cut_sites: analysis.cut_sites,
    }
}

/// Parses an AB1 file's bytes for the preview: chromatogram, basecall length and
/// quality-trimmed length/quality. Blocking work: call from a worker thread.
pub fn read_ab1(path: &Path, bytes: &[u8]) -> Ab1Read {
    let ab1_seq = parse_ab1_sequence(bytes);
    let ab1_qual = parse_ab1_quality(bytes);
    let (length, trimmed_length, trimmed_avg_quality_opt) = if let Some(seq) = ab1_seq.as_ref() {
        let length = seq.len();
        let trimmed: &[u8] = match &ab1_qual {
            Some(qual) => match trim_to_min_quality(seq, qual, 20) {
                Some(trimmed) => {
                    let removed = seq.len() - trimmed.len();
                    if removed > 0 {
                        log::info!(
                            "{}: quality trimming removed {} of {} bases",
                            path.display(),
                            removed,
                            seq.len()
                        );
                    } else {
                        log::info!(
                            "{}: quality trimming removed no bases, using full sequence",
                            path.display()
                        );
                    }
                    trimmed
                }
                None => {
                    log::warn!(
                        "{}: quality trimming found no bases above threshold, using full sequence",
                        path.display()
                    );
                    seq.as_slice()
                }
            },
            None => seq.as_slice(),
        };
        let trimmed_length = trimmed.len();
        // `None` if the quality values don't cover the trimmed read: a damaged file can have
        // fewer of them than basecalls, and with no window reaching Q20 the whole read is kept.
        let trimmed_avg_quality_opt =
            ab1_qual
                .as_ref()
                .filter(|_| trimmed_length > 0)
                .and_then(|qual| {
                    let start = trimmed.as_ptr() as usize - seq.as_ptr() as usize;
                    let sum: u32 = qual
                        .get(start..start + trimmed_length)?
                        .iter()
                        .map(|&q| u32::from(q))
                        .sum();
                    Some(sum as f32 / trimmed_length as f32)
                });
        (length, trimmed_length, trimmed_avg_quality_opt)
    } else {
        (0, 0, None)
    };
    let chromatogram_opt = Ab1Channels::from_bytes(bytes);
    let poor_read = poor_read_reason(ab1_seq.as_deref(), ab1_qual.as_deref());
    let mixed_trace = chromatogram_opt
        .as_ref()
        .filter(|_| poor_read.is_none())
        .and_then(|chrom| mixed_trace(chrom, ab1_qual.as_deref()));
    Ab1Read {
        chromatogram_opt,
        length,
        trimmed_length,
        trimmed_avg_quality_opt,
        poor_read,
        mixed_trace,
    }
}

type Details<'a> = widget::Column<'a, Message, cosmic::Theme>;

/// Text shown where a chromatogram would be: still loading (the preview reads the file on a
/// worker thread) or not available for this read.
fn chromatogram_placeholder(metadata: &ItemMetadata, gene: &str) -> String {
    if metadata.ab1_read_loaded() {
        fl!("seq-chromatogram-unavailable", gene = gene)
    } else {
        fl!("seq-loading-chromatogram")
    }
}

/// Pushes one species-call line per reference source in `sources`, e.g.
/// `16S (NCBI): M. kansasii complex`. `species_for` gives the call of a source (`None`: no
/// species identified).
fn push_species_calls<'a>(
    mut details: Details<'a>,
    gene: &str,
    sources: &[RefSource],
    species_for: impl Fn(RefSource) -> Option<String>,
) -> Details<'a> {
    details = details.push(widget::text::body(""));
    for &source in sources {
        let label = source.label();
        details = details.push(widget::text::heading(match species_for(source) {
            Some(species) => format!("{gene} ({label}): {}", species_label(&species, Lang::app())),
            None => fl!("seq-no-species", gene = gene, source = label),
        }));
    }
    details
}

/// Pushes the species-identification section of one reference source: heading, best-hit
/// identity, and the top [`MAX_HITS_PER_SOURCE`] hits as links to their alignments. Sources
/// without hits (no references of that source for this target, e.g. NCBI for the Mtb rpoB
/// regions) are left out.
fn push_source_section<'a>(
    mut details: Details<'a>,
    hits: &[SeqIdHit],
    source: RefSource,
    gene: &str,
) -> Details<'a> {
    let hits = hits_from(hits, source);
    let Some(best) = hits.first() else {
        return details;
    };
    details = details.push(widget::text::heading(""));
    details = details.push(widget::text::heading(fl!(
        "seq-species-identification",
        gene = gene,
        source = source.label()
    )));
    details = details.push(widget::text::body(identity_line(best)));
    push_hit_links(details, &hits)
}

/// A hit's identity and the reference bases its alignment covers, e.g. "99.0%, 790 bp".
/// Identity is matches / covered bases, so a short alignment can reach 100 %: the length
/// shows how much of the read the figure rests on.
fn identity_and_span(hit: &SeqIdHit) -> String {
    fl!(
        "seq-identity-span",
        identity = format!("{:.1}", hit.identity),
        length = hit.ref_span().to_string()
    )
}

/// "Sequence identity to <species>: 99.0% over 790 bp" for a section's best hit.
fn identity_line(hit: &SeqIdHit) -> String {
    fl!(
        "seq-identity-line",
        species = display_description(&hit.description).to_string(),
        identity = format!("{:.1}", hit.identity),
        length = hit.ref_span().to_string()
    )
}

/// Pushes the top hits as links that open their alignments.
fn push_hit_links<'a>(mut details: Details<'a>, hits: &[&SeqIdHit]) -> Details<'a> {
    for hit in hits.iter().take(MAX_HITS_PER_SOURCE) {
        details = details.push(
            widget::button::link(format!("{} ({})", hit.description, identity_and_span(hit)))
                .on_press(Message::OpenSeqAlignment(Box::new((*hit).clone())))
                .padding(0),
        );
    }
    details
}

/// Combined susceptibility verdict and per-gene calls for an AB1 file's alignment hits.
///
/// The same function the batch scan uses
/// ([`susceptibility_from_hits`](crate::sequencing::batch::susceptibility_from_hits)), so the
/// preview and the report always agree. A poor read (`poor_read`, [`poor_read_reason`]) gets
/// none, as in the reports.
pub fn ab1_susceptibility(
    hits: &[SeqIdHit],
    poor_read: Option<PoorRead>,
) -> (Option<bool>, SusceptibilityCalls) {
    if poor_read.is_some() {
        return (None, SusceptibilityCalls::default());
    }
    crate::sequencing::batch::susceptibility_from_hits(hits)
}

/// Verdict sentence of the erm(41) preview, from the combined erm(41) call (position 28 with
/// the *massiliense* and loss-of-function overrides). The second element names the override
/// behind a susceptible verdict, if one applies. `None`: no verdict.
fn erm41_verdict_text(
    calls: &Erm41SusceptibilityCalls,
    is_massiliense: bool,
) -> Option<(String, Option<String>)> {
    Some(match calls.is_susceptible? {
        true => {
            let reason = if is_massiliense {
                Some(fl!("seq-erm41-massiliense"))
            } else if is_susceptible_erm41_by_lof_snps(&calls.lof_snp_calls) == Some(true) {
                Some(fl!("seq-erm41-lof"))
            } else {
                None
            };
            (fl!("seq-macrolide-susceptible"), reason)
        }
        false => (fl!("seq-macrolide-inducible"), None),
    })
}

/// Verdict sentence of the rrl preview, from the combined rrl call (positions 2058/2059 and
/// the catalogue SNPs), worded by what positions 2058/2059 show. `None`: no verdict.
fn rrl_verdict_text(calls: &RrlSusceptibilityCalls) -> Option<String> {
    Some(match (calls.is_susceptible?, calls.position_2058_2059) {
        (true, _) => fl!("seq-rrl-wt"),
        (false, Some(RrlPosition2058_2059::ResistanceConferringMutation)) => {
            fl!("seq-rrl-mutation")
        }
        (false, Some(RrlPosition2058_2059::SusceptibleWildtype)) => {
            fl!("seq-rrl-wt-catalogued")
        }
        (false, Some(RrlPosition2058_2059::MixedMutation)) => {
            fl!("seq-rrl-mixed")
        }
        (false, Some(RrlPosition2058_2059::Undetermined) | None) => {
            fl!("seq-rrl-catalogued")
        }
    })
}

impl Item {
    /// Pushes the read's own warnings, each as a heading in the theme's destructive colour: that
    /// a read of an *M. tuberculosis* complex resistance assay doesn't look like the complex
    /// ([`ItemMetadata::not_mtbc`]), then second peaks across the trace
    /// ([`ItemMetadata::mixed_trace`]), then that the read ended in front of graded catalogue
    /// sites ([`ItemMetadata::cut_sites_warning`]). Goes right under a gene view's heading.
    fn push_read_warnings<'a>(&self, details: Details<'a>) -> Details<'a> {
        let details = push_mixed_warning(
            details,
            self.metadata.not_mtbc().map(|n| n.warning_in(Lang::app())),
        );
        let details = push_mixed_warning(
            details,
            self.metadata
                .mixed_trace()
                .map(|m| m.warning_in(Lang::app())),
        );
        push_mixed_warning(details, self.metadata.cut_sites_warning())
    }
}

/// Pushes a gene's mixed-read warning, if any, as a heading in the theme's destructive colour.
/// Goes directly in front of the verdict it qualifies.
fn push_mixed_warning<'a>(details: Details<'a>, warning: Option<String>) -> Details<'a> {
    let Some(warning) = warning else {
        return details;
    };
    let color = Color::from(theme::active().cosmic().destructive_text_color());
    details.push(widget::text::heading(warning).class(theme::Text::Color(color)))
}

/// Why an analysed read has no results. A read too short to call, or a poor one with a hit
/// reaching [`MIN_SEQ_ID_IDENTITY`], only gets its `poor_read` reason. Otherwise the
/// alignment's shortfall comes first: the best identity, or that there is no hit (`default`
/// once the hits below the cache's identity filter are loaded too, `all_loaded`), followed by
/// the `poor_read` reason, if any (e.g. low mean quality).
fn no_call_reason(
    best_identity: Option<f32>,
    trimmed_length: Option<usize>,
    poor_read: Option<PoorRead>,
    all_loaded: bool,
    default: &str,
) -> String {
    let poor = poor_read.map(|reason| fl!("seq-poor-read", reason = reason.text(Lang::app())));
    let too_short = trimmed_length.is_some_and(|n| n < MIN_REPORT_READ_LEN);
    let matches = best_identity.is_some_and(|i| i >= MIN_SEQ_ID_IDENTITY);
    if (too_short || matches)
        && let Some(poor) = &poor
    {
        return poor.clone();
    }
    let alignment = match best_identity {
        Some(identity) if identity < MIN_SEQ_ID_IDENTITY => fl!(
            "seq-best-alignment-below",
            identity = format!("{identity:.1}"),
            minimum = format!("{MIN_SEQ_ID_IDENTITY:.0}")
        ),
        None if !all_loaded => {
            fl!(
                "seq-no-alignment-min",
                minimum = format!("{MIN_SEQ_ID_IDENTITY:.0}")
            )
        }
        _ => default.to_string(),
    };
    match poor {
        Some(poor) => format!("{alignment}\n{poor}"),
        None => alignment,
    }
}

impl Item {
    /// Whether the preview shows results for the read: a hit of either source reaches
    /// [`MIN_SEQ_ID_IDENTITY`] and it is not a poor read ([`poor_read_reason`]), like in the
    /// reports. Any hit, not the first: pncA lists the NCBI hits first, and the cache keeps the
    /// hits the calls rest on even below the threshold
    /// ([`retain_cacheable`](crate::sequencing::retain_cacheable)).
    fn read_is_callable(&self, hits: &[SeqIdHit]) -> bool {
        self.metadata.poor_read().is_none()
            && hits.iter().any(|h| h.identity >= MIN_SEQ_ID_IDENTITY)
    }

    /// Text for a preview whose read could not be called ([`no_call_reason`]).
    fn no_alignment_text(&self, hits: &[SeqIdHit], default: &str) -> String {
        if hits.is_empty() && !self.metadata.ab1_analysed() {
            return fl!("seq-aligning");
        }
        no_call_reason(
            hits.iter().map(|h| h.identity).reduce(f32::max),
            self.metadata.sequence_length_trimmed(),
            self.metadata.poor_read(),
            self.metadata.ab1_more_hits() == MoreHits::Loaded,
            default,
        )
    }

    /// Pushes the "show alignments below [`MIN_SEQ_ID_IDENTITY`]" button ("show alignments
    /// anyway" for a poor read), or a note while that re-alignment runs. Nothing before the
    /// file is analysed (its hits may well reach the threshold). Once the unfiltered hits are
    /// loaded, lists them for a read without results, whose pane shows no hits otherwise.
    fn push_load_more<'a>(&self, mut details: Details<'a>) -> Details<'a> {
        let Some(path) = self.path_opt() else {
            return details;
        };
        if !self.metadata.ab1_analysed() {
            return details;
        }
        match self.metadata.ab1_more_hits() {
            MoreHits::NotLoaded => {
                let label = if self.metadata.poor_read().is_some() {
                    fl!("seq-show-anyway")
                } else {
                    fl!(
                        "seq-show-below",
                        minimum = format!("{MIN_SEQ_ID_IDENTITY:.0}")
                    )
                };
                details.push(widget::text::body("")).push(
                    widget::button::link(label)
                        .on_press(Message::Ab1LoadMoreHits(path.clone()))
                        .padding(0),
                )
            }
            MoreHits::Loading => details
                .push(widget::text::body(""))
                .push(widget::text::body(fl!("seq-aligning"))),
            MoreHits::Loaded => {
                let hits = self.seq_id_hits_cached();
                if self.read_is_callable(&hits) {
                    return details;
                }
                for source in RefSource::ALL {
                    let hits = hits_from(&hits, source);
                    if hits.is_empty() {
                        continue;
                    }
                    details = details.push(widget::text::heading(""));
                    details = details.push(widget::text::heading(fl!(
                        "seq-alignments-source",
                        source = source.label()
                    )));
                    details = push_hit_links(details, &hits);
                }
                details
            }
        }
    }

    /// Returns seq_id_hits for preview, falling back to `AB1_SEQ_CACHE` when the item was
    /// created before the background scan ran (empty stored hits).
    ///
    /// Called from `view`, so the common case (hits stored on the item) borrows instead of
    /// cloning every hit and its alignment strings.
    pub fn seq_id_hits_cached(&self) -> Cow<'_, [SeqIdHit]> {
        let stored = self.metadata.seq_id_hits();
        if !stored.is_empty() {
            return Cow::Borrowed(stored);
        }
        let result = self.ab1_cached_hits().unwrap_or_default().hits;
        log::trace!(
            "seq_id_hits_cached({}): {} hits from AB1_SEQ_CACHE",
            self.name,
            result.len()
        );
        Cow::Owned(result)
    }

    /// This item's hits in `AB1_SEQ_CACHE`, if they were computed for the file as listed (same
    /// mtime and size as the item's metadata). No file I/O.
    pub fn ab1_cached_hits(&self) -> Option<Ab1Analysis> {
        let ItemMetadata::Path { metadata, .. } = &self.metadata else {
            return None;
        };
        crate::sequencing::batch::cached_hits(self.path_opt()?, metadata)
    }

    /// Gene inferred from the file name by the same parser the batch scan uses, so the preview
    /// shows the analysis the scan ran. Only local AB1 files get a gene preview.
    fn ab1_gene(&self) -> Option<Ab1Gene> {
        if self.metadata.is_ab1() && !self.metadata.is_dir() {
            parse_ab1_filename(&self.name).1
        } else {
            None
        }
    }

    /// `true` if the TB Lab gene filter hides this item: with a selection (the filter is on),
    /// everything except folders and AB1 files of a selected gene. Goes by the file name only,
    /// so it also covers remote and trashed files.
    pub fn filtered_by_lab_genes(&self, selection: Option<Ab1GeneSet>) -> bool {
        let Some(selection) = selection else {
            return false;
        };
        if self.metadata.is_dir() {
            return false;
        }
        // A sample stays while any of its reads does.
        if let Some(sample) = self.metadata.ab1_sample() {
            return !sample.genes.iter().any(|&gene| selection.contains(gene));
        }
        let gene = *self.state.name_gene.get_or_init(|| {
            Path::new(&self.name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("ab1"))
                .then(|| parse_ab1_filename(&self.name).1)
                .flatten()
        });
        gene.is_none_or(|gene| !selection.contains(gene))
    }

    /// `true` if "Show susceptible samples" being off hides this item: a susceptible verdict
    /// without a mixed-read warning.
    pub fn hidden_as_susceptible(&self) -> bool {
        matches!(self.metadata.is_susceptible(), Some(true))
            && !self.metadata.has_susceptibility_warning()
    }

    pub fn is_erm41(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::Erm41)
    }

    pub fn is_hsp65(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::Hsp65)
    }

    /// rpoB region of this read (NTM species ID or one of the Mtb rifampicin regions), if any.
    pub fn rpob_region(&self) -> Option<RpoBRegion> {
        match self.ab1_gene() {
            Some(Ab1Gene::RpoB(region)) => Some(region),
            _ => None,
        }
    }

    pub fn is_16s(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::Rrs16S)
    }

    pub fn is_16s3end(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::Rrs3End)
    }

    pub fn is_rrl_mtb(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::RrlMtb)
    }

    pub fn is_rrs_mtb(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::RrsMtb)
    }

    /// Returns the sample's 16S seq_id_hits, first from a sibling 16S AB1 with hits in the
    /// currently listed `items`, then falling back to the project-wide
    /// [`SIXTEEN_S_HITS_CACHE`](crate::sequencing::batch::SIXTEEN_S_HITS_CACHE) populated by
    /// background `scan_ab1_directory` runs — so a sibling is found even when it lives in a
    /// different directory than the file being previewed. `None` if neither has any hits.
    fn sibling_16s_hits<'a>(&self, items: &'a [Item]) -> Option<Cow<'a, [SeqIdHit]>> {
        let (sample_id, _) = parse_ab1_filename(&self.name);
        // The sample ID is only parsed for the 16S AB1 files.
        items
            .iter()
            .filter(|it| {
                it.is_16s()
                    && it.metadata.poor_read().is_none()
                    && parse_ab1_filename(&it.name).0 == sample_id
            })
            .map(Item::seq_id_hits_cached)
            .find(|hits| !hits.is_empty())
            .or_else(|| {
                crate::sequencing::batch::sixteen_s_hits_for_sample(&sample_id).map(Cow::Owned)
            })
    }

    pub fn is_chelonae(&self, items: &[Item]) -> bool {
        let chelonae_abscessus_complex = self
            .sibling_16s_hits(items)
            .and_then(|hits| {
                hits.first().map(|top| {
                    is_mycobacteriaceae(&top.description)
                        && (top.description.contains("chelonae")
                            || top.description.contains("abscessus"))
                })
            })
            .unwrap_or(false);
        chelonae_abscessus_complex
            && self.seq_id_hits_cached().first().is_some_and(|top| {
                is_mycobacteriaceae(&top.description) && top.description.contains("chelonae")
            })
    }

    pub fn is_marinum(&self, items: &[Item]) -> bool {
        let marinum_ulcerans = self
            .sibling_16s_hits(items)
            .and_then(|hits| {
                hits.first().map(|top| {
                    is_mycobacteriaceae(&top.description)
                        && (top.description.contains("marinum")
                            || top.description.contains("ulcerans"))
                })
            })
            .unwrap_or(false);
        marinum_ulcerans && self.metadata.rrs3endposition_call() == Rrs3EndPosition1248::A1248
    }

    pub fn is_ulcerans(&self, items: &[Item]) -> bool {
        let marinum_ulcerans = self
            .sibling_16s_hits(items)
            .and_then(|hits| {
                hits.first().map(|top| {
                    is_mycobacteriaceae(&top.description)
                        && (top.description.contains("ulcerans")
                            || top.description.contains("marinum"))
                })
            })
            .unwrap_or(false);
        marinum_ulcerans && self.metadata.rrs3endposition_call() == Rrs3EndPosition1248::G1248
    }

    /// Species call of the sample's sibling 16S read from the `source` references.
    pub fn species_from_16s_sibling(&self, items: &[Item], source: RefSource) -> Option<String> {
        self.sibling_16s_hits(items)
            .and_then(|hits| species_call(Some(Ab1Gene::Rrs16S), &hits_from(&hits, source)))
    }

    /// Species call of this rpoB read from the `source` references.
    pub fn species_from_rpob_hits(&self, source: RefSource) -> Option<String> {
        // The naming rule is the same for every rpoB region.
        species_call(
            Some(Ab1Gene::RpoB(RpoBRegion::Ntm)),
            &hits_from(&self.seq_id_hits_cached(), source),
        )
    }

    pub fn is_rrl_ntm(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::Rrl)
    }

    pub fn is_pnca(&self) -> bool {
        self.ab1_gene() == Some(Ab1Gene::PncA)
    }

    /// The WHO-catalogue coding gene of a read that is called by
    /// [`catalogue_cds`](crate::sequencing::catalogue_cds): inhA, katG, Rv0678, atpE, ethA, ddn,
    /// embB, gyrA, rpsL or tlyA.
    pub fn cds_gene(&self) -> Option<Ab1Gene> {
        match self.ab1_gene() {
            Some(
                gene @ (Ab1Gene::InhA
                | Ab1Gene::KatG
                | Ab1Gene::Rv0678
                | Ab1Gene::AtpE
                | Ab1Gene::EthA
                | Ab1Gene::Ddn
                | Ab1Gene::EmbB
                | Ab1Gene::GyrA
                | Ab1Gene::RpsL
                | Ab1Gene::TlyA),
            ) => Some(gene),
            _ => None,
        }
    }

    /// The preview of an AB1 sample item: the sample's identification
    /// ([`sample_summary`](crate::sequencing::sample_summary), as the summary PDF words it), each
    /// read's result (as the reports word it) and a button that searches for its files.
    pub fn preview_ab1_sample(&self) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_xs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;
        let Some(sample) = self.metadata.ab1_sample() else {
            return widget::column::with_capacity(0).into();
        };
        let lang = Lang::app();
        let warning = Color::from(theme::active().cosmic().destructive_text_color());

        let mut column = widget::column::with_capacity(4).spacing(space_m);
        column = column.push(widget::text::heading(fl!(
            "seq-sample-heading",
            sample = sample.sample_id.as_str()
        )));

        let Some(records) = &sample.records else {
            column = column.push(widget::text::body(fl!(
                "seq-sample-loading",
                count = sample.reads.len()
            )));
            return column.into();
        };

        // Which reads the identification rests on.
        column = column.push(widget::text::caption(match &sample.scan_dir {
            Some(dir) => fl!(
                "seq-sample-from-scan",
                dir = dir.display().to_string(),
                count = records.len()
            ),
            None => fl!("seq-sample-from-folder"),
        }));

        // Identification.
        let mut identification = widget::column::with_capacity(8).spacing(space_xxxs);
        match &sample.summary {
            Some(summary) => {
                let texts = summary.texts(lang);
                let flagged = summary.status
                    != crate::sequencing::sample_summary::SampleStatus::Identified
                    || !summary.flags.is_empty();
                let status = if texts.identification.is_empty() {
                    texts.status
                } else {
                    format!("{}: {}", texts.status, texts.identification)
                };
                let status = widget::text::heading(status);
                identification = identification.push(if flagged {
                    status.class(theme::Text::Color(warning))
                } else {
                    status
                });
                for unit in texts.units {
                    identification = identification.push(widget::text::body(unit));
                }
                for flag in texts.flags {
                    identification = identification
                        .push(widget::text::body(flag).class(theme::Text::Color(warning)));
                }
                for note in texts.notes {
                    identification = identification.push(widget::text::caption(note));
                }
            }
            None => {
                identification =
                    identification.push(widget::text::body(fl!("seq-sample-no-records")));
            }
        }
        column = column.push(identification);

        // One block per read.
        let mut reads = widget::column::with_capacity(1 + records.len()).spacing(space_xs);
        reads = reads.push(widget::text::heading(fl!(
            "seq-sample-reads",
            count = records.len()
        )));
        for record in records {
            let text = crate::sequencing::read_result_text(record, lang);
            let mut read = widget::column::with_capacity(3);
            let name = widget::text::body(&record.file_name);
            read = read.push(if text.warned {
                name.class(theme::Text::Color(warning))
            } else {
                name
            });
            if let Some(species) = text.species {
                read = read.push(widget::text::caption(species));
            }
            if let Some(verdict) = text.verdict {
                read = read.push(widget::text::caption(verdict));
            }
            reads = reads.push(read);
        }
        column = column.push(reads);

        column = column.push(
            widget::button::standard(fl!("seq-sample-show-files"))
                .on_press(Message::ShowSampleFiles(sample.search_text.clone())),
        );
        column.into()
    }

    pub fn preview_tbprofiler_json(&self) -> Element<'_, Message> {
        fn tb_variant_widget(v: &DrVariant) -> Element<'static, Message> {
            widget::container(
                widget::column::with_capacity(3)
                    .push({
                        let mut drug_col = widget::column::with_capacity(v.drugs.len());
                        for drug in &v.drugs {
                            drug_col = drug_col.push(widget::text::body(format!(
                                "{}: {}",
                                drug.drug, drug.confidence
                            )));
                        }
                        drug_col
                    })
                    .push(widget::text::body(format!(
                        "{} ({}): {}",
                        v.gene_name, v.gene_id, v.change
                    )))
                    .push({
                        let mut ecoli_col = widget::column::with_capacity(1);
                        if let Some(ecoli_value) =
                            TB_ECOLI_MAPPING.get(&(v.gene_name.clone(), v.change.clone()))
                        {
                            ecoli_col = ecoli_col
                                .push(widget::text::body(format!("E. coli: {}", ecoli_value)));
                        }
                        ecoli_col
                    }),
            )
            .into()
        }
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;
        let tbprofilerjson_opt = match &self.metadata {
            ItemMetadata::Path {
                tbprofilerjson_opt, ..
            } => tbprofilerjson_opt.as_ref(),
            #[cfg(feature = "russh")]
            ItemMetadata::RusshPath {
                tbprofilerjson_opt, ..
            } => tbprofilerjson_opt.as_ref(),
            _ => None,
        };

        let dr_variant_count = tbprofilerjson_opt.map_or(0, |json| json.dr_variants.len());
        let mut column = widget::column::with_capacity(5 + dr_variant_count).spacing(space_m);
        let mut details = widget::column::with_capacity(1).spacing(space_xxxs);
        details = details.push(widget::text::heading(self.name.clone()));

        column = column.push(details);

        #[cfg(feature = "russh")]
        if let ItemMetadata::RusshPath { .. } = &self.metadata
            && self.metadata.is_dir()
        {
            if self.state.selected {
                column = column
                    .push(widget::button::standard(fl!("open")).on_press(Message::Open(None)));
            }
            return column.into();
        }

        if let Some(json) = tbprofilerjson_opt {
            column = column.push(widget::text::heading(format!(
                "DB: {} ({})",
                json.pipeline.db_version.name, json.pipeline.db_version.commit
            )));
            // The AB1 calls use the catalogue pinned in tbprofiler/tbdb.toml; a report made
            // with another tbdb grades variants against a different catalogue.
            if !json.pipeline.db_version.matches_embedded() {
                let color = Color::from(theme::active().cosmic().destructive_text_color());
                column = column.push(
                    widget::text::body(fl!(
                        "seq-tbdb-mismatch",
                        report = json.pipeline.db_version.commit.as_str(),
                        embedded = crate::sequencing::tb_data::tbdb_commit_short(8)
                    ))
                    .class(theme::Text::Color(color)),
                );
            }
            let mut dr_variants = json.dr_variants.clone();
            dr_variants.sort_by_key(|v| v.highest_confidence_rank());
            for v in &dr_variants {
                column = column.push(tb_variant_widget(v));
            }
        }

        if let ItemMetadata::Path { .. } = &self.metadata
            && self.metadata.is_tbprofiler_result_as_sample()
        {
            for (label, opt_path) in [
                (
                    fl!("seq-open-file", file = ".results.csv"),
                    self.metadata.csv_path(),
                ),
                (
                    fl!("seq-open-file", file = ".results.json"),
                    self.metadata.json_path(),
                ),
                (
                    fl!("seq-open-file", file = ".results.docx"),
                    self.metadata.docx_path(),
                ),
            ] {
                if let Some(p) = opt_path {
                    column = column.push(
                        widget::button::standard(label)
                            .on_press(Message::Open(Some(p.to_path_buf()))),
                    );
                }
            }
        }

        #[cfg(feature = "russh")]
        if let ItemMetadata::RusshPath { .. } = &self.metadata {
            if let Some(Location::Remote(uri, _, Some(path))) = &self.location_opt {
                // Runs on every view; keep it out of info-level logs.
                log::trace!(
                    "item is remote, showing download button: {}",
                    path.display()
                );
                if !self.metadata.is_tbprofiler_result_as_sample() {
                    column = column.push(
                        widget::button::standard(fl!("download"))
                            .on_press(Message::Download(Some((path.clone(), uri.clone())))),
                    );
                }
            }
            if let Some(Location::Remote(uri, _, _)) = &self.location_opt
                && self.metadata.is_tbprofiler_result_as_sample()
            {
                for (label, opt_path) in [
                    (
                        fl!("seq-download-file", file = ".results.csv"),
                        self.metadata.csv_path(),
                    ),
                    (
                        fl!("seq-download-file", file = ".results.json"),
                        self.metadata.json_path(),
                    ),
                    (
                        fl!("seq-download-file", file = ".results.docx"),
                        self.metadata.docx_path(),
                    ),
                ] {
                    if let Some(p) = opt_path {
                        column = column.push(
                            widget::button::standard(label)
                                .on_press(Message::Download(Some((p.to_path_buf(), uri.clone())))),
                        );
                    }
                }
            }
        }

        column.into()
    }

    pub fn preview_erm41(&self) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();
        let erm41_snp_tag_count = hits.first().map_or(0, |best| {
            best.erm41_snp_calls
                .iter()
                .filter(|s| !s.call_tag().is_empty())
                .count()
        });

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details =
            widget::column::with_capacity(22 + erm41_snp_tag_count).spacing(space_xxxs);
        details = details.push(widget::text::heading("32.43622-erm(41)-Endpunkt-PCR"));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
        } else {
            let best = &hits[0];
            details = details.push(widget::text::body(identity_line(best)));
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
            details = details.push(widget::text::heading(""));
            details = details.push(widget::text::heading(fl!("seq-erm41-identity-heading")));
            for hit in hits.iter().take(MAX_HITS_PER_SOURCE) {
                details = details.push(
                    widget::button::link(format!(
                        "{}: {}",
                        hit.description,
                        identity_and_span(hit)
                    ))
                    .on_press(Message::OpenSeqAlignment(Box::new(hit.clone())))
                    .padding(0),
                );
            }
            if self.metadata.is_abscessus_seq_id() || self.metadata.is_bolletii_seq_id() {
                let call = self.metadata.erm41position28_call();
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::heading(format!(
                    "erm(41) {}",
                    call.label(Lang::app())
                )));
            }

            details = details.push(widget::text::body(""));
            {
                let snp_tags: Vec<String> = best
                    .erm41_snp_calls
                    .iter()
                    .map(|s| s.call_tag_in(Lang::app()))
                    .filter(|t| !t.is_empty())
                    .collect();
                details = details.push(widget::text::body(fl!("seq-erm41-lof-snps")));
                if snp_tags.is_empty() {
                    details = details.push(widget::text::body(fl!("seq-erm41-no-snps")));
                } else {
                    details = details.push(widget::text::body(fl!(
                        "seq-ntm-db-commit",
                        commit = env!("NTM_DB_COMMIT")
                    )));
                    for tag in snp_tags {
                        details = details.push(widget::text::body(tag));
                    }
                }
            }

            if let Some(chrom) = self
                .metadata
                .ab1_chromatogram()
                .filter(|c| c.erm41_view_state_opt.is_some())
                && !self.metadata.is_massiliense_seq_id()
            {
                let view_state = chrom.erm41_view_state_opt.unwrap();
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::body(fl!("seq-erm41-window")));
                if view_state.is_reverse {
                    details = details.push(widget::text::body(fl!("seq-reverse-complement")));
                }
                details = details.push(widget::text::body(""));
                let canvas = widget::Canvas::new(ChromatogramProgram {
                    is_reverse: view_state.is_reverse,
                    display_window: Some(view_state.window),
                    highlighted_scans: chrom
                        .peak_locs
                        .get(view_state.pos28_base_idx as usize)
                        .copied()
                        .map(|v| vec![v])
                        .unwrap_or_default(),
                    chrom,
                })
                .width(Length::Fill)
                .height(Length::Fixed(200.0));
                details = details.push(canvas);
                details = details.push(widget::text::body(""));
            } else if !self.metadata.is_massiliense_seq_id() {
                // No placeholder for massiliense: its chromatogram is left out on purpose.
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::body(chromatogram_placeholder(
                    &self.metadata,
                    "erm(41)",
                )));
                details = details.push(widget::text::body(""));
            }
            details = push_mixed_warning(
                details,
                self.metadata
                    .susceptibility_calls()
                    .erm41
                    .warning_in(Lang::app()),
            );
            if let Some((verdict, reason)) = erm41_verdict_text(
                &self.metadata.susceptibility_calls().erm41,
                self.metadata.is_massiliense_seq_id(),
            ) {
                details = details.push(widget::text::heading(verdict));
                if let Some(reason) = reason {
                    details = details.push(widget::text::body(reason));
                }
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    pub fn preview_hsp65(&self, items: &[Item]) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(16).spacing(space_xxxs);
        details = details.push(widget::text::heading("32.43505-Mykobakterien NTM 65kDa"));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
        } else {
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }

            details = push_species_calls(details, "16S", &RefSource::ALL, |source| {
                self.species_from_16s_sibling(items, source)
            });

            for source in RefSource::ALL {
                details = push_source_section(details, &hits, source, "hsp65");
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    pub fn preview_rpob(&self, items: &[Item], region: RpoBRegion) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(15).spacing(space_xxxs);
        details = details.push(widget::text::heading(region.protocol()));
        details = self.push_read_warnings(details);
        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
        } else {
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }

            details = push_species_calls(details, "16S", &RefSource::ALL, |source| {
                self.species_from_16s_sibling(items, source)
            });

            // The Mtb regions have GTDB references only; don't report a missing NCBI call. For
            // the NTM region both sources have references, so one without cached hits had none
            // reaching the identity filter.
            let rpob_sources: Vec<RefSource> = RefSource::ALL
                .into_iter()
                .filter(|&s| !region.is_mtb() || hits.iter().any(|h| h.source == s))
                .collect();
            details = push_species_calls(details, "rpoB", &rpob_sources, |source| {
                self.species_from_rpob_hits(source)
                    .or_else(|| (!region.is_mtb()).then(|| NO_SPECIES_MATCH.to_string()))
            });

            if self.is_chelonae(items) {
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::heading(fl!("seq-chelonae")));
            }

            for source in RefSource::ALL {
                details = push_source_section(details, &hits, source, "rpoB");
            }

            if region.is_mtb() {
                details = self.push_rifampicin_calls(details);
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    /// Rifampicin-resistance block of the rpoB preview (Mtb regions): called sites, the
    /// verdict, and a warning when the species isn't *M. tuberculosis*.
    fn push_rifampicin_calls<'a>(
        &self,
        mut details: widget::Column<'a, Message, cosmic::Theme>,
    ) -> widget::Column<'a, Message, cosmic::Theme> {
        let rpob = &self.metadata.susceptibility_calls().rpob;
        details = details.push(widget::text::body(""));
        details = details.push(widget::text::heading(fl!("seq-rif-heading")));
        details = details.push(widget::text::body(fl!("seq-rif-source")));
        if rpob.snp_calls.is_empty() {
            details = details.push(widget::text::body(fl!("seq-rif-not-mtb-rpob")));
            return details;
        }
        let called: Vec<_> = rpob.snp_calls.iter().filter(|c| c.has_tag()).collect();
        if called.is_empty() {
            details = details.push(widget::text::body(fl!("seq-no-catalogued-mutation")));
        }
        for call in called {
            details = details.push(widget::text::body(format!(
                "    {}: {}",
                call.site_label(),
                call.call_tag_in(Lang::app())
            )));
        }
        details = push_mixed_warning(details, rpob.warning_in(Lang::app()));
        details = details.push(widget::text::heading(
            crate::sequencing::rpob::rpob_statement_in(&rpob.snp_calls, Lang::app()),
        ));
        if !rpob.species_validated {
            details = details.push(widget::text::body(fl!("seq-rif-species-warning")));
        }
        details
    }

    /// Position 403 of a 16S read (*M. intracellulare* subsp. *chimaera* T / subsp.
    /// *intracellulare* C): the base and its chromatogram. Nothing for reads without the site
    /// (other species, or a read that doesn't reach it).
    fn push_position_403<'a>(&'a self, mut details: Details<'a>) -> Details<'a> {
        let chrom = self
            .metadata
            .ab1_chromatogram()
            .and_then(|c| Some((c, c.rrs403_view_state_opt?)));
        let call = self.metadata.rrs_position_403_call();
        if call.is_none() && chrom.is_none() {
            return details;
        }
        details = details.push(widget::text::body(""));
        // The base only: the species line above names the subspecies, and only when the top
        // hits are M. intracellulare (`batch::m_intracellulare_call`).
        let base = call.map_or_else(|| fl!("seq-undetermined"), |c| c.base_label(Lang::app()));
        details = details.push(widget::text::heading(fl!("seq-position-403", base = base)));
        if let Some((chrom, view_state)) = chrom {
            details = details.push(widget::text::body(fl!("seq-position-403-window")));
            if view_state.is_reverse {
                details = details.push(widget::text::body(fl!("seq-reverse-complement")));
            }
            details = details.push(widget::text::body(""));
            let canvas = widget::Canvas::new(ChromatogramProgram {
                is_reverse: view_state.is_reverse,
                display_window: Some(view_state.window),
                highlighted_scans: chrom
                    .peak_locs
                    .get(view_state.pos403_base_idx as usize)
                    .copied()
                    .map(|v| vec![v])
                    .unwrap_or_default(),
                chrom,
            })
            .width(Length::Fill)
            .height(Length::Fixed(200.0));
            details = details.push(canvas);
        } else {
            details = details.push(widget::text::body(chromatogram_placeholder(
                &self.metadata,
                &fl!("seq-label-position-403"),
            )));
        }
        details
    }

    pub fn preview_16s(&self) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();
        // SNP calls exist only on ntm-db full-gene hits (accession contains ':'), whose
        // coordinates the catalogue positions refer to; take them from the best such hit of
        // the winning NCBI species.
        let best_snp_hit = best_snp_hit(&hits, |h| !h.rrs_snp_calls.is_empty());
        let rrs_snp_count = best_snp_hit.map_or(0, |snp_hit| snp_hit.rrs_snp_calls.len());

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(40 + rrs_snp_count).spacing(space_xxxs);
        details = details.push(widget::text::heading(
            "32.43522-Mtb-Komplex NTM Kulturen Differenzierung (LC480-II)",
        ));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
        } else {
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }

            details = push_species_calls(details, "16S", &RefSource::ALL, |source| {
                // The record's rule: a culture read needs the longer alignment.
                crate::sequencing::batch::species_call_of(
                    Some(Ab1Gene::Rrs16S),
                    &self.name,
                    &hits_from(&hits, source),
                )
            });
            details = self.push_position_403(details);

            details = push_source_section(details, &hits, RefSource::Ncbi, "16S");
            if let Some(snp_hit) = best_snp_hit {
                details = details.push(widget::text::body(""));
                // Uncovered positions have an empty tag; Mbak reads cover none of them.
                let covered: Vec<String> = snp_hit
                    .rrs_snp_calls
                    .iter()
                    .map(|snp| snp.call_tag_in(Lang::app()))
                    .filter(|tag| !tag.is_empty())
                    .collect();
                if covered.is_empty() {
                    details = details.push(widget::text::body(fl!("seq-amikacin-not-covered")));
                } else {
                    details = details.push(widget::text::body(fl!("seq-amikacin-snps")));
                    details = details.push(widget::text::body(fl!(
                        "seq-ntm-db-commit",
                        commit = env!("NTM_DB_COMMIT")
                    )));
                    for tag in covered {
                        details = details.push(widget::text::body(tag));
                    }
                }
            }
            details = push_mixed_warning(
                details,
                self.metadata
                    .susceptibility_calls()
                    .rrs
                    .warning_in(Lang::app()),
            );
            details = push_source_section(details, &hits, RefSource::Gtdb, "16S");
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    pub fn preview_16s3end(&self, items: &[Item]) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();
        // SNP calls exist only on ntm-db full-gene hits (accession contains ':'), whose
        // coordinates the catalogue positions refer to; take them from the best such hit of
        // the winning NCBI species.
        let best_snp_hit = best_snp_hit(&hits, |h| !h.rrs_snp_calls_3end.is_empty());
        let rrs_snp_count = best_snp_hit.map_or(0, |snp_hit| snp_hit.rrs_snp_calls_3end.len());

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(42 + rrs_snp_count).spacing(space_xxxs);
        details = details.push(widget::text::heading("32.43506-16SEnd"));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
        } else {
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }

            details = push_species_calls(details, "16S", &RefSource::ALL, |source| {
                self.species_from_16s_sibling(items, source)
            });

            if self.is_marinum(items) {
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::heading(fl!(
                    "seq-16s-3end-species",
                    species = "Mycobacterium marinum"
                )));
            }
            if self.is_ulcerans(items) {
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::heading(fl!(
                    "seq-16s-3end-species",
                    species = "Mycobacterium ulcerans"
                )));
            }

            if let Some(snp_hit) = best_snp_hit {
                details = details.push(widget::text::body(""));
                // Uncovered positions have an empty tag.
                let covered: Vec<String> = snp_hit
                    .rrs_snp_calls_3end
                    .iter()
                    .map(|snp| snp.call_tag_in(Lang::app()))
                    .filter(|tag| !tag.is_empty())
                    .collect();
                if covered.is_empty() {
                    details = details.push(widget::text::body(fl!("seq-amikacin-not-covered")));
                } else {
                    details = details.push(widget::text::body(fl!("seq-amikacin-snps")));
                    details = details.push(widget::text::body(fl!(
                        "seq-ntm-db-commit",
                        commit = env!("NTM_DB_COMMIT")
                    )));
                    for tag in covered {
                        details = details.push(widget::text::body(tag));
                    }
                }
            }
            if let Some(chrom) = self
                .metadata
                .ab1_chromatogram()
                .filter(|c| c.rrs3end_view_state_opt.is_some())
            {
                let view_state = chrom.rrs3end_view_state_opt.unwrap();
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::body(fl!("seq-position-1248-window")));
                if view_state.is_reverse {
                    details = details.push(widget::text::body(fl!("seq-reverse-complement")));
                }
                details = details.push(widget::text::body(""));
                let canvas = widget::Canvas::new(ChromatogramProgram {
                    is_reverse: view_state.is_reverse,
                    display_window: Some(view_state.window),
                    highlighted_scans: chrom
                        .peak_locs
                        .get(view_state.pos1248_base_idx as usize)
                        .copied()
                        .map(|v| vec![v])
                        .unwrap_or_default(),
                    chrom,
                })
                .width(Length::Fill)
                .height(Length::Fixed(200.0));
                details = details.push(canvas);
                details = details.push(widget::text::body(""));
            } else {
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::body(chromatogram_placeholder(
                    &self.metadata,
                    &fl!("seq-label-16s-3end"),
                )));
                details = details.push(widget::text::body(""));
            }

            details = push_mixed_warning(
                details,
                self.metadata
                    .susceptibility_calls()
                    .rrs3end
                    .warning_in(Lang::app()),
            );
            // The base only: many species share A1248, so a species is named above, and only
            // when the sample's 16S read supports it (`is_marinum` / `is_ulcerans`).
            let base_1248 = match self.metadata.rrs3endposition_call() {
                Rrs3EndPosition1248::A1248 => "A".to_string(),
                Rrs3EndPosition1248::G1248 => "G".to_string(),
                Rrs3EndPosition1248::C1248 => "C".to_string(),
                Rrs3EndPosition1248::T1248 => "T".to_string(),
                Rrs3EndPosition1248::Undetermined => fl!("seq-undetermined"),
            };
            details = details.push(widget::text::heading(fl!(
                "seq-position-1248",
                base = base_1248
            )));

            for source in RefSource::ALL {
                details = push_source_section(details, &hits, source, &fl!("seq-16s-3end-only"));
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    /// Preview of an *M. tuberculosis* complex rrs read (#289/#261): the WHO-catalogue sites
    /// and a resistance statement. There is deliberately no susceptible verdict.
    pub fn preview_rrs_mtb(&self) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(40).spacing(space_xxxs);
        details = details.push(widget::text::heading(
            "32.43613-Mtb-Komplex rrs-Seq. Amikacin Capreomycin",
        ));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
        }
        if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
            details = details.push(widget::text::body(fl!(
                "seq-trimmed-length",
                length = sequence_length_trimmed.to_string()
            )));
        }
        if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
            details = details.push(widget::text::body(fl!(
                "seq-average-quality",
                quality = format!("{:.1}", avg_qual)
            )));
        }
        if self.read_is_callable(&hits) {
            let rrs = &self.metadata.susceptibility_calls().rrs_mtb;
            details = details.push(widget::text::body(""));
            details = details.push(widget::text::heading(fl!("seq-aminoglycoside-heading")));
            details = details.push(widget::text::body(fl!("seq-rrs-source")));
            for call in &rrs.snp_calls {
                details = details.push(widget::text::body(format!(
                    "    {}",
                    call.call_tag_in(Lang::app())
                )));
            }
            details = push_mixed_warning(details, rrs.warning_in(Lang::app()));
            details = details.push(widget::text::heading(rrs_mtb_statement_in(
                &rrs.snp_calls,
                Lang::app(),
            )));
            details = details.push(widget::text::body(fl!("seq-streptomycin-not-covered")));
            if !rrs.snp_calls.is_empty() && !rrs.species_validated {
                details = details.push(widget::text::body(fl!("seq-rrs-species-warning")));
            }
            for source in RefSource::ALL {
                details = push_source_section(details, &hits, source, "rrs");
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    /// Preview of an *M. tuberculosis* complex 23S read (SP1 F / SP2 R mod): the linezolid sites
    /// and a resistance statement. No macrolide verdict and no susceptible verdict.
    pub fn preview_rrl_mtb(&self) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(48).spacing(space_xxxs);
        details = details.push(widget::text::heading(
            "32.43604-Mtb-Komplex 23S CLR-LIN-Seq. Linezolid",
        ));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
        }
        if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
            details = details.push(widget::text::body(fl!(
                "seq-trimmed-length",
                length = sequence_length_trimmed.to_string()
            )));
        }
        if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
            details = details.push(widget::text::body(fl!(
                "seq-average-quality",
                quality = format!("{:.1}", avg_qual)
            )));
        }
        if self.read_is_callable(&hits) {
            let rrl = &self.metadata.susceptibility_calls().rrl_mtb;
            details = details.push(widget::text::body(""));
            details = details.push(widget::text::heading(fl!("seq-linezolid-heading")));
            details = details.push(widget::text::body(fl!("seq-rrl-mtb-source")));
            for call in &rrl.snp_calls {
                details = details.push(widget::text::body(format!(
                    "    {}",
                    call.call_tag_in(Lang::app())
                )));
            }
            details = push_mixed_warning(details, rrl.warning_in(Lang::app()));
            details = details.push(widget::text::heading(rrl_mtb_statement_in(
                &rrl.snp_calls,
                Lang::app(),
            )));
            details = details.push(widget::text::body(fl!("seq-rplc-not-assessed")));
            if !rrl.snp_calls.is_empty() && !rrl.species_validated {
                details = details.push(widget::text::body(fl!("seq-rrl-mtb-species-warning")));
            }
            for source in RefSource::ALL {
                details = push_source_section(details, &hits, source, "rrl");
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    /// Preview of an inhA or katG read: the catalogued changes the read shows and a
    /// resistance statement. Like every *M. tuberculosis* complex resistance assay these name
    /// no species and never say "susceptible" — each read reaches part of the gene, and
    /// isoniazid resistance arises through both genes and others besides.
    pub fn preview_cds_gene(&self, gene: Ab1Gene) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();
        let calls = self.metadata.susceptibility_calls();
        let (calls, protocol, heading, source, statement) = match gene {
            Ab1Gene::KatG => (
                &calls.katg,
                "32.43610-Mtb-Komplex katG-Seq. Isoniazid",
                fl!("seq-inh-heading"),
                fl!("seq-katg-source"),
                katg_statement_in(&calls.katg, Lang::app()),
            ),
            Ab1Gene::Rv0678 => (
                &calls.rv0678,
                "32.43620-Mtb-Komplex Rv0678-Seq. Bedaquilin",
                fl!("seq-bdq-cfz-heading"),
                fl!("seq-rv0678-source"),
                rv0678_statement_in(&calls.rv0678, Lang::app()),
            ),
            Ab1Gene::AtpE => (
                &calls.atpe,
                "32.43618-Mtb-Komplex atpE-Seq. Bedaquilin",
                fl!("seq-bdq-heading"),
                fl!("seq-atpe-source"),
                atpe_statement_in(&calls.atpe, Lang::app()),
            ),
            Ab1Gene::EthA => (
                &calls.etha,
                "32.43607-Mtb-Komplex ethA-Seq. Ethionamid",
                fl!("seq-eth-heading"),
                fl!("seq-etha-source"),
                etha_statement_in(&calls.etha, Lang::app()),
            ),
            Ab1Gene::Ddn => (
                &calls.ddn,
                "NZM 1-Rv3547 (Delamanid-Resistenz)",
                fl!("seq-dlm-pa-heading"),
                fl!("seq-ddn-source"),
                ddn_statement_in(&calls.ddn, Lang::app()),
            ),
            Ab1Gene::EmbB => (
                &calls.embb,
                "32.43603-Mtb-Komplex embB-Seq. Ethambutol",
                fl!("seq-emb-heading"),
                fl!("seq-embb-source"),
                embb_statement_in(&calls.embb, Lang::app()),
            ),
            Ab1Gene::GyrA => (
                &calls.gyra,
                "32.43611-Mtb-Komplex gyrA-Seq. Chinolone",
                fl!("seq-fq-heading"),
                fl!("seq-gyra-source"),
                gyra_statement_in(&calls.gyra, Lang::app()),
            ),
            Ab1Gene::RpsL => (
                &calls.rpsl,
                "32.43615-Mtb-Komplex rpsL-Seq. Streptomycin",
                fl!("seq-str-heading"),
                fl!("seq-rpsl-source"),
                rpsl_statement_in(&calls.rpsl, Lang::app()),
            ),
            Ab1Gene::TlyA => (
                &calls.tlya,
                "32.43621-Mtb-Komplex tlyA-Seq. Capreomycin",
                fl!("seq-cap-heading"),
                fl!("seq-tlya-source"),
                tlya_statement_in(&calls.tlya, Lang::app()),
            ),
            _ => (
                &calls.inha,
                "32.43609-Mtb-Komplex inhA-Seq. Isoniazid",
                fl!("seq-inh-eth-heading"),
                fl!("seq-inha-source"),
                inha_statement_in(&calls.inha, Lang::app()),
            ),
        };

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details =
            widget::column::with_capacity(12 + calls.snp_calls.len()).spacing(space_xxxs);
        details = details.push(widget::text::heading(protocol));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
        }
        if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
            details = details.push(widget::text::body(fl!(
                "seq-trimmed-length",
                length = sequence_length_trimmed.to_string()
            )));
        }
        if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
            details = details.push(widget::text::body(fl!(
                "seq-average-quality",
                quality = format!("{:.1}", avg_qual)
            )));
        }
        if self.read_is_callable(&hits) {
            if let Some(best) = hits.first() {
                details = details.push(widget::text::body(identity_line(best)));
                details = details.push(
                    widget::button::link(fl!(
                        "seq-view-alignment",
                        identity = identity_and_span(best)
                    ))
                    .on_press(Message::OpenSeqAlignment(Box::new(best.clone())))
                    .padding(0),
                );
            }
            details = details.push(widget::text::body(""));
            details = details.push(widget::text::heading(heading));
            details = details.push(widget::text::body(source));
            let (sites_read, sites_listed) = calls.sites_read;
            details = details.push(widget::text::body(format!(
                "    {}",
                fl!(
                    "seq-catalogue-sites-read",
                    read = sites_read.to_string(),
                    listed = sites_listed.to_string()
                )
            )));
            for tag in calls.report_tags_in(Lang::app()) {
                details = details.push(widget::text::body(format!("    {tag}")));
            }
            details = push_mixed_warning(details, calls.warning_in(Lang::app()));
            details = details.push(widget::text::heading(statement));
            if !calls.snp_calls.is_empty() && !calls.species_validated {
                details = details.push(widget::text::body(fl!("seq-rrl-mtb-species-warning")));
            }
            for source in RefSource::ALL {
                details = push_source_section(details, &hits, source, gene.label());
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    pub fn preview_rrl_ntm(&self, items: &[Item]) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();
        // SNP calls exist only on ntm-db full-gene hits (accession contains ':'), whose
        // coordinates the catalogue positions refer to; take them from the best such hit of
        // the winning NCBI species.
        let best_snp_hit = best_snp_hit(&hits, |h| !h.rrl_snp_calls.is_empty());
        let rrl_snp_count = best_snp_hit.map_or(0, |snp_hit| snp_hit.rrl_snp_calls.len());

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(30 + rrl_snp_count).spacing(space_xxxs);
        details = details.push(widget::text::heading(
            "32.43605-PCR - NTM 23S CLR-Sequenzierung",
        ));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-references")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
        } else {
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }

            details = push_species_calls(details, "16S", &RefSource::ALL, |source| {
                self.species_from_16s_sibling(items, source)
            });

            details = details.push(widget::text::body(""));
            if let Some(snp_hit) = best_snp_hit {
                details = details.push(widget::text::body(fl!("seq-macrolide-snps")));
                details = details.push(widget::text::body(fl!(
                    "seq-ntm-db-commit",
                    commit = env!("NTM_DB_COMMIT")
                )));
                for tag in snp_hit
                    .rrl_snp_calls
                    .iter()
                    .map(|snp| snp.call_tag_in(Lang::app()))
                    .filter(|tag| !tag.is_empty())
                {
                    details = details.push(widget::text::body(tag));
                }
            }
            if let Some(chrom) = self
                .metadata
                .ab1_chromatogram()
                .filter(|c| c.rrl_ntm_view_state_opt.is_some())
            {
                let view_state = chrom.rrl_ntm_view_state_opt.unwrap();
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::body(fl!("seq-rrl-window")));
                if view_state.is_reverse {
                    details = details.push(widget::text::body(fl!("seq-reverse-complement")));
                }
                details = details.push(widget::text::body(""));
                let canvas = widget::Canvas::new(ChromatogramProgram {
                    is_reverse: view_state.is_reverse,
                    display_window: Some(view_state.window),
                    highlighted_scans: {
                        let idx = view_state.snp_base_idx as usize;
                        [idx, idx + 1]
                            .iter()
                            .filter_map(|&i| chrom.peak_locs.get(i).copied())
                            .collect()
                    },
                    chrom,
                })
                .width(Length::Fill)
                .height(Length::Fixed(200.0));
                details = details.push(canvas);
                details = details.push(widget::text::body(""));
            } else {
                details = details.push(widget::text::body(""));
                details = details.push(widget::text::body(chromatogram_placeholder(
                    &self.metadata,
                    "rrl",
                )));
                details = details.push(widget::text::body(""));
            }
            details = push_mixed_warning(
                details,
                self.metadata
                    .susceptibility_calls()
                    .rrl
                    .warning_in(Lang::app()),
            );
            if let Some(verdict) = rrl_verdict_text(&self.metadata.susceptibility_calls().rrl) {
                details = details.push(widget::text::heading(verdict));
            }
            for source in RefSource::ALL {
                details = push_source_section(details, &hits, source, "rrl");
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }

    pub fn preview_pnca(&self) -> Element<'_, Message> {
        let cosmic_theme::Spacing {
            space_xxxs,
            space_m,
            ..
        } = theme::active().cosmic().spacing;

        let hits = self.seq_id_hits_cached();
        let pnca_called_count = self
            .metadata
            .susceptibility_calls()
            .pnca
            .snp_calls
            .iter()
            .filter(|c| c.has_tag())
            .count()
            .max(1);

        let mut column = widget::column::with_capacity(1).spacing(space_m);
        let mut details = widget::column::with_capacity(9 + pnca_called_count).spacing(space_xxxs);
        details = details.push(widget::text::heading("32.43616-MtbKomplex-pncA-Seq"));
        details = self.push_read_warnings(details);

        if !self.read_is_callable(&hits) {
            details = details.push(widget::text::body(
                self.no_alignment_text(&hits, &fl!("seq-no-align-pnca")),
            ));
            if let Some(sequence_length) = self.metadata.sequence_length() {
                details = details.push(widget::text::body(fl!(
                    "seq-sequence-length",
                    length = sequence_length.to_string()
                )));
            }
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
        } else {
            let best = &hits[0];
            details = details.push(widget::text::body(identity_line(best)));
            if let Some(sequence_length_trimmed) = self.metadata.sequence_length_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-trimmed-length",
                    length = sequence_length_trimmed.to_string()
                )));
            }
            if let Some(avg_qual) = self.metadata.sequence_avg_quality_trimmed() {
                details = details.push(widget::text::body(fl!(
                    "seq-average-quality",
                    quality = format!("{:.1}", avg_qual)
                )));
            }
            details = details.push(
                widget::button::link(fl!(
                    "seq-view-alignment",
                    identity = identity_and_span(best)
                ))
                .on_press(Message::OpenSeqAlignment(Box::new(best.clone())))
                .padding(0),
            );

            let pnca = &self.metadata.susceptibility_calls().pnca;
            let called: Vec<_> = pnca.snp_calls.iter().filter(|c| c.has_tag()).collect();
            details = details.push(widget::text::body(""));
            details = details.push(widget::text::heading(fl!("seq-pza-heading")));
            details = details.push(widget::text::body(fl!("seq-pnca-source")));
            let (sites_read, sites_listed) = pnca.catalogue_sites_read();
            details = details.push(widget::text::body(format!(
                "    {}",
                fl!(
                    "seq-catalogue-sites-read",
                    read = sites_read.to_string(),
                    listed = sites_listed.to_string()
                )
            )));
            // The sites the verdict deliberately doesn't rest on: a read short of only these
            // keeps its susceptible verdict (`tickets/mtbc-assays/14`), so say which they are.
            // Only under that verdict: it is the one that passed them over, and requiring every
            // graded site also bounds the list to the read's own end. A read without a verdict
            // has the cut-site warning instead, and a resistant one stands on its finding.
            let ungraded_missed = match pnca.is_susceptible {
                Some(true) => pnca.ungraded_sites_missed(),
                _ => Vec::new(),
            };
            if !ungraded_missed.is_empty() {
                details = details.push(widget::text::body(format!(
                    "    {}",
                    fl!(
                        "seq-catalogue-sites-ungraded-missed",
                        sites = ungraded_missed.join(", ")
                    )
                )));
            }
            if sites_read == 0 && called.is_empty() {
                details = details.push(widget::text::body(format!(
                    "    {}",
                    fl!("seq-no-catalogued-sites")
                )));
            } else if called.is_empty() {
                details = details.push(widget::text::body(format!(
                    "    {}",
                    fl!("seq-all-wild-type")
                )));
            } else {
                for snp in &called {
                    details = details.push(widget::text::body(format!(
                        "    {}: {}",
                        snp.site_label(),
                        snp.call_tag_in(Lang::app())
                    )));
                }
            }
            details = push_mixed_warning(details, pnca.warning_in(Lang::app()));
            match pnca.is_susceptible {
                Some(true) => {
                    details = details.push(widget::text::heading(fl!("seq-pza-susceptible")))
                }
                Some(false) => {
                    details = details.push(widget::text::heading(fl!("seq-pza-resistant")))
                }
                None => {}
            }
        }

        details = self.push_load_more(details);
        column = column.push(details);
        column.into()
    }
}

/// Canvas program that renders an AB1 Sanger chromatogram.
///
/// Draws the four channel intensity curves in standard colors:
/// A = green, C = blue, G = black, T = red.
/// Base call letters are drawn at their peak scan positions along the top.
struct ChromatogramProgram<'a> {
    chrom: &'a crate::sequencing::Ab1Channels,
    is_reverse: bool,
    display_window: Option<(u16, u16)>,
    highlighted_scans: Vec<u16>,
}

/// Everything the chromatogram geometry depends on besides the canvas size (which
/// [`widget::canvas::Cache`] tracks itself). The geometry is rebuilt only when it changes.
#[derive(Clone, PartialEq, Eq)]
struct ChromatogramKey {
    /// Identity of the trace data: address of the struct and of its first channel buffer.
    data: (usize, usize),
    lens: [usize; 4],
    is_reverse: bool,
    display_window: Option<(u16, u16)>,
    highlighted_scans: Vec<u16>,
}

#[derive(Default)]
struct ChromatogramState {
    cache: widget::canvas::Cache<cosmic::Renderer>,
    key: std::cell::RefCell<Option<ChromatogramKey>>,
}

impl ChromatogramProgram<'_> {
    fn key(&self) -> ChromatogramKey {
        let mut lens = [0; 4];
        for (len, channel) in lens.iter_mut().zip(&self.chrom.channels) {
            *len = channel.len();
        }
        ChromatogramKey {
            data: (
                std::ptr::from_ref(self.chrom) as usize,
                self.chrom
                    .channels
                    .first()
                    .map_or(0, |c| c.as_ptr() as usize),
            ),
            lens,
            is_reverse: self.is_reverse,
            display_window: self.display_window,
            highlighted_scans: self.highlighted_scans.clone(),
        }
    }
}

impl<'a> widget::canvas::Program<Message, cosmic::Theme, cosmic::Renderer>
    for ChromatogramProgram<'a>
{
    type State = ChromatogramState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &cosmic::Renderer,
        _theme: &cosmic::Theme,
        bounds: Rectangle,
        _cursor: cosmic::iced::mouse::Cursor,
    ) -> Vec<widget::canvas::Geometry<cosmic::Renderer>> {
        let key = self.key();
        if state.key.borrow().as_ref() != Some(&key) {
            state.cache.clear();
            *state.key.borrow_mut() = Some(key);
        }
        vec![
            state
                .cache
                .draw(renderer, bounds.size(), |frame| self.draw_traces(frame)),
        ]
    }
}

impl ChromatogramProgram<'_> {
    fn draw_traces(&self, frame: &mut widget::canvas::Frame<cosmic::Renderer>) {
        use cosmic::iced::alignment;
        use widget::canvas::{Path, Stroke};

        let bounds = frame.size();
        let chrom = self.chrom;
        let is_rev = self.is_reverse;

        // Standard Sanger palette: colour by the base the dye represents.
        // For a reverse read the channel physically contains the complement base,
        // so we complement the channel's base before looking up the colour â€”
        // that way the displayed colour always matches the plus-strand base.
        let dna_complement = |b: u8| -> u8 {
            match b.to_ascii_uppercase() {
                b'A' => b'T',
                b'T' => b'A',
                b'C' => b'G',
                b'G' => b'C',
                _ => b'N',
            }
        };
        let base_color = |base: u8| -> Color {
            match base.to_ascii_uppercase() {
                b'A' => Color::from_rgb(0.0, 0.7, 0.0),
                b'C' => Color::from_rgb(0.0, 0.0, 1.0),
                b'G' => Color::from_rgb(0.8, 0.55, 0.0),
                b'T' => Color::from_rgb(1.0, 0.0, 0.0),
                _ => Color::from_rgb(0.5, 0.5, 0.5),
            }
        };

        // Restrict to the display window.
        // Fall back to the full scan range if the anchor was not found.
        let total_scans: u16 = chrom
            .channels
            .iter()
            .map(|c| c.len() as u16)
            .max()
            .unwrap_or(1);
        if total_scans == 0 {
            return;
        }
        let (scan_start, scan_end) = self
            .display_window
            .unwrap_or((0, total_scans.saturating_sub(1)));
        let scan_end = scan_end.min(total_scans.saturating_sub(1));
        let window_len = (scan_end + 1).saturating_sub(scan_start).max(1);

        // Y range: only over the visible window for better contrast
        let mut y_min = i16::MAX;
        let mut y_max = i16::MIN;
        for channel in &chrom.channels {
            for &v in &channel
                [(scan_start as usize).min(channel.len())..(scan_end as usize).min(channel.len())]
            {
                if v < y_min {
                    y_min = v;
                }
                if v > y_max {
                    y_max = v;
                }
            }
        }
        if y_min == i16::MAX {
            y_min = 0;
            y_max = 1;
        }
        if y_max == y_min {
            y_max = y_min + 1;
        }
        let y_range = (y_max - y_min) as f32;

        // Leave a small margin at the top for base letters
        let top_margin = 18.0_f32;
        let plot_h = (bounds.height - top_margin).max(1.0);
        let plot_w = bounds.width;

        // Map scan index to canvas x.
        // For reverse reads we flip the x-axis so the plus-strand 5â€²â†’3â€² direction
        // always runs left to right, identical to a forward read.
        let scan_to_x = |scan: usize| -> f32 {
            let t = (scan.saturating_sub(scan_start as usize)) as f32
                / ((window_len as usize) - 1).max(1) as f32;
            if is_rev {
                (1.0 - t) * plot_w
            } else {
                t * plot_w
            }
        };
        let intensity_to_y =
            |v: i16| -> f32 { top_margin + (1.0 - (v - y_min) as f32 / y_range) * plot_h };

        // Draw each channel, restricted to [scan_start, scan_end].
        // For reverse reads the channel base is the complement of the plus-strand base,
        // so we complement it before resolving the display colour.
        for (ch_idx, channel) in chrom.channels.iter().enumerate() {
            if channel.is_empty() {
                continue;
            }
            let raw_base = chrom.base_order[ch_idx];
            let display_base = if is_rev {
                dna_complement(raw_base)
            } else {
                raw_base
            };
            let color = base_color(display_base);

            let slice_end = (scan_end + 1).min(channel.len() as u16);
            let slice_start = scan_start.min(slice_end);
            if slice_start >= slice_end {
                continue;
            }
            let window_slice = &channel[slice_start as usize..slice_end as usize];

            let path = Path::new(|builder| {
                builder.move_to(Point {
                    x: scan_to_x(slice_start as usize),
                    y: intensity_to_y(window_slice[0]),
                });
                for (i, &v) in window_slice.iter().enumerate().skip(1) {
                    builder.line_to(Point {
                        x: scan_to_x(slice_start as usize + i),
                        y: intensity_to_y(v),
                    });
                }
            });

            frame.stroke(&path, Stroke::default().with_color(color).with_width(1.2));
        }

        // Draw base call letters only for bases whose peak falls in the window.
        // For reverse reads show the complement letter so the label matches the
        // plus-strand base at each position.
        // Highlighted scan positions are drawn in bold.
        for (base, &peak) in chrom.bases.iter().zip(chrom.peak_locs.iter()) {
            let scan = peak;
            if scan < scan_start || scan > scan_end {
                continue;
            }
            let display_base = if is_rev { dna_complement(*base) } else { *base };
            let x = scan_to_x(scan as usize);
            let color = base_color(display_base);
            let is_highlighted = self.highlighted_scans.contains(&scan);
            frame.fill_text(widget::canvas::Text {
                content: String::from(display_base as char),
                position: Point { x, y: 2.0 },
                max_width: f32::INFINITY,
                color,
                size: cosmic::iced::Pixels(if is_highlighted { 20.0 } else { 11.0 }),
                line_height: cosmic::iced::advanced::text::LineHeight::default(),
                font: cosmic::iced::Font::default(),
                align_x: cosmic::iced::advanced::text::Alignment::Center,
                align_y: alignment::Vertical::Top,
                shaping: cosmic::iced::advanced::text::Shaping::Basic,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sequencing::erm41::{
        Erm41LofCall, Erm41Position28, identify_sequence_erm41, is_susceptible_erm41,
    };
    use crate::sequencing::{DESC_ABSCESSUS, DESC_BOLLETII, DESC_MASSILIENSE, abif};

    #[test]
    fn read_ab1_parses_lengths_and_chromatogram() {
        // 60 bases: 10 of quality 5, 40 of quality 40, 10 of quality 5.
        let bases = b"ACGT".repeat(15);
        let qual = [[5u8; 10].as_slice(), &[40; 40], &[5; 10]].concat();
        let peaks: Vec<u16> = (0..60).map(|i| 5 + 10 * i).collect();
        let be =
            |values: &[u16]| -> Vec<u8> { values.iter().flat_map(|v| v.to_be_bytes()).collect() };
        let peak_bytes = be(&peaks);
        // One distinct trace per channel, so a swapped channel shows.
        let traces: [Vec<u8>; 4] = [1, 2, 3, 4].map(|level| be(&[level; 600]));
        let file = abif(&[
            (b"DATA", 9, &traces[0]),
            (b"DATA", 10, &traces[1]),
            (b"DATA", 11, &traces[2]),
            (b"DATA", 12, &traces[3]),
            (b"PBAS", 2, &bases),
            (b"PCON", 2, &qual),
            (b"PLOC", 2, &peak_bytes),
            (b"FWO_", 1, b"GATC"),
        ]);

        let read = read_ab1(Path::new("x.ab1"), &file);
        // Mott's trailing sum at Q20 cuts both low-quality ends whole, leaving the 40 good
        // bases alone: the 15-base window mean it replaced kept two of the Q5 bases on each
        // side, and with them a mean of 30.0 (read-trimming/01).
        assert_eq!((read.length, read.trimmed_length), (60, 40));
        assert_eq!(read.trimmed_avg_quality_opt, Some(40.0));
        let chromatogram = read.chromatogram_opt.expect("chromatogram");
        assert_eq!(chromatogram.bases, bases);
        assert_eq!(chromatogram.peak_locs, peaks);
        assert_eq!(chromatogram.base_order, *b"GATC");
        assert_eq!(
            chromatogram.channels,
            [1, 2, 3, 4].map(|level| vec![level; 600])
        );
    }

    #[test]
    fn poor_read_has_no_verdict() {
        let mut hit = identify_sequence_erm41(b"ACGTACGTACGTACGTACGT").remove(0);
        hit.description = DESC_MASSILIENSE.to_string();
        hit.identity = 99.0;
        let hits = [hit];
        assert_eq!(ab1_susceptibility(&hits, None).0, Some(true));
        let (verdict, calls) = ab1_susceptibility(&hits, Some(PoorRead::TooShort { len: 45 }));
        assert_eq!(verdict, None);
        assert_eq!(calls.erm41.is_susceptible, None);
    }

    #[test]
    fn no_call_reason_names_what_is_wrong() {
        // Without Fluent's isolation marks around the arguments.
        let reason = |identity, len, poor, loaded| {
            tb_sequencing::localize::without_isolation(&no_call_reason(
                identity,
                Some(len),
                poor,
                loaded,
                "default",
            ))
        };
        let short = PoorRead::TooShort { len: 45 };
        assert_eq!(
            reason(Some(99.0), 45, Some(short), false),
            "Poor read: 45 bp after quality trimming (minimum 100)."
        );
        let noisy = PoorRead::LowQuality { mean: 19.5 };
        assert_eq!(
            reason(Some(93.4), 220, Some(noisy), true),
            format!("Best alignment: 93.4% identity, below the 96% minimum.\nPoor read: {noisy}.")
        );
        assert_eq!(
            reason(Some(99.0), 220, Some(noisy), false),
            format!("Poor read: {noisy}.")
        );
        assert_eq!(
            reason(None, 220, None, false),
            "No alignment with ≥96% identity."
        );
        assert_eq!(reason(None, 220, None, true), "default");
    }

    /// Fewer quality values than basecalls and no window reaching Q20: the whole read is kept,
    /// and its mean quality is unknown instead of a slice past the quality values.
    #[test]
    fn read_ab1_with_short_quality_track_does_not_panic() {
        let bases = b"ACGT".repeat(15);
        let file = abif(&[(b"PBAS", 2, &bases), (b"PCON", 2, &[5u8; 10])]);
        let read = read_ab1(Path::new("x.ab1"), &file);
        assert_eq!((read.length, read.trimmed_length), (60, 60));
        assert_eq!(read.trimmed_avg_quality_opt, None);
        assert!(read.poor_read.is_some());
    }

    #[test]
    fn read_ab1_of_unreadable_bytes_is_empty() {
        let read = read_ab1(Path::new("x.ab1"), &[]);
        assert_eq!((read.length, read.trimmed_length), (0, 0));
        assert!(read.chromatogram_opt.is_none());
    }

    #[test]
    fn cached_seq_data_reads_no_file() {
        let metadata = std::fs::metadata(".").unwrap();
        let seq = cached_seq_data(Path::new("does/not/exist.ab1"), &metadata);
        assert!(seq.read_opt.is_none());
        assert!(seq.seq_id_hits.is_empty());
        assert!(!seq.analysed);
    }

    #[test]
    fn only_ab1_files_get_a_gene_preview() {
        let dir = tempfile::tempdir().unwrap();
        let item = |name: &str| {
            let path = dir.path().join(name);
            if !path.exists() {
                std::fs::write(&path, b"").unwrap();
            }
            crate::item::item_from_path(path, Default::default()).unwrap()
        };
        for name in ["2025900070 pncA.ab1", "2025900071 pncA.AB1"] {
            assert!(item(name).is_pnca(), "{name}");
        }
        for name in ["pnca_notes.txt", "2025900070 pncA.fasta"] {
            assert_eq!(item(name).ab1_gene(), None, "{name}");
        }
        std::fs::create_dir(dir.path().join("rpoB.ab1")).unwrap();
        assert_eq!(item("rpoB.ab1").ab1_gene(), None);
    }

    #[test]
    fn sibling_16s_lookup_skips_reads_without_hits() {
        let dir = tempfile::tempdir().unwrap();
        let item = |name: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, b"").unwrap();
            crate::item::item_from_path(path, Default::default()).unwrap()
        };
        // Sample IDs no other test uses: `SIXTEEN_S_HITS_CACHE` is shared by all tests.
        let hit = identify_sequence_erm41(b"ACGTACGTACGTACGTACGT").remove(0);
        let target = item("2099000001 hsp65.ab1");
        let empty = item("2099000001 a_Mbak14.ab1");
        let mut with_hits = item("2099000001 b_Mbak14.ab1");
        let ItemMetadata::Path { sequence_opt, .. } = &mut with_hits.metadata else {
            panic!("local item");
        };
        sequence_opt.as_mut().unwrap().seq_id_hits = vec![hit.clone()];
        // A poor read's hits are skipped, as in the reports.
        let mut poor = item("2099000001 a2_Mbak14.ab1");
        let ItemMetadata::Path { sequence_opt, .. } = &mut poor.metadata else {
            panic!("local item");
        };
        let sequence = sequence_opt.as_mut().unwrap();
        let mut poor_hit = hit.clone();
        poor_hit.accession = "POOR".to_string();
        sequence.seq_id_hits = vec![poor_hit];
        sequence.poor_read = Some(PoorRead::LowQuality { mean: 19.5 });

        let items = [empty, poor, with_hits];
        let found = target.sibling_16s_hits(&items).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].accession, hit.accession);

        // Only the empty and the poor sibling are listed and nothing is cached.
        assert!(target.sibling_16s_hits(&items[..2]).is_none());

        // Only the empty sibling is listed, but another directory's read is cached.
        crate::sequencing::batch::SIXTEEN_S_HITS_CACHE
            .write()
            .unwrap()
            .insert("2099000001".to_string(), vec![hit.clone()]);
        let found = target.sibling_16s_hits(&items[..1]).unwrap();
        assert_eq!(found[0].accession, hit.accession);
    }

    fn erm41_calls(position_28: Erm41Position28, lof: bool) -> Erm41SusceptibilityCalls {
        let lof_snp_calls = vec![Erm41LofCall {
            ref_pos: 0,
            query_base: Some(if lof { b'T' } else { b'C' }),
            wt_base: b'C',
            lof_alts: [(b'T', ("lof".to_string(), None))].into(),
            is_lof: lof,
            in_primer: false,
        }];
        Erm41SusceptibilityCalls {
            is_susceptible: is_susceptible_erm41(Some(&position_28), &lof_snp_calls),
            position_28: Some(position_28),
            lof_snp_calls,
        }
    }

    #[test]
    fn erm41_verdict_follows_the_combined_call() {
        let resistant = erm41_calls(Erm41Position28::T28, false);
        assert_eq!(
            erm41_verdict_text(&resistant, false),
            Some((
                "Predicted inducible macrolide resistance.".to_string(),
                None
            ))
        );

        let lof = erm41_calls(Erm41Position28::T28, true);
        let (verdict, reason) = erm41_verdict_text(&lof, false).unwrap();
        assert_eq!(verdict, "Predicted to be susceptible to macrolides.");
        assert!(reason.unwrap().contains("loss-of-function"));

        // `susceptibility_from_hits` sets massiliense susceptible whatever position 28 says.
        let massiliense = Erm41SusceptibilityCalls {
            is_susceptible: Some(true),
            ..erm41_calls(Erm41Position28::T28, false)
        };
        let (verdict, reason) = erm41_verdict_text(&massiliense, true).unwrap();
        assert_eq!(verdict, "Predicted to be susceptible to macrolides.");
        assert!(reason.unwrap().contains("massiliense"));

        let wildtype = erm41_calls(Erm41Position28::C28, false);
        assert_eq!(erm41_verdict_text(&wildtype, false).unwrap().1, None);

        assert_eq!(
            erm41_verdict_text(&Erm41SusceptibilityCalls::default(), false),
            None
        );
    }

    #[test]
    fn rrl_verdict_follows_the_combined_call() {
        use RrlPosition2058_2059::{ResistanceConferringMutation, SusceptibleWildtype};
        let text = |is_susceptible, position_2058_2059| {
            rrl_verdict_text(&RrlSusceptibilityCalls {
                is_susceptible,
                position_2058_2059,
                ..Default::default()
            })
        };
        assert!(
            text(Some(true), Some(SusceptibleWildtype))
                .unwrap()
                .contains("macrolide susceptible")
        );
        assert!(
            text(Some(false), Some(ResistanceConferringMutation))
                .unwrap()
                .starts_with("Mutation in E. coli")
        );
        // Resistance SNP elsewhere: must not read as susceptible.
        let rare = text(Some(false), Some(SusceptibleWildtype)).unwrap();
        assert!(rare.contains("are wt, but") && rare.contains("macrolide resistance"));
        assert!(
            text(Some(false), None)
                .unwrap()
                .starts_with("Catalogued resistance mutation")
        );
        assert_eq!(text(None, None), None);
    }

    #[test]
    fn erm41_hits_are_recognised_by_subspecies() {
        type Check = fn(&ItemMetadata) -> bool;
        let cases: [(&str, Check); 3] = [
            (DESC_ABSCESSUS, ItemMetadata::is_abscessus_seq_id),
            (DESC_BOLLETII, ItemMetadata::is_bolletii_seq_id),
            (DESC_MASSILIENSE, ItemMetadata::is_massiliense_seq_id),
        ];
        let hits = identify_sequence_erm41(b"ACGTACGTACGTACGTACGT");
        for (description, check) in cases {
            let mut hit = hits
                .iter()
                .find(|h| h.description == description)
                .unwrap()
                .clone();
            hit.identity = 100.0;
            let metadata = ItemMetadata::Path {
                metadata: std::fs::metadata(".").unwrap(),
                children_opt: None,
                tbprofilerjson_opt: None,
                is_ab1: true,
                sequence_opt: Some(SeqData {
                    read_opt: None,
                    seq_id_hits: vec![hit],
                    analysed: true,
                    more_hits: MoreHits::NotLoaded,
                    poor_read: None,
                    not_mtbc: None,
                    cut_sites: Vec::new(),
                }),
                is_tbprofiler_result_as_sample: false,
                is_tbprofiler_groupable_raw_result_file: false,
                sample_json_path_opt: None,
                sample_csv_path_opt: None,
                sample_docx_path_opt: None,
                is_susceptible: None,
                susceptibility_calls: SusceptibilityCalls::default(),
                ab1_sample: Default::default(),
            };
            assert!(check(&metadata), "{description}");
        }
    }
}
