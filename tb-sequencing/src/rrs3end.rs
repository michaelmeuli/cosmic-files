//! 16S rRNA (rrs) 3' end analysis: species discrimination at position 1248 plus the same
//! aminoglycoside resistance SNP calling as [`rrs`](super::rrs).
//!
//! Position 1248 discriminates *M. marinum* (A1248) from *M. ulcerans* (G1248) — a pair that
//! aren't reliably separated by the rest of the 16S gene alone. The resistance SNPs use
//! [`rrs`](super::rrs)'s catalogue, reference check and calls
//! ([`rrs_snp_calls_for`]); only the reference pool (with the
//! Bact1098s/Bact1525a amplicons) and the [`SeqIdHit`] field (`rrs_snp_calls_3end`) differ.

use super::rrs::{RrsSnpCall, is_susceptible_rrs, rrs_mixed_warning, rrs_snp_calls_for};
use super::{
    REF_AMPLICON_RRS3END, REF_MYCO_RRS, REF_NTMDB_RRS, RRS3END_ANCHOR_L, RRS3END_ANCHOR_R,
    RefEntry, RefPool, SeqIdHit, align_to_ref, find_base_between_anchors, ref_pool,
    reverse_complement, site_display_window, trim_alignment_ends,
};
use crate::fl_in;
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// The base observed at rrs position 1248, which discriminates *M. marinum* from
/// *M. ulcerans*. It does not identify a species on its own: many others share A1248, so
/// [`Display`](std::fmt::Display) gives the base only.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Rrs3EndPosition1248 {
    /// *M. marinum* (and many other species).
    A1248,
    /// *M. ulcerans*, when the pair is marinum / ulcerans.
    G1248,
    C1248,
    T1248,
    /// Both anchors were found but the base between them is not A/C/G/T (`N` or a mixed
    /// basecall). [`RrsSusceptibilityCalls3End::position_1248`] is `None` when the anchors
    /// weren't found; the preview shows either case as "undetermined".
    Undetermined,
}

impl std::fmt::Display for Rrs3EndPosition1248 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::A1248 => write!(f, "A1248"),
            Self::G1248 => write!(f, "G1248"),
            Self::C1248 => write!(f, "C1248"),
            Self::T1248 => write!(f, "T1248"),
            Self::Undetermined => write!(f, "Position 1248 undetermined"),
        }
    }
}

impl Rrs3EndPosition1248 {
    /// The call as the preview and the PDFs show it, in `lang`. [`Display`](std::fmt::Display)
    /// is the English one the CSV report writes.
    #[must_use]
    pub fn label(&self, lang: Lang) -> String {
        match self {
            Self::Undetermined => fl_in!(lang, "call-position-undetermined", position = "1248"),
            _ => self.to_string(),
        }
    }
}

/// Index in `read` of position 1248 and whether the read is reverse-complemented there: the
/// exact anchors `RRS3END_ANCHOR_L` + base + `RRS3END_ANCHOR_R`, either orientation
/// ([`find_base_between_anchors`]).
fn find_position_1248(read: &[u8]) -> Option<(usize, bool)> {
    find_base_between_anchors(read, RRS3END_ANCHOR_L, RRS3END_ANCHOR_R)
}

impl Rrs3EndPosition1248 {
    /// The call for the base read at 1248; anything but A/C/G/T is undetermined.
    fn from_base(base: u8) -> Self {
        match base.to_ascii_uppercase() {
            b'A' => Self::A1248,
            b'G' => Self::G1248,
            b'C' => Self::C1248,
            b'T' => Self::T1248,
            _ => Self::Undetermined,
        }
    }

    /// The position-1248 call of a read in either orientation: `None` when the anchors aren't
    /// found, [`Undetermined`](Self::Undetermined) when the base between them isn't A/C/G/T.
    pub fn from_single_read(read: &[u8]) -> Option<Self> {
        let (pos, is_reverse) = find_position_1248(read)?;
        let base = read[pos];
        let base = if is_reverse {
            reverse_complement(&[base])[0]
        } else {
            base
        };
        Some(Self::from_base(base))
    }
}

/// Parsed and substring-deduplicated rrs reference sequences, initialised once.
pub(super) static RRS_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(
        &[REF_MYCO_RRS],
        &[REF_NTMDB_RRS],
        &[REF_AMPLICON_RRS3END],
        |_| true,
    )
});

/// A resistance SNP call on the 16S 3' end: the same type as [`rrs`](super::rrs)'s, so tags,
/// mixed basecalls and deletions are handled the same way.
pub type RrsSnpCall3End = RrsSnpCall;

/// All rrs 3'-end susceptibility evidence for one sample, ready for UI display.
///
/// Note: `position_1248` is a species-discrimination call, not a susceptibility signal — it has
/// no bearing on `is_susceptible`/`is_susceptible_rare`, which come purely from `snp_calls`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RrsSusceptibilityCalls3End {
    /// Position 1248 call, or `None` if the anchors weren't found in the read.
    pub position_1248: Option<Rrs3EndPosition1248>,
    /// Every known resistance-conferring SNP position, with whatever base (if any) was observed.
    pub snp_calls: Vec<RrsSnpCall3End>,
    /// Verdict from [`is_susceptible_rrs_3end`].
    pub is_susceptible: Option<bool>,
    /// Verdict from [`is_susceptible_rrs_by_snp_calls_rare_3end`] — identical to `is_susceptible`
    /// (see that function's docs for why).
    pub is_susceptible_rare: Option<bool>,
}

impl RrsSusceptibilityCalls3End {
    /// Warns when the resistant verdict rests only on mixed basecalls.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        rrs_mixed_warning(&self.snp_calls, lang)
    }
}

/// Returns `Some(false)` if any observed SNP base is a resistance-conferring alt (or a mixed
/// basecall including one), or `None` otherwise; see [`is_susceptible_rrs`].
pub fn is_susceptible_rrs_3end(snp_calls: &[RrsSnpCall3End]) -> Option<bool> {
    is_susceptible_rrs(snp_calls)
}

/// Same as [`is_susceptible_rrs_3end`]: the 3' end has no position-based resistance call
/// (1248 is a species marker), so all SNP resistance here is "rare" in the
/// `rare_mutations.csv` sense.
pub fn is_susceptible_rrs_by_snp_calls_rare_3end(snp_calls: &[RrsSnpCall3End]) -> Option<bool> {
    is_susceptible_rrs_3end(snp_calls)
}

/// Locates the chromatogram window to display around rrs position 1248: 10 bases on each side
/// ([`site_display_window`]).
///
/// The anchors are searched with up to two mismatches, mixed basecalls counting as matches, so the
/// window is shown also when a mixed call or a species variant inside an anchor leaves the
/// position without a call ([`Rrs3EndPosition1248::from_single_read`] needs exact anchors).
/// Returns `(start, end, is_reverse, position_1248_index)`, or `None` if no site is found.
pub(super) fn find_16s3end_display_window(
    bases: &[u8],
    peak_locs: &[u16],
) -> Option<(u16, u16, bool, u16)> {
    site_display_window(bases, peak_locs, RRS3END_ANCHOR_L, RRS3END_ANCHOR_R)
}

/// Align `query` against every Mycobacteriaceae 16S rRNA reference in [`REF_MYCO_RRS`] and
/// return all hits sorted by identity (highest first).
///
/// Identical alignment and SNP-calling algorithm to
/// [`identify_sequence_16s`](super::rrs::identify_sequence_16s) (see its docs; SNPs are called
/// only on references in the catalogue's coordinate frame), plus a position-1248 call
/// ([`Rrs3EndPosition1248::from_single_read`]) shared across all hits.
pub fn identify_sequence_16s3end(query: &[u8]) -> Vec<SeqIdHit> {
    let rc = reverse_complement(query);
    let rrs3end_position_1248_opt = Rrs3EndPosition1248::from_single_read(query);

    let mut hits: Vec<SeqIdHit> = RRS_REFS
        .iter()
        .map(
            |RefEntry {
                 origin,
                 accession,
                 description,
                 sequence: refseq,
             }| {
                let fwd = align_to_ref(query, refseq);
                let rev = align_to_ref(&rc, refseq);
                let (ga, is_reverse) = if rev.identity > fwd.identity {
                    (rev, true)
                } else {
                    (fwd, false)
                };
                let ga = trim_alignment_ends(ga);
                let rrs_snp_calls_3end = rrs_snp_calls_for(accession, description, &ga);
                SeqIdHit {
                    accession: accession.clone(),
                    description: description.clone(),
                    source: origin.source(),
                    identity: ga.identity,
                    is_reverse,
                    rrl_snp_calls: vec![],
                    rrs_snp_calls: vec![],
                    rrs_snp_calls_3end,
                    rrs_mtb_snp_calls: vec![],
                    rrl_mtb_snp_calls: vec![],
                    erm41_snp_calls: vec![],
                    pnca_snp_calls: vec![],
                    inha_snp_calls: vec![],
                    katg_snp_calls: vec![],
                    rv0678_snp_calls: vec![],
                    atpe_snp_calls: vec![],
                    etha_snp_calls: Vec::new(),
                    ddn_snp_calls: Vec::new(),
                    embb_snp_calls: Vec::new(),
                    gyra_snp_calls: Vec::new(),
                    rpsl_snp_calls: Vec::new(),
                    tlya_snp_calls: Vec::new(),
                    rpob_snp_calls: vec![],
                    aligned_query: ga.gapped_query,
                    aligned_ref: ga.gapped_ref,
                    ref_start: ga.ref_start,
                    query_start: ga.query_start,
                    erm41_position_28_opt: None,
                    rrs3end_position_1248_opt,
                    rrs_position_403_opt: None,
                    rrl_position_2058_2059_opt: None,
                    rrl_hidden_peak_opt: None,
                }
            },
        )
        .collect();
    super::sort_hits_by_identity(&mut hits);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `pad` + left anchor + `base` + right anchor + `pad`.
    fn read_with(base: u8) -> Vec<u8> {
        let mut read = b"GATTACAGATTACA".to_vec();
        read.extend_from_slice(RRS3END_ANCHOR_L);
        read.push(base);
        read.extend_from_slice(RRS3END_ANCHOR_R);
        read.extend_from_slice(b"GATTACAGATTACA");
        read
    }

    #[test]
    fn position_1248_in_both_orientations() {
        let fwd = read_with(b'A');
        assert_eq!(
            Rrs3EndPosition1248::from_single_read(&fwd),
            Some(Rrs3EndPosition1248::A1248)
        );
        let rev = reverse_complement(&read_with(b'G'));
        assert_eq!(
            Rrs3EndPosition1248::from_single_read(&rev),
            Some(Rrs3EndPosition1248::G1248)
        );
        let lower = read_with(b'c').to_ascii_lowercase();
        assert_eq!(
            Rrs3EndPosition1248::from_single_read(&lower),
            Some(Rrs3EndPosition1248::C1248)
        );
    }

    #[test]
    fn unclear_base_is_undetermined_and_missing_anchor_is_none() {
        for base in [b'N', b'R'] {
            assert_eq!(
                Rrs3EndPosition1248::from_single_read(&read_with(base)),
                Some(Rrs3EndPosition1248::Undetermined)
            );
            assert_eq!(
                Rrs3EndPosition1248::from_single_read(&reverse_complement(&read_with(base))),
                Some(Rrs3EndPosition1248::Undetermined)
            );
        }
        // One mismatch in the right anchor: no call.
        let mut read = read_with(b'A');
        let r = 14 + RRS3END_ANCHOR_L.len() + 1;
        read[r] = if read[r] == b'A' { b'T' } else { b'A' };
        assert_eq!(Rrs3EndPosition1248::from_single_read(&read), None);
        // Left anchor only.
        let mut read = RRS3END_ANCHOR_L.to_vec();
        read.extend_from_slice(b"AGATTACAGATTACAGATTACA");
        assert_eq!(Rrs3EndPosition1248::from_single_read(&read), None);
    }

    #[test]
    fn a_stray_left_anchor_does_not_hide_the_site() {
        let mut read = RRS3END_ANCHOR_L.to_vec();
        read.extend_from_slice(b"TTTTTTTTTT");
        read.extend_from_slice(&read_with(b'G'));
        assert_eq!(
            Rrs3EndPosition1248::from_single_read(&read),
            Some(Rrs3EndPosition1248::G1248)
        );
    }

    #[test]
    fn display_window_matches_the_call() {
        let peaks = |n: usize| (0..n).map(|i| (i * 10) as u16).collect::<Vec<u16>>();
        let fwd = read_with(b'A');
        let pos = 14 + RRS3END_ANCHOR_L.len();
        assert_eq!(
            find_16s3end_display_window(&fwd, &peaks(fwd.len())),
            Some((
                ((pos - 10) * 10) as u16,
                ((pos + 10) * 10) as u16,
                false,
                pos as u16
            ))
        );
        let rev = reverse_complement(&fwd);
        let rev_pos = rev.len() - 1 - pos;
        assert_eq!(
            find_16s3end_display_window(&rev, &peaks(rev.len())),
            Some((
                ((rev_pos - 10) * 10) as u16,
                ((rev_pos + 10) * 10) as u16,
                true,
                rev_pos as u16
            ))
        );
        // Left anchor only: no call, and no window either.
        let mut read = RRS3END_ANCHOR_L.to_vec();
        read.extend_from_slice(b"AGATTACAGATTACAGATTACA");
        assert_eq!(Rrs3EndPosition1248::from_single_read(&read), None);
        assert_eq!(find_16s3end_display_window(&read, &peaks(read.len())), None);
    }

    #[test]
    fn display_window_tolerates_anchor_variants() {
        let peaks = |n: usize| (0..n).map(|i| (i * 10) as u16).collect::<Vec<u16>>();
        let pos = 14 + RRS3END_ANCHOR_L.len();
        let other = |base: u8| if base == b'A' { b'T' } else { b'A' };
        // A mixed basecall and a mismatch in the anchors: no call, but the window is shown.
        let mut read = read_with(b'A');
        read[pos + 3] = crate::iupac_pair(read[pos + 3], other(read[pos + 3]));
        read[pos - 5] = other(read[pos - 5]);
        read[pos + 8] = other(read[pos + 8]);
        assert_eq!(Rrs3EndPosition1248::from_single_read(&read), None);
        assert_eq!(
            find_16s3end_display_window(&read, &peaks(read.len())),
            Some((
                ((pos - 10) * 10) as u16,
                ((pos + 10) * 10) as u16,
                false,
                pos as u16
            ))
        );
        let rev = reverse_complement(&read);
        assert_eq!(
            find_16s3end_display_window(&rev, &peaks(rev.len())).map(|w| (w.2, w.3)),
            Some((true, (rev.len() - 1 - pos) as u16))
        );
        // A third mismatch: no window.
        read[pos - 7] = other(read[pos - 7]);
        assert_eq!(find_16s3end_display_window(&read, &peaks(read.len())), None);
    }

    /// End to end on a 3'-end slice of a catalogue reference: wild type gives no verdict and
    /// only covered sites get tags; a catalogued alt gives resistant.
    #[test]
    fn resistance_snps_are_called_on_the_3_end() {
        let (accession, refseq) = RRS_REFS
            .iter()
            .find(|e| {
                e.origin == crate::RefOrigin::NtmDb && e.description == "Mycobacterium abscessus"
            })
            .map(|e| (e.accession.clone(), e.sequence.clone()))
            .expect("an ntm-db M. abscessus rrs reference");
        let start = 1100.min(refseq.len());
        let wild = refseq[start..].to_vec();

        let hits = identify_sequence_16s3end(&wild);
        let hit = hits
            .iter()
            .find(|h| h.accession == accession)
            .expect("the reference itself is a hit");
        assert!(
            !hit.rrs_snp_calls_3end.is_empty(),
            "catalogue calls on {accession}"
        );
        assert_eq!(is_susceptible_rrs_3end(&hit.rrs_snp_calls_3end), None);
        for c in &hit.rrs_snp_calls_3end {
            assert_eq!(c.call_tag().is_empty(), c.ref_pos < start, "{c:?}");
        }

        let site = hit
            .rrs_snp_calls_3end
            .iter()
            .find(|c| c.ref_pos >= start)
            .expect("a catalogue site on the 3' end");
        let alt = *site.resistance_bases.keys().next().unwrap();
        let mut mutant = wild.clone();
        mutant[site.ref_pos - start] = alt;
        let hits = identify_sequence_16s3end(&mutant);
        let hit = hits.iter().find(|h| h.accession == accession).unwrap();
        assert_eq!(
            is_susceptible_rrs_3end(&hit.rrs_snp_calls_3end),
            Some(false)
        );

        // A mixed wild type / alt basecall is resistant on both strands.
        let mut mixed = wild.clone();
        mixed[site.ref_pos - start] = crate::iupac_pair(site.wt_base, alt);
        for read in [mixed.clone(), reverse_complement(&mixed)] {
            let hits = identify_sequence_16s3end(&read);
            let hit = hits.iter().find(|h| h.accession == accession).unwrap();
            assert_eq!(
                is_susceptible_rrs_3end(&hit.rrs_snp_calls_3end),
                Some(false)
            );
            let call = hit
                .rrs_snp_calls_3end
                .iter()
                .find(|c| c.ref_pos == site.ref_pos)
                .unwrap();
            assert_eq!(call.resistance_alt(), Some(alt));
            assert!(call.call_tag().contains("(mixed "), "{}", call.call_tag());
        }
    }
}
