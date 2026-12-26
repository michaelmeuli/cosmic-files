//! Does the chromatogram support a single-base indel the alignment shows?
//!
//! A one-column alignment gap is the shape a dropped or duplicated basecall takes, and it is also
//! the shape of a genuine single-base indel — which in the WHO-catalogue coding genes is a strong
//! resistance mechanism ([`crate::catalogue_cds::LofKind::Frameshift`]). The basecalls alone
//! cannot tell the two apart; the trace can, through the scan positions of the peaks (`PLOC`,
//! [`Ab1Channels::peak_locs`]):
//!
//! * A base the template really lacks leaves the called peaks evenly spaced: the gap between the
//!   two peaks flanking it is one base period, like its neighbours.
//! * A base the caller *missed* — two peaks merged into one call, the classic compression —
//!   leaves a stretch of trace two base periods wide between the flanking calls. The trace has
//!   room for a peak nobody called, so the "deletion" is the basecaller's, not the template's.
//! * An inserted base that is a real peak sits a full base period from its neighbours; a spike
//!   or the shoulder of a neighbouring peak sits much closer.
//!
//! A gap in a stretch the caller was unsure of is no evidence either way, so both verdicts also
//! require the bases around the gap to reach [`MIN_FLANK_QUALITY`].
//!
//! In a run of one base (`CCCC`) the alignment cannot say which base is missing or extra: the
//! aligner just picks a place. The whole run and the calls beside it are judged there.
//!
//! The check only ever *withholds* a grade, be it the loss-of-function class's or that of the
//! catalogue row the gap matches; it never adds one. Without a trace — a synthetic read, or an AB1 whose `PLOC` is missing —
//! nothing is checked and the grade stands ([`crate::catalogue_cds::GapTrace::Unchecked`]).

use std::ops::RangeInclusive;

use crate::Ab1Channels;

/// Called bases on each side of a gap whose peak spacing sets the local base period. Wide
/// enough to be robust against one odd spacing, short enough to stay local: mobility changes
/// along a read, so a median over the whole read would be the wrong yardstick.
pub(crate) const SPACING_WINDOW: usize = 10;

/// A deletion is the basecaller's, not the template's, when the trace between the flanking calls
/// is at least this many local base periods wide — room for a peak that was never called.
/// Halfway between the one period a true deletion leaves and the two a compression leaves.
pub(crate) const DELETION_MAX_SPACING: f32 = 1.5;

/// An inserted base is a real peak when it stands at least this many local base periods from
/// both neighbours. Below that it is a spike or a neighbour's shoulder.
pub(crate) const INSERTION_MIN_SPACING: f32 = 0.5;

/// Phred floor for the basecalls around a gap. Below it the caller was unsure there, and the
/// spacing of calls it was unsure of says nothing about the template.
pub(crate) const MIN_FLANK_QUALITY: u8 = 20;

/// The local base period around the calls `first..=last`: the median spacing of the peaks within
/// [`SPACING_WINDOW`] calls on each side. The spacings between those calls themselves are what
/// is being judged, so they are left out of the yardstick.
///
/// `None` when there are too few peaks around them to form a median.
fn local_period(peak_locs: &[u16], first: usize, last: usize) -> Option<f32> {
    let lo = first.saturating_sub(SPACING_WINDOW);
    let hi = (last + SPACING_WINDOW).min(peak_locs.len());
    let mut spacings: Vec<f32> = (lo + 1..hi)
        .filter(|&i| i <= first || i > last)
        .filter_map(|i| {
            let (a, b) = (peak_locs[i - 1], peak_locs[i]);
            (b > a).then(|| f32::from(b - a))
        })
        .collect();
    if spacings.len() < 3 {
        return None;
    }
    spacings.sort_by(f32::total_cmp);
    Some(spacings[spacings.len() / 2])
}

/// Whether every basecall in `calls` reaches [`MIN_FLANK_QUALITY`]. A read without quality
/// values passes: the trace is then all there is to go on.
fn calls_are_confident(qual: Option<&[u8]>, mut calls: RangeInclusive<usize>) -> bool {
    let Some(qual) = qual else { return true };
    calls.all(|i| qual.get(i).is_some_and(|&q| q >= MIN_FLANK_QUALITY))
}

/// Widens the calls `first..=last` around a gap of `base` to the calls flanking the whole run of
/// `base` they lie in. Inside such a run every placement of the gap is the same alignment, and
/// the aligner's choice says nothing about where the trace went wrong.
fn run_flanks(bases: &[u8], mut first: usize, mut last: usize, base: u8) -> (usize, usize) {
    let in_run = |i: usize| bases.get(i).is_some_and(|b| b.eq_ignore_ascii_case(&base));
    while first > 0 && in_run(first) {
        first -= 1;
    }
    while last + 1 < bases.len() && in_run(last) {
        last += 1;
    }
    (first, last)
}

/// Whether the trace supports a single-base deletion of `base` (as the read's own strand would show
/// it) between the calls `left` and `left + 1` of the read. Next to calls of the same base the
/// whole run is judged, since the missing one may be any of them ([`run_flanks`]).
///
/// `false` when two neighbouring peaks stand [`DELETION_MAX_SPACING`] local base periods or more
/// apart, or the run as a whole is that much wider than its calls less one period (a missed base
/// can also spread over the run) — either way the trace has room for a base the caller missed —
/// or when a call of the run or beside it is below [`MIN_FLANK_QUALITY`]. Also `false` when the
/// peaks are out of order, which no real trace is.
pub(crate) fn supports_deletion(
    chrom: &Ab1Channels,
    qual: Option<&[u8]>,
    left: usize,
    base: u8,
) -> bool {
    let (first, last) = run_flanks(&chrom.bases, left, left + 1, base);
    let Some(peaks) = chrom.peak_locs.get(first..=last) else {
        return true;
    };
    if peaks.windows(2).any(|p| p[1] <= p[0]) {
        return false;
    }
    if !calls_are_confident(qual, first..=last) {
        return false;
    }
    let Some(period) = local_period(&chrom.peak_locs, first, last) else {
        return true;
    };
    let limit = DELETION_MAX_SPACING * period;
    // What the run's other spacings, one period each, leave for the one with the gap.
    let expected_elsewhere = (peaks.len() - 2) as f32 * period;
    peaks.windows(2).all(|p| f32::from(p[1] - p[0]) < limit)
        && f32::from(peaks[peaks.len() - 1] - peaks[0]) - expected_elsewhere < limit
}

/// Whether the trace supports the single-base insertion the read carries at call `at`. Next
/// to calls of the same base the whole run is judged, since the extra one may be any of them
/// ([`run_flanks`]).
///
/// `false` when one of those peaks stands less than [`INSERTION_MIN_SPACING`] local base periods
/// from a neighbour — a spike or a shoulder rather than a base of its own — or when a call of the
/// run or beside it is below [`MIN_FLANK_QUALITY`].
pub(crate) fn supports_insertion(chrom: &Ab1Channels, qual: Option<&[u8]>, at: usize) -> bool {
    let Some(&base) = chrom.bases.get(at) else {
        return true;
    };
    let (first, last) = run_flanks(&chrom.bases, at, at, base);
    let Some(peaks) = chrom.peak_locs.get(first..=last) else {
        return true;
    };
    if !calls_are_confident(qual, first..=last) {
        return false;
    }
    let Some(period) = local_period(&chrom.peak_locs, first, last) else {
        return true;
    };
    let floor = INSERTION_MIN_SPACING * period;
    peaks
        .windows(2)
        .all(|p| f32::from(p[0].abs_diff(p[1])) >= floor)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trace of `n` calls with peaks every `period` scans, so the local period is exact.
    /// No two neighbouring calls are the same base.
    fn even_trace(n: usize, period: u16) -> Ab1Channels {
        Ab1Channels {
            channels: [vec![], vec![], vec![], vec![]],
            bases: b"ACGT".iter().copied().cycle().take(n).collect(),
            peak_locs: (0..n as u16).map(|i| 100 + i * period).collect(),
            base_order: *b"ACGT",
            erm41_view_state_opt: None,
            rrs3end_view_state_opt: None,
            rrl_ntm_view_state_opt: None,
            rrs403_view_state_opt: None,
        }
    }

    /// Widens the trace between calls `at` and `at + 1` to `factor` base periods, as a
    /// compression does, by shifting every later peak.
    fn widen(chrom: &mut Ab1Channels, at: usize, period: u16, factor: f32) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a test's own small numbers"
        )]
        let extra = (f32::from(period) * (factor - 1.0)) as u16;
        for loc in &mut chrom.peak_locs[at + 1..] {
            *loc += extra;
        }
    }

    #[test]
    fn even_spacing_supports_a_deletion() {
        let chrom = even_trace(60, 12);
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 30, b'N'));
    }

    #[test]
    fn a_double_wide_gap_is_a_missed_basecall() {
        let mut chrom = even_trace(60, 12);
        widen(&mut chrom, 30, 12, 2.0);
        assert!(!supports_deletion(&chrom, Some(&[40; 60]), 30, b'N'));
    }

    #[test]
    fn a_gap_just_under_the_threshold_still_counts() {
        let mut chrom = even_trace(60, 12);
        widen(&mut chrom, 30, 12, 1.4);
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 30, b'N'));
    }

    #[test]
    fn a_low_quality_flank_supports_nothing() {
        let chrom = even_trace(60, 12);
        let mut qual = vec![40; 60];
        qual[31] = 12;
        assert!(!supports_deletion(&chrom, Some(&qual), 30, b'N'));
        assert!(!supports_insertion(&chrom, Some(&qual), 31));
    }

    #[test]
    fn an_evenly_spaced_peak_supports_an_insertion() {
        let chrom = even_trace(60, 12);
        assert!(supports_insertion(&chrom, Some(&[40; 60]), 30));
    }

    #[test]
    fn a_crammed_peak_does_not_support_an_insertion() {
        let mut chrom = even_trace(60, 12);
        // Call 30 sits 2 scans from call 29 instead of 12: a shoulder, not a base.
        chrom.peak_locs[30] = chrom.peak_locs[29] + 2;
        assert!(!supports_insertion(&chrom, Some(&[40; 60]), 30));
    }

    #[test]
    fn a_trace_without_peaks_checks_nothing() {
        let chrom = even_trace(0, 12);
        assert!(supports_deletion(&chrom, None, 0, b'N'));
        assert!(supports_insertion(&chrom, None, 0));
    }

    #[test]
    fn too_few_peaks_for_a_median_check_nothing() {
        let chrom = even_trace(3, 12);
        assert!(supports_deletion(&chrom, None, 1, b'N'));
    }

    #[test]
    fn the_local_period_follows_a_changing_mobility() {
        // Peaks 12 scans apart early, 20 apart late: the late gap of 20 is one period there,
        // not the 1.67 it would be against the early spacing.
        let mut chrom = even_trace(60, 12);
        for (i, loc) in chrom.peak_locs.iter_mut().enumerate().skip(40) {
            *loc += 8 * (i as u16 - 39);
        }
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 50, b'N'));
    }

    /// Calls 30..=33 are a run of `T` that lost one: whichever spacing is the wide one, and
    /// wherever the aligner put the gap, the trace has room for it.
    #[test]
    fn a_missed_base_is_found_anywhere_in_its_run() {
        for wide in 29..=33 {
            let mut chrom = even_trace(60, 12);
            chrom.bases[30..=33].fill(b'T');
            widen(&mut chrom, wide, 12, 2.0);
            for left in 29..=33 {
                assert!(
                    !supports_deletion(&chrom, Some(&[40; 60]), left, b'T'),
                    "wide after {wide}, gap after {left}"
                );
            }
        }
    }

    #[test]
    fn a_missed_base_spread_over_its_run_is_found() {
        let mut chrom = even_trace(60, 12);
        chrom.bases[30..=33].fill(b'T');
        for at in 30..=33 {
            widen(&mut chrom, at, 12, 1.25);
        }
        assert!(!supports_deletion(&chrom, Some(&[40; 60]), 29, b'T'));
    }

    #[test]
    fn an_evenly_spaced_run_supports_a_deletion() {
        let mut chrom = even_trace(60, 12);
        chrom.bases[30..=33].fill(b'T');
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 29, b'T'));
        // A wide spacing outside the run is not about this gap.
        widen(&mut chrom, 36, 12, 2.0);
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 29, b'T'));
    }

    #[test]
    fn a_crammed_peak_is_found_anywhere_in_its_run() {
        for crammed in 30..=33 {
            let mut chrom = even_trace(60, 12);
            chrom.bases[30..=33].fill(b'T');
            chrom.peak_locs[crammed] = chrom.peak_locs[crammed - 1] + 2;
            assert!(!supports_insertion(&chrom, Some(&[40; 60]), 30));
        }
    }

    #[test]
    fn a_poor_call_beside_an_insertion_supports_nothing() {
        let chrom = even_trace(60, 12);
        for poor in [29, 30, 31] {
            let mut qual = vec![40; 60];
            qual[poor] = 5;
            assert!(!supports_insertion(&chrom, Some(&qual), 30), "call {poor}");
        }
    }

    #[test]
    fn a_run_at_the_end_of_the_read_is_judged_up_to_there() {
        let mut chrom = even_trace(60, 12);
        chrom.bases[57..].fill(b'T');
        chrom.bases[..3].fill(b'T');
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 57, b'T'));
        assert!(supports_insertion(&chrom, Some(&[40; 60]), 59));
        assert!(supports_insertion(&chrom, Some(&[40; 60]), 0));
    }
}
