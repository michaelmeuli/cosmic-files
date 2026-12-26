//! Does the chromatogram support a single-base gap the alignment shows?
//!
//! A one-base gap is the shape a dropped or duplicated basecall takes, and it is also the shape
//! of a genuine single-base indel — which in the WHO-catalogue coding genes is a strong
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
//! The check only ever *withholds* the loss-of-function grade; it never adds one, and it leaves
//! an indel the catalogue lists by name alone (that call stands on its own row, as it did before
//! the classes existed). Without a trace — a synthetic read, or an AB1 whose `PLOC` is missing —
//! nothing is checked and the grade stands ([`crate::catalogue_cds::GapTrace::Unchecked`]).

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

/// The local base period around call `at`: the median spacing of the peaks within
/// [`SPACING_WINDOW`] calls on each side, the gap itself left out.
///
/// `None` when there are too few peaks around `at` to form a median.
fn local_period(peak_locs: &[u16], at: usize, skip: &[usize]) -> Option<f32> {
    let lo = at.saturating_sub(SPACING_WINDOW);
    let hi = (at + SPACING_WINDOW + 1).min(peak_locs.len());
    let mut spacings: Vec<f32> = (lo + 1..hi)
        .filter(|i| !skip.contains(i))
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
fn calls_are_confident(qual: Option<&[u8]>, calls: &[usize]) -> bool {
    let Some(qual) = qual else { return true };
    calls
        .iter()
        .all(|&i| qual.get(i).is_some_and(|&q| q >= MIN_FLANK_QUALITY))
}

/// Whether the trace supports a one-base deletion between the calls `left` and `left + 1` of the
/// read.
///
/// `false` when the two peaks stand [`DELETION_MAX_SPACING`] local base periods or more apart —
/// the trace has room for a base the caller missed — or when either call is below
/// [`MIN_FLANK_QUALITY`]. Also `false` when the peaks are out of order, which no real trace is.
pub(crate) fn supports_deletion(chrom: &Ab1Channels, qual: Option<&[u8]>, left: usize) -> bool {
    let locs = &chrom.peak_locs;
    let (Some(&a), Some(&b)) = (locs.get(left), locs.get(left + 1)) else {
        return true;
    };
    if b <= a {
        return false;
    }
    if !calls_are_confident(qual, &[left, left + 1]) {
        return false;
    }
    // The gap's own spacing is what is being judged, so it is left out of the yardstick.
    let Some(period) = local_period(locs, left, &[left + 1]) else {
        return true;
    };
    f32::from(b - a) < DELETION_MAX_SPACING * period
}

/// Whether the trace supports the one-base insertion the read carries at call `at`.
///
/// `false` when that peak stands less than [`INSERTION_MIN_SPACING`] local base periods from a
/// neighbour — a spike or a shoulder rather than a base of its own — or when it or a neighbour
/// is below [`MIN_FLANK_QUALITY`].
pub(crate) fn supports_insertion(chrom: &Ab1Channels, qual: Option<&[u8]>, at: usize) -> bool {
    let locs = &chrom.peak_locs;
    let Some(&here) = locs.get(at) else {
        return true;
    };
    if !calls_are_confident(qual, &[at]) {
        return false;
    }
    let Some(period) = local_period(locs, at, &[at, at + 1]) else {
        return true;
    };
    let floor = INSERTION_MIN_SPACING * period;
    let far_enough =
        |other: Option<&u16>| other.is_none_or(|&o| f32::from(here.abs_diff(o)) >= floor);
    far_enough(at.checked_sub(1).and_then(|i| locs.get(i))) && far_enough(locs.get(at + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trace of `n` calls with peaks every `period` scans, so the local period is exact.
    fn even_trace(n: usize, period: u16) -> Ab1Channels {
        Ab1Channels {
            channels: [vec![], vec![], vec![], vec![]],
            bases: vec![b'A'; n],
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
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 30));
    }

    #[test]
    fn a_double_wide_gap_is_a_missed_basecall() {
        let mut chrom = even_trace(60, 12);
        widen(&mut chrom, 30, 12, 2.0);
        assert!(!supports_deletion(&chrom, Some(&[40; 60]), 30));
    }

    #[test]
    fn a_gap_just_under_the_threshold_still_counts() {
        let mut chrom = even_trace(60, 12);
        widen(&mut chrom, 30, 12, 1.4);
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 30));
    }

    #[test]
    fn a_low_quality_flank_supports_nothing() {
        let chrom = even_trace(60, 12);
        let mut qual = vec![40; 60];
        qual[31] = 12;
        assert!(!supports_deletion(&chrom, Some(&qual), 30));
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
        assert!(supports_deletion(&chrom, None, 0));
        assert!(supports_insertion(&chrom, None, 0));
    }

    #[test]
    fn too_few_peaks_for_a_median_check_nothing() {
        let chrom = even_trace(3, 12);
        assert!(supports_deletion(&chrom, None, 1));
    }

    #[test]
    fn the_local_period_follows_a_changing_mobility() {
        // Peaks 12 scans apart early, 20 apart late: the late gap of 20 is one period there,
        // not the 1.67 it would be against the early spacing.
        let mut chrom = even_trace(60, 12);
        for (i, loc) in chrom.peak_locs.iter_mut().enumerate().skip(40) {
            *loc += 8 * (i as u16 - 39);
        }
        assert!(supports_deletion(&chrom, Some(&[40; 60]), 50));
    }
}
