//! Mixed traces: second peaks across a whole read, the sign of a second template (a mixed
//! culture, a contamination) or of a noisy run.
//!
//! The analysis aligns the basecalls, and a basecaller often writes one base for a mixed
//! position, so a read of two organisms is called as the stronger one, with a slightly lower
//! identity and no other sign. The trace still shows the second organism: at the positions where
//! the two differ, another channel peaks under the called base. [`mixed_trace`] counts those
//! positions inside the read's Q20 window ([`trim_to_min_quality`]), leaving out its first
//! [`SKIP_START`] and last [`SKIP_END`] bases, where every read gets noisier, and flags the read
//! from [`MIXED_TRACE_MIN_SITES`] on. A two- or three-base IUPAC basecall counts as such a
//! position too. The flag is a warning: the calls stand.
//!
//! Calibrated on 8,226 reads (docs/SEQUENCING_CONSTANTS.md): 2,290 of 2,429 16S reads of mean
//! quality ≥ 40 have at most two positions with a second peak, 94 (3.9 %) five or more. The 16S
//! reads of one sample, for which the laboratory names *M. tuberculosis* and *M. intracellulare*,
//! have 90 (RMP LC13, mean quality 46.5) and 350 (INH LC12); its LC4 read has none.

use serde::{Deserialize, Serialize};

use crate::localize::{Lang, fl_in};
use crate::rrl::local_peak;
use crate::{Ab1Channels, iupac_bases, trim_to_min_quality};

/// A second peak counts when it reaches this fraction of the stronger of the two signals (the
/// rrl 2058/2059 check's ratio, `RRL_SECONDARY_PEAK_RATIO`).
pub const MIXED_TRACE_PEAK_RATIO: f32 = 0.25;

/// Fewest positions with a second peak for a read to be flagged.
pub const MIXED_TRACE_MIN_SITES: u32 = 5;

/// Bases at the start of the Q20 window left out (irregular peak spacing, dye blobs).
pub const SKIP_START: usize = 20;

/// Bases at the end of the Q20 window left out (signal decay).
pub const SKIP_END: usize = 50;

/// A read whose trace shows a second peak at [`MIXED_TRACE_MIN_SITES`] or more positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixedTrace {
    /// Positions with a second peak (or a mixed basecall).
    pub sites: u32,
    /// Positions examined.
    pub examined: u32,
}

impl MixedTrace {
    /// The warning of the reports and the preview, in `lang`.
    #[must_use]
    pub fn warning_in(self, lang: Lang) -> String {
        fl_in!(
            lang,
            "call-mixed-trace-warning",
            sites = self.sites,
            examined = self.examined
        )
    }
}

/// The [`MixedTrace`] of a read with [`MIXED_TRACE_MIN_SITES`] or more positions with a second
/// peak, else `None` (also when no window reaches Q20). `qual` are the basecaller's quality
/// values (`parse_ab1_quality`); without them the whole read is examined.
#[must_use]
pub fn mixed_trace(chrom: &Ab1Channels, qual: Option<&[u8]>) -> Option<MixedTrace> {
    let (sites, examined) = second_peak_sites(chrom, qual)?;
    (sites >= MIXED_TRACE_MIN_SITES).then_some(MixedTrace { sites, examined })
}

/// `(positions with a second peak, positions examined)`; `None` when no window reaches Q20.
fn second_peak_sites(chrom: &Ab1Channels, qual: Option<&[u8]>) -> Option<(u32, u32)> {
    let n = chrom.bases.len().min(chrom.peak_locs.len());
    let bases = &chrom.bases[..n];
    let (start, end) = match qual {
        Some(qual) => {
            let window = trim_to_min_quality(bases, qual, 20)?;
            let start = window.as_ptr() as usize - bases.as_ptr() as usize;
            (start, start + window.len())
        }
        None => (0, n),
    };
    let (from, to) = (start + SKIP_START, end.saturating_sub(SKIP_END));
    let mut sites = 0u32;
    let mut examined = 0u32;
    for i in from..to {
        examined += 1;
        if has_second_peak(chrom, i) {
            sites += 1;
        }
    }
    Some((sites, examined))
}

/// Whether base `i` is a mixed basecall or has a second peak of at least
/// [`MIXED_TRACE_PEAK_RATIO`]. Only true local maxima count, so a neighbouring peak's shoulder
/// doesn't.
fn has_second_peak(chrom: &Ab1Channels, i: usize) -> bool {
    let called = chrom.bases[i].to_ascii_uppercase();
    match iupac_bases(called).len() {
        1 => {}
        2 | 3 => return true,
        _ => return false,
    }
    let scan = usize::from(chrom.peak_locs[i]);
    let peak = |b: u8| {
        chrom
            .channel_for_base(b)
            .and_then(|c| local_peak(&chrom.channels[c], scan))
    };
    let Some(called_height) = peak(called) else {
        return false;
    };
    let second = b"ACGT"
        .iter()
        .filter(|&&b| b != called)
        .filter_map(|&b| peak(b))
        .max()
        .unwrap_or(0);
    f32::from(second) / f32::from(second.max(called_height).max(1)) >= MIXED_TRACE_PEAK_RATIO
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trace of `bases`, one clean peak per base every 10 scans, plus `extra` peaks
    /// `(base index, base, height)` under the called ones.
    fn trace(bases: &[u8], extra: &[(usize, u8, i16)]) -> Ab1Channels {
        let scans = bases.len() * 10 + 10;
        let mut channels: [Vec<i16>; 4] = std::array::from_fn(|_| vec![0; scans]);
        let channel = |b: u8| b"ACGT".iter().position(|&x| x == b).unwrap();
        let mut put = |b: u8, scan: usize, height: i16| {
            let c = &mut channels[channel(b)];
            c[scan - 1] = height / 2;
            c[scan] = height;
            c[scan + 1] = height / 2;
        };
        for (i, &b) in bases.iter().enumerate() {
            if let Some(b) = b"ACGT".iter().find(|&&x| x == b) {
                put(*b, i * 10 + 5, 1000);
            }
        }
        for &(i, b, height) in extra {
            put(b, i * 10 + 5, height);
        }
        Ab1Channels {
            channels,
            bases: bases.to_vec(),
            peak_locs: (0..bases.len()).map(|i| (i * 10 + 5) as u16).collect(),
            base_order: *b"ACGT",
            erm41_view_state_opt: None,
            rrs3end_view_state_opt: None,
            rrl_ntm_view_state_opt: None,
            rrs403_view_state_opt: None,
        }
    }

    fn read(len: usize) -> Vec<u8> {
        (0..len).map(|i| b"ACGT"[(i * 7 + i / 3) % 4]).collect()
    }

    /// A second peak of `height` under the called base at each of `positions`.
    fn with_second_peaks(bases: &[u8], positions: &[usize], height: i16) -> Ab1Channels {
        let extra: Vec<(usize, u8, i16)> = positions
            .iter()
            .map(|&i| (i, if bases[i] == b'A' { b'G' } else { b'A' }, height))
            .collect();
        trace(bases, &extra)
    }

    #[test]
    fn clean_read_is_not_flagged() {
        let bases = read(300);
        assert_eq!(second_peak_sites(&trace(&bases, &[]), None), Some((0, 230)));
        assert_eq!(mixed_trace(&trace(&bases, &[]), None), None);
    }

    #[test]
    fn second_peaks_from_the_threshold_on_flag_the_read() {
        let bases = read(300);
        let four = [40, 80, 120, 160];
        assert_eq!(
            mixed_trace(&with_second_peaks(&bases, &four, 400), None),
            None
        );
        let five = [40, 80, 120, 160, 200];
        assert_eq!(
            mixed_trace(&with_second_peaks(&bases, &five, 400), None),
            Some(MixedTrace {
                sites: 5,
                examined: 230
            })
        );
        // Below the ratio: background.
        assert_eq!(
            mixed_trace(&with_second_peaks(&bases, &five, 200), None),
            None
        );
    }

    #[test]
    fn read_ends_are_left_out() {
        let bases = read(300);
        // The first 20 and the last 50 bases.
        let ends = [0, 5, 10, 15, 19, 250, 260, 270, 280, 299];
        assert_eq!(
            mixed_trace(&with_second_peaks(&bases, &ends, 800), None),
            None
        );
    }

    #[test]
    fn mixed_basecalls_count_and_n_does_not() {
        let mut bases = read(300);
        for i in [40, 80, 120, 160] {
            bases[i] = b'R';
        }
        bases[200] = b'N';
        assert_eq!(mixed_trace(&trace(&bases, &[]), None), None);
        bases[210] = b'Y';
        assert_eq!(
            mixed_trace(&trace(&bases, &[]), None).map(|m| m.sites),
            Some(5)
        );
    }

    #[test]
    fn only_the_q20_window_is_examined() {
        let bases = read(300);
        let mut qual = vec![40u8; 300];
        // Positions 150.. are below Q20, so the window is 0..150 and 20..100 is examined
        // ([`SKIP_START`], [`SKIP_END`]). The boundary sits exactly on the first bad base
        // because an end run of 5 bases at the bar cannot cross into the tail; the 15-base
        // window mean this replaced put it at 158, eight bases inside the unusable stretch.
        qual[150..].fill(5);
        let late = [120, 130, 140, 160, 200, 220];
        let chrom = with_second_peaks(&bases, &late, 600);
        assert_eq!(second_peak_sites(&chrom, Some(&qual)), Some((0, 80)));
        assert_eq!(mixed_trace(&chrom, Some(&qual)), None);
        assert_eq!(mixed_trace(&chrom, None).map(|m| m.sites), Some(6));
        assert_eq!(second_peak_sites(&chrom, Some(&[5u8; 300])), None);
    }

    #[test]
    fn a_neighbours_shoulder_is_no_second_peak() {
        let bases = read(300);
        // A rising flank under the called base, its maximum outside the search window.
        let mut chrom = trace(&bases, &[]);
        let c = chrom.channel_for_base(b'A').unwrap();
        for i in [40usize, 80, 120, 160, 200] {
            let other = if bases[i] == b'A' { b'G' } else { b'A' };
            let c = chrom.channel_for_base(other).unwrap_or(c);
            let scan = i * 10 + 5;
            for (k, s) in (scan - 3..=scan + 3).enumerate() {
                chrom.channels[c][s] = 300 + 50 * k as i16;
            }
            chrom.channels[c][scan + 4] = 800;
            chrom.channels[c][scan + 5] = 900;
        }
        assert_eq!(mixed_trace(&chrom, None), None);
    }
}
