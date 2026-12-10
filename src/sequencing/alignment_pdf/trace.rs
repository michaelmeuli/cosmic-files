//! The chromatogram under the sample row: the stretch of trace belonging to each aligned base.

use super::super::{Ab1Channels, reverse_complement};

/// The trace of one base: samples of the A, C, G and T channels, scaled to 0–1.
pub(crate) type BaseTrace = [Vec<f32>; 4];

/// The bases in channel order of [`BaseTrace`].
pub(crate) const TRACE_BASES: [u8; 4] = [b'A', b'C', b'G', b'T'];

/// One [`BaseTrace`] per base of `read`, which is a stretch of the file's basecalls or of
/// their reverse complement. For the latter the traces are mirrored and the channels
/// complemented, so they read like the sequence shown. `None` if `read` isn't found in the
/// basecalls or the file has no usable trace.
pub(crate) fn base_traces(chrom: &Ab1Channels, read: &[u8]) -> Option<Vec<BaseTrace>> {
    if read.is_empty() || chrom.peak_locs.len() < chrom.bases.len() {
        return None;
    }
    let find = |needle: &[u8]| {
        chrom
            .bases
            .windows(needle.len())
            .position(|w| w.eq_ignore_ascii_case(needle))
    };
    let (start, reverse) = match find(read) {
        Some(start) => (start, false),
        None => (find(&reverse_complement(read))?, true),
    };

    let peak = |i: usize| usize::from(chrom.peak_locs[i]);
    // A base's trace runs from half way to the previous peak to half way to the next.
    let bounds = |i: usize| {
        let here = peak(i);
        let before = if i > 0 {
            (peak(i - 1) + here) / 2
        } else {
            here.saturating_sub(6)
        };
        let after = if i + 1 < chrom.bases.len() {
            (here + peak(i + 1)) / 2
        } else {
            here + 6
        };
        (before, after.max(before))
    };

    // Scaled to the tallest peak call of the stretch, so a dye blob elsewhere doesn't
    // flatten it.
    let height = |i: usize| {
        chrom
            .channels
            .iter()
            .filter_map(|c| c.get(peak(i)))
            .copied()
            .max()
            .unwrap_or(0)
    };
    let mut heights: Vec<i16> = (start..start + read.len()).map(height).collect();
    heights.sort_unstable();
    let scale = f32::from(heights[heights.len() * 95 / 100].max(1));

    let mut traces: Vec<BaseTrace> = (start..start + read.len())
        .map(|i| {
            let (from, to) = bounds(i);
            TRACE_BASES.map(|base| {
                let shown = if reverse {
                    reverse_complement(&[base])[0]
                } else {
                    base
                };
                let Some(channel) = chrom.channel_for_base(shown) else {
                    return Vec::new();
                };
                let values = &chrom.channels[channel];
                let mut part: Vec<f32> = values
                    .get(from..=to.min(values.len().saturating_sub(1)))
                    .unwrap_or_default()
                    .iter()
                    .map(|&v| (f32::from(v) / scale).clamp(0.0, 1.0))
                    .collect();
                if reverse {
                    part.reverse();
                }
                part
            })
        })
        .collect();
    if reverse {
        traces.reverse();
    }
    traces
        .iter()
        .any(|t| t.iter().any(|c| !c.is_empty()))
        .then_some(traces)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chromatogram with one clean peak per base, ten scans apart.
    fn chrom(bases: &[u8]) -> Ab1Channels {
        let scans = bases.len() * 10 + 10;
        let mut channels = [const { Vec::new() }; 4].map(|_: Vec<i16>| vec![0i16; scans]);
        let mut peak_locs = Vec::new();
        for (i, &b) in bases.iter().enumerate() {
            let at = i * 10 + 5;
            peak_locs.push(at as u16);
            let channel = TRACE_BASES.iter().position(|&x| x == b).unwrap();
            channels[channel][at] = 1000;
        }
        Ab1Channels {
            channels,
            bases: bases.to_vec(),
            peak_locs,
            base_order: TRACE_BASES,
            erm41_view_state_opt: None,
            rrs3end_view_state_opt: None,
            rrl_ntm_view_state_opt: None,
            rrs403_view_state_opt: None,
        }
    }

    /// The base whose channel peaks highest in a [`BaseTrace`].
    fn called(trace: &BaseTrace) -> u8 {
        let max = |c: &Vec<f32>| c.iter().copied().fold(0.0, f32::max);
        let best = (0..4)
            .max_by(|&a, &b| max(&trace[a]).total_cmp(&max(&trace[b])))
            .unwrap();
        TRACE_BASES[best]
    }

    #[test]
    fn traces_follow_the_read_on_either_strand() {
        let chrom = chrom(b"ACGTTGCAAGGC");
        let forward = base_traces(&chrom, b"GTTGCA").unwrap();
        assert_eq!(
            forward.iter().map(called).collect::<Vec<_>>(),
            b"GTTGCA".to_vec()
        );
        let reverse = reverse_complement(b"CGTTGCAAG");
        let traces = base_traces(&chrom, &reverse).unwrap();
        assert_eq!(traces.iter().map(called).collect::<Vec<_>>(), reverse);
    }

    #[test]
    fn no_trace_for_a_sequence_that_is_not_in_the_file() {
        assert!(base_traces(&chrom(b"ACGTACGT"), b"GGGGGG").is_none());
    }
}
