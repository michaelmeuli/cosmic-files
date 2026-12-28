//! A multiple alignment anchored on one coordinate reference: every other sequence is aligned
//! to it pairwise ([`align_to_ref`](crate::align_to_ref)) and the pairs are merged, keeping insertions as extra
//! columns.

use std::collections::BTreeMap;

use super::super::{GappedAlignment, Scoring, align_scored, reverse_complement};

/// A column a row doesn't reach (before its start or after its end).
pub(crate) const UNCOVERED: u8 = b' ';

/// One sequence laid onto the coordinate reference.
#[derive(Debug, Clone)]
pub(crate) struct Placed {
    /// First reference index covered.
    pub start: usize,
    /// One past the last reference index covered.
    pub end: usize,
    /// Base (or `-`) at each covered reference index, from `start`.
    bases: Vec<u8>,
    /// Bases inserted before a reference index.
    insertions: BTreeMap<usize, Vec<u8>>,
    /// Matches over the aligned reference span, percent.
    pub identity: f32,
}

impl Placed {
    /// From a pairwise alignment against the coordinate reference.
    pub fn from_alignment(ga: &GappedAlignment) -> Self {
        let mut bases = Vec::new();
        let mut insertions: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut pos = ga.ref_start;
        for (&q, &r) in ga.gapped_query.iter().zip(&ga.gapped_ref) {
            if r == b'-' {
                insertions
                    .entry(pos)
                    .or_default()
                    .push(q.to_ascii_uppercase());
            } else {
                bases.push(q.to_ascii_uppercase());
                pos += 1;
            }
        }
        // The read's overhang past either end of the coordinate reference. `Matrix::build` cannot
        // draw an insertion at its window's first reference position, nor anything at all past the
        // last, so these bases would be in `sequence()` and not in the row — and the PDF maps the
        // n-th non-gap base of the row to the n-th trace of `sequence()`, so a leading overhang
        // would shift every chromatogram under the alignment. Dropping them costs nothing else:
        // insertion columns are in neither `matches` nor `ref_span`, so `identity` is untouched.
        // `trim_alignment_ends` peeled them until `ANALYSIS_VERSION` 95; drawing is all that ever
        // needed it.
        insertions.remove(&ga.ref_start);
        insertions.remove(&pos);

        Self {
            start: ga.ref_start,
            end: pos,
            bases,
            insertions,
            identity: ga.identity,
        }
    }

    /// Aligns `seq`, in whichever orientation matches better, to `reference`. `None` if nothing
    /// aligns.
    pub fn align(seq: &[u8], reference: &[u8], scoring: Scoring) -> Option<Self> {
        let fwd = align_scored(seq, reference, scoring);
        let rev = align_scored(&reverse_complement(seq), reference, scoring);
        // By score, not identity: a long deletion lowers the identity of the right strand.
        let best = if score(&rev, scoring) > score(&fwd, scoring) {
            rev
        } else {
            fwd
        };
        let placed = Self::from_alignment(&best);
        (placed.end > placed.start).then_some(placed)
    }

    /// The sequence as aligned (insertions included, gaps left out).
    pub fn sequence(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for pos in self.start..=self.end {
            if let Some(ins) = self.insertions.get(&pos) {
                out.extend(ins);
            }
            if pos < self.end {
                let b = self.bases[pos - self.start];
                if b != b'-' {
                    out.push(b);
                }
            }
        }
        out
    }

    /// Base at a reference index, or [`UNCOVERED`].
    fn at(&self, pos: usize) -> u8 {
        if (self.start..self.end).contains(&pos) {
            self.bases[pos - self.start]
        } else {
            UNCOVERED
        }
    }
}

/// The alignment's score under `scoring`.
fn score(ga: &GappedAlignment, scoring: Scoring) -> i32 {
    let mut total = 0;
    // 1: in a gap of the query, 2: of the reference.
    let mut gap = 0;
    for (&q, &r) in ga.gapped_query.iter().zip(&ga.gapped_ref) {
        let now = if q == b'-' {
            1
        } else if r == b'-' {
            2
        } else {
            0
        };
        total += match now {
            0 => scoring.pair(q, r),
            _ if now == gap => scoring.gap_extend,
            _ => scoring.gap_open + scoring.gap_extend,
        };
        gap = now;
    }
    total
}

/// The merged alignment over a window of the coordinate reference.
#[derive(Debug, Clone)]
pub(crate) struct Matrix {
    /// Reference index of each column; `None` for an insertion column.
    pub ref_pos: Vec<Option<usize>>,
    /// The coordinate reference, `-` in insertion columns.
    pub reference: Vec<u8>,
    /// One row per placed sequence, in the order given to [`Matrix::build`].
    pub rows: Vec<Vec<u8>>,
}

impl Matrix {
    /// Merges `placed` over the reference window `lo..hi`.
    pub fn build(reference: &[u8], lo: usize, hi: usize, placed: &[&Placed]) -> Self {
        let mut m = Self {
            ref_pos: Vec::new(),
            reference: Vec::new(),
            rows: vec![Vec::new(); placed.len()],
        };
        for (pos, &base) in reference.iter().enumerate().take(hi).skip(lo) {
            if pos > lo {
                let inserted = placed
                    .iter()
                    .filter_map(|p| p.insertions.get(&pos).map(Vec::len))
                    .max()
                    .unwrap_or(0);
                for k in 0..inserted {
                    m.ref_pos.push(None);
                    m.reference.push(b'-');
                    for (row, p) in m.rows.iter_mut().zip(placed) {
                        let own = p.insertions.get(&pos).and_then(|i| i.get(k)).copied();
                        // A row spanning the insertion point has a gap there.
                        let spans = p.start < pos && pos < p.end;
                        row.push(own.unwrap_or(if spans { b'-' } else { UNCOVERED }));
                    }
                }
            }
            m.ref_pos.push(Some(pos));
            m.reference.push(base.to_ascii_uppercase());
            for (row, p) in m.rows.iter_mut().zip(placed) {
                row.push(p.at(pos));
            }
        }
        m
    }

    /// Number of columns.
    pub fn len(&self) -> usize {
        self.ref_pos.len()
    }

    /// Column of a reference index, or `None` if it is outside the window.
    pub fn column_of(&self, pos: usize) -> Option<usize> {
        self.ref_pos.iter().position(|&p| p == Some(pos))
    }
}

/// `(differences, compared columns)` of two rows. Columns either row doesn't reach, and columns
/// that are a gap in both, are not compared; a gap against a base is a difference.
pub(crate) fn differences(a: &[u8], b: &[u8]) -> (usize, usize) {
    a.iter()
        .zip(b)
        .filter(|&(&x, &y)| x != UNCOVERED && y != UNCOVERED && !(x == b'-' && y == b'-'))
        .fold((0, 0), |(d, n), (x, y)| (d + usize::from(x != y), n + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reference without repeats that would make gap placement ambiguous.
    const REF: &[u8] = b"ATGCGGGCGTTGATCATCGTCGACGTGCAGAACGACTTCTGCGAGGGTGGCTCGCTGGCGGTAACCGGTGGC";

    fn text(row: &[u8]) -> &str {
        std::str::from_utf8(row).unwrap()
    }

    /// Every base of `Placed::sequence()` must appear in the drawn row, because the PDF maps the
    /// *n*-th non-gap base of the row to the *n*-th trace of the read (`draw::draw_blocks`,
    /// `trace::base_traces`, which makes one trace per base of `Model::read` =
    /// `Placed::sequence()`). `Matrix::build` cannot draw an insertion at its window's first
    /// reference position (`if pos > lo`), so a read overhanging the reference's 5' end must not
    /// carry one: otherwise every chromatogram under the alignment is shifted by the overhang,
    /// and the peak drawn beneath a flagged resistance site belongs to a different base.
    #[test]
    fn a_read_overhanging_the_reference_start_does_not_shift_the_traces() {
        let read = [b"GGGG".to_vec(), REF[..40].to_vec()].concat();
        let placed = Placed::align(&read, REF, Scoring::STANDARD).expect("aligns");
        let m = Matrix::build(REF, placed.start, placed.end, &[&placed]);
        let drawn = m.rows[0]
            .iter()
            .filter(|&&b| b != UNCOVERED && b != b'-')
            .count();
        assert_eq!(
            drawn,
            placed.sequence().len(),
            "row holds {drawn} bases, the read {}: the traces would be shifted by the difference",
            placed.sequence().len()
        );
    }

    #[test]
    fn merges_insertion_and_deletion_into_columns() {
        let mut with_insertion = REF.to_vec();
        with_insertion.splice(30..30, *b"TTT");
        let mut with_deletion = REF.to_vec();
        with_deletion.drain(45..48);
        let a = Placed::align(&with_insertion, REF, Scoring::STANDARD).unwrap();
        let b = Placed::align(&with_deletion, REF, Scoring::STANDARD).unwrap();
        let m = Matrix::build(REF, 0, REF.len(), &[&a, &b]);

        assert_eq!(m.len(), REF.len() + 3);
        assert_eq!(m.ref_pos.iter().filter(|p| p.is_none()).count(), 3);
        assert_eq!(text(&m.reference).replace('-', "").as_bytes(), REF);
        assert_eq!(
            text(&m.rows[0]).replace('-', "").as_bytes(),
            with_insertion.as_slice()
        );
        assert_eq!(
            text(&m.rows[1]).replace('-', "").as_bytes(),
            with_deletion.as_slice()
        );
        assert_eq!(differences(&m.reference, &m.rows[0]).0, 3);
        assert_eq!(differences(&m.reference, &m.rows[1]).0, 3);
    }

    #[test]
    fn partial_read_leaves_the_rest_uncovered_and_either_strand_works() {
        let read = reverse_complement(&REF[10..60]);
        let p = Placed::align(&read, REF, Scoring::STANDARD).unwrap();
        assert_eq!((p.start, p.end), (10, 60));
        assert_eq!(p.sequence(), &REF[10..60]);
        let m = Matrix::build(REF, 0, REF.len(), &[&p]);
        assert_eq!(m.rows[0][9], UNCOVERED);
        assert_eq!(m.rows[0][10], REF[10]);
        assert_eq!(m.column_of(10), Some(10));
        assert_eq!(differences(&m.reference, &m.rows[0]), (0, 50));
    }

    #[test]
    fn long_deletion_scoring_aligns_across_a_missing_stretch() {
        // Pseudo-random, so the read fits in one place only.
        let mut state = 7u32;
        let reference: Vec<u8> = (0..220)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                b"ACGT"[(state >> 16) as usize % 4]
            })
            .collect();
        // Lacks most of the middle, with only 20 bases after the deletion.
        let read = [&reference[..60], &reference[reference.len() - 20..]].concat();
        let p = Placed::align(&read, &reference, Scoring::LONG_DELETIONS).unwrap();
        assert_eq!((p.start, p.end), (0, reference.len()));
        assert_eq!(p.sequence(), read);
    }

    #[test]
    fn a_gap_against_a_base_counts_as_a_difference() {
        // The lab's erm(41) comparison: 284 differences over 522 columns are 45.59 %.
        let reference = vec![b'A'; 522];
        let mut other = vec![b'A'; 522];
        other[..284].fill(b'-');
        let (d, n) = differences(&reference, &other);
        assert_eq!((d, n), (284, 522));
        assert!((100.0 * (n - d) as f32 / n as f32 - 45.59).abs() < 0.01);
    }
}
