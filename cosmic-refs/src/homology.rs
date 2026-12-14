//! Homology fallback of the in-silico PCR (cosmic-seq `homology.py`): the region of a primer pair
//! found by similarity to the H37Rv product.
//!
//! In-silico PCR needs both primers to bind with at most 3 substitutions and no gaps. Genomes
//! outside the primers' scope often miss that (*Corynebacterium durum*: 4 substitutions under
//! Mbak259r, a 2-nt indel under Mbak264r), although the lab PCR amplifies them. For amplicons
//! marked `fallback=homology` (16S species identification only: no paralogs), a genome without
//! a primer product gets the homologous region instead:
//!
//! 1. seeds: exact 16-mers of the H37Rv product (the *template*, primers included) on both
//!    strands of every contig, clustered by diagonal into loci (one per rRNA operon copy);
//! 2. anchors: at each locus each primer, extended by 20 template bases inward, is aligned with
//!    gaps (edit distance, IUPAC codes of the primer honoured) within [`ANCHOR_SLACK`] bases of
//!    its expected place; the primer part may carry at most [`MAX_PRIMER_EDITS`] and the whole
//!    anchor at most [`MAX_ANCHOR_EDITS`] edits per base;
//! 3. the genome bases from the forward to the reverse primer site are the product if their length
//!    is within [`LENGTH_TOLERANCE`] of the template's and their banded alignment to the template
//!    has at least [`MIN_REGION_IDENTITY`].
//!
//! The products carry [`Method::Homology`]; their mismatch counts are the edits (substitutions
//! and gaps) of each primer. Every tie-break of the Python code is kept.

use std::collections::HashSet;
use std::ops::Range;

use memchr::memmem;

use crate::insilico::{Method, Product, Strand};
use crate::iupac::{allowed, revcomp, revcomp_bytes};

pub const SEED_K: usize = 16;
pub const SEED_STEP: usize = 8;
pub const MIN_SEEDS: usize = 3;
/// Diagonals within this many bases are one locus.
pub const CLUSTER_GAP: i64 = 50;
/// Template bases added to a primer on its inner side.
pub const ANCHOR_INNER: usize = 20;
/// Search window around the expected primer site.
pub const ANCHOR_SLACK: i64 = 150;
/// Edits (gaps count) under one primer, per primer base.
pub const MAX_PRIMER_EDITS: f64 = 0.5;
/// Edits per anchor base (random placement in the window gives about 0.4).
pub const MAX_ANCHOR_EDITS: f64 = 0.35;
pub const LENGTH_TOLERANCE: f64 = 0.25;
pub const MIN_REGION_IDENTITY: f64 = 0.7;
/// Half-width of the band of the region alignment.
pub const BAND: usize = 80;

/// Bit set of the bases A, C, G, T (bits 0–3) a code allows; 0 for anything else.
fn allowed_mask(code: u8) -> u8 {
    allowed(char::from(code)).map_or(0, |bases| {
        bases
            .bytes()
            .map(|b| match b {
                b'A' => 1,
                b'C' => 2,
                b'G' => 4,
                _ => 8,
            })
            .fold(0, |mask, bit| mask | bit)
    })
}

fn base_bit(base: u8) -> u8 {
    match base {
        b'A' => 1,
        b'C' => 2,
        b'G' => 4,
        b'T' => 8,
        _ => 16, // in no mask
    }
}

/// Every start of `needle` in `haystack`, overlapping ones included (Python's `find` loop).
fn occurrences(haystack: &[u8], finder: &memmem::Finder<'_>) -> Vec<usize> {
    let mut found = Vec::new();
    let mut from = 0;
    while from <= haystack.len() {
        let Some(pos) = finder.find(&haystack[from..]) else {
            break;
        };
        found.push(from + pos);
        from += pos + 1;
    }
    found
}

/// Diagonals (sequence position of template position 0) where the template is seeded on `seq`.
fn loci(seq: &[u8], template: &[u8]) -> Vec<i64> {
    let mut diagonals: Vec<i64> = Vec::new();
    if template.len() >= SEED_K {
        for t in (0..=template.len() - SEED_K).step_by(SEED_STEP) {
            let kmer = &template[t..t + SEED_K];
            if kmer.iter().all(|b| b"ACGT".contains(b)) {
                let finder = memmem::Finder::new(kmer);
                diagonals.extend(
                    occurrences(seq, &finder)
                        .into_iter()
                        .map(|pos| signed(pos) - signed(t)),
                );
            }
        }
    }
    diagonals.sort_unstable();
    let mut loci = Vec::new();
    let mut cluster: Vec<i64> = Vec::new();
    for diagonal in diagonals {
        if cluster
            .last()
            .is_some_and(|&last| diagonal - last > CLUSTER_GAP)
        {
            if cluster.len() >= MIN_SEEDS {
                loci.push(cluster[cluster.len() / 2]);
            }
            cluster.clear();
        }
        cluster.push(diagonal);
    }
    if cluster.len() >= MIN_SEEDS {
        loci.push(cluster[cluster.len() / 2]);
    }
    loci
}

fn signed(n: usize) -> i64 {
    i64::try_from(n).expect("sequence lengths fit in i64")
}

/// `seq[lo..hi]` with Python's slice clamping (negative or past-the-end bounds, `lo > hi`).
fn slice(seq: &[u8], lo: i64, hi: i64) -> &[u8] {
    let clamp = |i: i64| usize::try_from(i.max(0)).unwrap_or(0).min(seq.len());
    let (lo, hi) = (clamp(lo), clamp(hi));
    if lo >= hi { &[] } else { &seq[lo..hi] }
}

/// Best placement of an anchor in a window: (window start, window end, total edits, edits on the
/// primer rows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub start: usize,
    pub end: usize,
    pub total: usize,
    pub primer_edits: usize,
}

/// Semiglobal edit-distance alignment of `anchor` (IUPAC) inside `window` (free window ends).
///
/// Returns the best placement, ties broken by closeness of the end to `expected` + anchor
/// length (the first such end); `None` if the window is empty.
#[must_use]
pub fn align_anchor(
    anchor: &[u8],
    window: &[u8],
    primer_rows: &Range<usize>,
    expected: i64,
) -> Option<Placement> {
    let (m, n) = (anchor.len(), window.len());
    if n == 0 {
        return None;
    }
    let allowed: Vec<u8> = anchor.iter().map(|&c| allowed_mask(c)).collect();
    let fits = |i: usize, j: usize| allowed[i] & base_bit(window[j]) != 0;
    // dp[i][j]: edits aligning anchor[..i] to a suffix of window[..j]; move 0 diagonal, 1 up
    // (anchor base unmatched), 2 left (window base inserted).
    let mut dp = vec![vec![0usize; n + 1]];
    let mut moves = vec![vec![0u8; n + 1]];
    for i in 1..=m {
        let prev = &dp[i - 1];
        let mut row = vec![0usize; n + 1];
        let mut mv = vec![0u8; n + 1];
        row[0] = i;
        mv[0] = 1;
        for j in 1..=n {
            let mut best = prev[j - 1] + usize::from(!fits(i - 1, j - 1));
            let mut how = 0;
            if prev[j] + 1 < best {
                best = prev[j] + 1;
                how = 1;
            }
            if row[j - 1] + 1 < best {
                best = row[j - 1] + 1;
                how = 2;
            }
            row[j] = best;
            mv[j] = how;
        }
        dp.push(row);
        moves.push(mv);
    }
    let last = &dp[m];
    let target = signed(m) + expected;
    let end = (0..=n).min_by_key(|&j| (last[j], (signed(j) - target).unsigned_abs()))?;
    let (mut i, mut k, mut primer_edits) = (m, end, 0);
    while i > 0 {
        match moves[i][k] {
            0 => {
                if !fits(i - 1, k - 1) && primer_rows.contains(&(i - 1)) {
                    primer_edits += 1;
                }
                i -= 1;
                k -= 1;
            }
            1 => {
                if primer_rows.contains(&(i - 1)) {
                    primer_edits += 1;
                }
                i -= 1;
            }
            _ => {
                // A base inserted inside the primer.
                if primer_rows.contains(&(i - 1)) && primer_rows.contains(&i) {
                    primer_edits += 1;
                }
                k -= 1;
            }
        }
    }
    Some(Placement {
        start: k,
        end,
        total: last[end],
        primer_edits,
    })
}

/// Global edit distance of `a` and `b` within a diagonal band (`len(a) + len(b)` if the band is too
/// narrow).
#[must_use]
pub fn banded_edits(a: &[u8], b: &[u8], band: usize) -> usize {
    let big = a.len() + b.len();
    if a.len().abs_diff(b.len()) > band {
        return big;
    }
    let mut prev = vec![big; b.len() + 1];
    for (j, cell) in prev.iter_mut().enumerate().take(b.len().min(band) + 1) {
        *cell = j;
    }
    for i in 1..=a.len() {
        let mut row = vec![big; b.len() + 1];
        for j in i.saturating_sub(band)..=b.len().min(i + band) {
            if j == 0 {
                row[0] = i;
                continue;
            }
            let diagonal = prev[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            row[j] = diagonal.min(prev[j] + 1).min(row[j - 1] + 1);
        }
        prev = row;
    }
    prev[b.len()]
}

/// Accepts a placement if its primer and anchor edits are within limits.
fn within_limits(found: &Placement, anchor_len: usize, primer_len: usize) -> bool {
    #[allow(clippy::cast_precision_loss)] // anchor and primer lengths are tiny
    let ok = found.primer_edits as f64 <= MAX_PRIMER_EDITS * primer_len as f64
        && found.total as f64 <= MAX_ANCHOR_EDITS * anchor_len as f64;
    ok
}

/// (start, end, forward edits, reverse edits) of the region at one locus of `seq`, or `None`.
#[allow(clippy::cast_precision_loss)] // lengths of a few kb
fn region(
    seq: &[u8],
    diagonal: i64,
    template: &[u8],
    forward: &[u8],
    reverse: &[u8],
) -> Option<(usize, usize, usize, usize)> {
    let (lf, lr) = (forward.len(), reverse.len());
    let inner = ANCHOR_INNER.min(template.len().saturating_sub(lf + lr));
    // Forward anchor: primer + inner template bases, expected at the diagonal.
    let mut f_anchor = forward.to_vec();
    f_anchor.extend_from_slice(slice(template, signed(lf), signed(lf + inner)));
    let f_lo = (diagonal - ANCHOR_SLACK).max(0);
    let f_window = slice(
        seq,
        f_lo,
        f_lo.max(diagonal + signed(f_anchor.len()) + ANCHOR_SLACK),
    );
    let found_f = align_anchor(&f_anchor, f_window, &(0..lf), diagonal - f_lo);
    // Reverse anchor: inner template bases + reverse complement of the primer, ending at
    // diagonal + template length.
    let r_primer = revcomp(&String::from_utf8_lossy(reverse)).into_bytes();
    let t = signed(template.len());
    let mut r_anchor = slice(template, t - signed(lr + inner), t - signed(lr)).to_vec();
    r_anchor.extend_from_slice(&r_primer);
    let r_expected = diagonal + t - signed(r_anchor.len());
    let r_lo = (r_expected - ANCHOR_SLACK).max(0);
    let r_window = slice(
        seq,
        r_lo,
        r_lo.max(r_expected + signed(r_anchor.len()) + ANCHOR_SLACK),
    );
    let found_r = align_anchor(&r_anchor, r_window, &(inner..inner + lr), r_expected - r_lo);
    let (found_f, found_r) = (found_f?, found_r?);
    if !within_limits(&found_f, f_anchor.len(), lf) || !within_limits(&found_r, r_anchor.len(), lr)
    {
        return None;
    }
    let start = f_lo + signed(found_f.start);
    let end = r_lo + signed(found_r.end);
    let length = (end - start) as f64;
    let template_len = template.len() as f64;
    if !((1.0 - LENGTH_TOLERANCE) * template_len <= length
        && length <= (1.0 + LENGTH_TOLERANCE) * template_len)
    {
        return None;
    }
    let product = slice(seq, start, end).to_ascii_uppercase();
    if banded_edits(&product, template, BAND) as f64 > (1.0 - MIN_REGION_IDENTITY) * template_len {
        return None;
    }
    let start = usize::try_from(start).ok()?;
    let end = usize::try_from(end).ok()?;
    Some((start, end, found_f.primer_edits, found_r.primer_edits))
}

/// Regions of a genome (contigs as read, any case) homologous to the H37Rv product `template` of
/// the primer pair (`forward`, `reverse`, upper-case IUPAC): those with the fewest primer edits.
#[must_use]
pub fn homology_products(
    contigs: &[(String, Vec<u8>)],
    template: &str,
    forward: &str,
    reverse: &str,
) -> Vec<Product> {
    let template = template.to_ascii_uppercase().into_bytes();
    let mut found: Vec<Product> = Vec::new();
    let mut seen: HashSet<(String, usize, usize)> = HashSet::new();
    for (contig, raw) in contigs {
        let plus = raw.to_ascii_uppercase();
        let minus = revcomp_bytes(&plus);
        let length = plus.len();
        for (strand, seq) in [(Strand::Plus, &plus), (Strand::Minus, &minus)] {
            for diagonal in loci(seq, &template) {
                let Some((start, end, edits_f, edits_r)) = region(
                    seq,
                    diagonal,
                    &template,
                    forward.as_bytes(),
                    reverse.as_bytes(),
                ) else {
                    continue;
                };
                let (key_start, key_end) = match strand {
                    Strand::Plus => (start, end),
                    Strand::Minus => (length - end, length - start),
                };
                if seen.insert((contig.clone(), key_start, key_end)) {
                    found.push(Product {
                        contig: contig.clone(),
                        start: key_start,
                        end: key_end,
                        strand,
                        mismatches_forward: edits_f,
                        mismatches_reverse: edits_r,
                        sequence: String::from_utf8_lossy(&seq[start..end]).into_owned(),
                        method: Method::Homology,
                    });
                }
            }
        }
    }
    let Some(fewest) = found
        .iter()
        .map(|p| p.mismatches_forward + p.mismatches_reverse)
        .min()
    else {
        return found;
    };
    found
        .into_iter()
        .filter(|p| p.mismatches_forward + p.mismatches_reverse == fewest)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_occurrences() {
        let finder = memmem::Finder::new(b"AA");
        assert_eq!(occurrences(b"AAAA", &finder), [0, 1, 2]);
        assert!(occurrences(b"", &finder).is_empty());
    }

    #[test]
    fn python_slices() {
        let seq = b"ABCDEF";
        assert_eq!(slice(seq, -3, 2), b"AB");
        assert_eq!(slice(seq, 4, 100), b"EF");
        assert_eq!(slice(seq, 5, 2), b"");
        assert_eq!(slice(seq, 10, 12), b"");
    }

    #[test]
    fn banded_distance() {
        assert_eq!(banded_edits(b"ACGT", b"ACGT", 80), 0);
        assert_eq!(banded_edits(b"ACGT", b"AGT", 80), 1);
        assert_eq!(banded_edits(b"kitten", b"sitting", 80), 3);
        // Too narrow a band gives len(a) + len(b).
        assert_eq!(banded_edits(b"AAAAAA", b"A", 2), 7);
        assert_eq!(banded_edits(b"", b"", 80), 0);
    }

    #[test]
    fn anchor_alignment() {
        // Exact anchor in the middle of the window.
        let found = align_anchor(b"ACGTAC", b"TTTTACGTACTTTT", &(0..3), 4).unwrap();
        assert_eq!(
            found,
            Placement {
                start: 4,
                end: 10,
                total: 0,
                primer_edits: 0
            }
        );
        // IUPAC: R matches A or G; one substitution in the primer rows.
        let found = align_anchor(b"RCGTAC", b"TTTTGCCTACTTTT", &(0..3), 4).unwrap();
        assert_eq!(
            found,
            Placement {
                start: 4,
                end: 10,
                total: 1,
                primer_edits: 1
            }
        );
        // A deletion in the window: the anchor base is unmatched (an edit on its row).
        let found = align_anchor(b"ACGTAC", b"TTTTACTACTTTT", &(0..6), 4).unwrap();
        assert_eq!((found.total, found.primer_edits), (1, 1));
        // Ties go to the end closest to expected + anchor length.
        let found = align_anchor(b"ACG", b"ACGTTTTACG", &(0..3), 7).unwrap();
        assert_eq!(found.end, 10);
        assert!(align_anchor(b"ACG", b"", &(0..3), 0).is_none());
    }

    /// A pseudo-random sequence (xorshift), so that seeds are unique.
    fn random(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                b"ACGT"[usize::try_from(x % 4).unwrap()]
            })
            .collect()
    }

    #[test]
    fn finds_a_diverged_copy_on_both_strands() {
        // Template: F + 300 bases + revcomp(R). The genome carries it with substitutions under
        // both primers and in the middle, once on each strand.
        let forward = "ACGTTGCAAGGCTTAACCGG";
        let reverse = "TTGGCCAATCGATCGGTACA";
        let middle = random(300, 7);
        let mut template = forward.as_bytes().to_vec();
        template.extend_from_slice(&middle);
        template.extend_from_slice(revcomp(reverse).as_bytes());
        let mut copy = template.clone();
        copy[2] = b'A'; // 3 edits under F (one per primer base allowed: 0.5 per base)
        copy[5] = b'A';
        copy[9] = b'A';
        copy[100] = if copy[100] == b'C' { b'G' } else { b'C' };
        let left = random(500, 11);
        let right = random(500, 13);
        let contig_plus = [left.clone(), copy.clone(), right.clone()].concat();
        let contig_minus = [left, revcomp_bytes(&copy), right].concat();
        let template = String::from_utf8(template).unwrap();
        for (contig, strand) in [(contig_plus, Strand::Plus), (contig_minus, Strand::Minus)] {
            let found = homology_products(&[("c".to_owned(), contig)], &template, forward, reverse);
            assert_eq!(found.len(), 1, "{strand:?}");
            let p = &found[0];
            assert_eq!((p.start, p.end, p.strand), (500, 500 + copy.len(), strand));
            assert_eq!(p.sequence.as_bytes(), copy.as_slice());
            assert_eq!((p.mismatches_forward, p.mismatches_reverse), (3, 0));
            assert_eq!(p.method, Method::Homology);
        }
    }
}
