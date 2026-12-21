//! In-silico PCR (cosmic-seq `insilico.py`): every product of a primer pair on a contig, with the
//! mismatches of both primers.
//!
//! Matching: IUPAC codes of the primer honoured, substitutions only, no gaps, at most
//! [`MAX_MISMATCHES`] per primer. A sequence base other than A/C/G/T (code 4) mismatches every
//! primer base, N included; lower-case bases count as upper case. Python prefilters on the first
//! ten primer positions; that is only an optimisation, and [`find_sites`] finds the same sites
//! with a bit-parallel scan (shift-add, 4-bit counters, primers up to 32 nt; longer ones are
//! scanned position by position).

use crate::iupac::{allowed, revcomp_bytes};

pub const MAX_MISMATCHES: usize = 3;
/// Longest product (bp).
pub const MAX_PRODUCT: usize = 3000;

/// Code of a base that is not A, C, G or T.
const UNKNOWN: u8 = 4;

/// A sequence as codes 0–3 (A, C, G, T) and 4 (anything else).
#[must_use]
pub fn encode(seq: &str) -> Vec<u8> {
    encode_bytes(seq.as_bytes())
}

/// [`encode`] of bytes.
#[must_use]
pub fn encode_bytes(seq: &[u8]) -> Vec<u8> {
    seq.iter()
        .map(|b| match b.to_ascii_uppercase() {
            b'A' => 0,
            b'C' => 1,
            b'G' => 2,
            b'T' => 3,
            _ => UNKNOWN,
        })
        .collect()
}

/// `[position][code]` → `true` if the sequence base `code` mismatches the primer base there.
fn mismatch_table(primer: &str) -> Vec<[bool; 5]> {
    primer
        .chars()
        .map(|code| {
            let mut row = [true; 5];
            for base in allowed(code).unwrap_or_default().chars() {
                if let Some(i) = "ACGT".find(base) {
                    row[i] = false;
                }
            }
            row
        })
        .collect()
}

/// (0-based start, mismatches) of every window of `codes` that matches `primer` (upper-case
/// IUPAC) with at most `max_mismatches`, by start.
#[must_use]
pub fn find_sites(codes: &[u8], primer: &str, max_mismatches: usize) -> Vec<(usize, usize)> {
    let table = mismatch_table(primer);
    if table.is_empty() || codes.len() < table.len() {
        return Vec::new();
    }
    if table.len() <= 32 && max_mismatches < 8 {
        find_sites_parallel(codes, &table, max_mismatches)
    } else {
        find_sites_scan(codes, &table, max_mismatches)
    }
}

/// Position by position, stopping a window at the first mismatch too many.
fn find_sites_scan(codes: &[u8], table: &[[bool; 5]], max: usize) -> Vec<(usize, usize)> {
    let length = table.len();
    let mut sites = Vec::new();
    for start in 0..=codes.len() - length {
        let mut count = 0;
        for (row, &code) in table.iter().zip(&codes[start..start + length]) {
            count += usize::from(row[usize::from(code)]);
            if count > max {
                break;
            }
        }
        if count <= max {
            sites.push((start, count));
        }
    }
    sites
}

/// Shift-add (Baeza-Yates and Gonnet): field `j` (4 bits) of the state holds the mismatches of
/// primer positions `0..=j` against the sequence ending at the current base. A field that reaches 8
/// is cleared and flagged in `over`, which shifts along with the state; `max` must be below 8 and
/// the primer at most 32 nt.
fn find_sites_parallel(codes: &[u8], table: &[[bool; 5]], max: usize) -> Vec<(usize, usize)> {
    let length = table.len();
    let mut masks = [0u128; 5];
    let mut high = 0u128;
    for (j, row) in table.iter().enumerate() {
        for (code, &mismatch) in row.iter().enumerate() {
            if mismatch {
                masks[code] |= 1 << (4 * j);
            }
        }
        high |= 8 << (4 * j);
    }
    let top = 4 * (length - 1);
    let (mut state, mut over) = (0u128, 0u128);
    let mut sites = Vec::new();
    for (i, &code) in codes.iter().enumerate() {
        state = (state << 4) + masks[usize::from(code.min(UNKNOWN))];
        over = (over << 4) | (state & high);
        state &= !high;
        if i + 1 >= length && (over >> top) & 8 == 0 {
            // The field is at most 7 here, so the cast is exact.
            let count = ((state >> top) & 0xF) as usize;
            if count <= max {
                sites.push((i + 1 - length, count));
            }
        }
    }
    sites
}

/// Positions of `site` that the IUPAC `primer` doesn't allow, plus the length difference
/// (cosmic-seq step 05 `mismatches`).
#[must_use]
pub fn mismatches(primer: &str, site: &str) -> usize {
    let differ = primer
        .chars()
        .zip(site.chars())
        .filter(|&(code, base)| !allowed(code).is_some_and(|bases| bases.contains(base)))
        .count();
    differ + primer.chars().count().abs_diff(site.chars().count())
}

/// Binding sites of one primer on one contig, by start on the plus strand.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sites {
    pub length: usize,
    /// The primer as written matches the plus strand: it is extended towards higher positions.
    pub plus: Vec<(usize, usize)>,
    /// Its reverse complement matches the plus strand: it is extended towards lower positions.
    pub minus: Vec<(usize, usize)>,
}

/// [`Sites`] of `primer` on a contig given as [`encode_bytes`] codes.
#[must_use]
pub fn primer_sites(codes: &[u8], primer: &str, max_mismatches: usize) -> Sites {
    Sites {
        length: primer.len(),
        plus: find_sites(codes, primer, max_mismatches),
        minus: find_sites(codes, &crate::iupac::revcomp(primer), max_mismatches),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Strand {
    /// The forward primer binds as written on the plus strand.
    Plus,
    Minus,
}

impl Strand {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plus => "+",
            Self::Minus => "-",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    Pcr,
    /// Found by [`crate::homology`]; the mismatches are then primer edits, gaps included.
    Homology,
}

impl Method {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pcr => "pcr",
            Self::Homology => "homology",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Product {
    pub contig: String,
    /// 0-based start on the plus strand of the contig.
    pub start: usize,
    /// Exclusive.
    pub end: usize,
    pub strand: Strand,
    pub mismatches_forward: usize,
    pub mismatches_reverse: usize,
    /// 5'→3' from the forward primer to the reverse complement of the reverse primer, primers
    /// included (the genome's bases under them), upper case.
    pub sequence: String,
    pub method: Method,
}

impl Product {
    #[must_use]
    pub fn length(&self) -> usize {
        self.end - self.start
    }

    fn mismatches(&self) -> usize {
        self.mismatches_forward + self.mismatches_reverse
    }
}

fn upper(seq: &[u8]) -> Vec<u8> {
    seq.to_ascii_uppercase()
}

/// Every product of a primer pair on one contig: each forward site with its nearest reverse site
/// downstream, if the product is at most `max_product` bp. First the forward primer on the plus
/// strand (reverse primer on the minus strand), then the mirror case.
#[must_use]
pub fn products(
    contig: &str,
    seq: &[u8],
    forward: &Sites,
    reverse: &Sites,
    max_product: usize,
) -> Vec<Product> {
    let mut found = Vec::new();
    // Ends of the reverse primer's sites on the minus strand; ascending, as the sites are.
    let ends: Vec<(usize, usize)> = reverse
        .minus
        .iter()
        .map(|&(start, mm)| (start + reverse.length, mm))
        .collect();
    for &(fstart, fmm) in &forward.plus {
        let i = ends.partition_point(|&(end, _)| end < fstart + forward.length);
        if let Some(&(end, rmm)) = ends.get(i)
            && end - fstart <= max_product
        {
            found.push(Product {
                contig: contig.to_owned(),
                start: fstart,
                end,
                strand: Strand::Plus,
                mismatches_forward: fmm,
                mismatches_reverse: rmm,
                sequence: String::from_utf8_lossy(&upper(&seq[fstart..end])).into_owned(),
                method: Method::Pcr,
            });
        }
    }
    for &(fstart, fmm) in &forward.minus {
        let end = fstart + forward.length;
        // The nearest reverse site on the plus strand that ends at or before the forward site.
        let i = reverse
            .plus
            .partition_point(|&(start, _)| start + reverse.length <= fstart);
        if i == 0 {
            continue;
        }
        let (start, rmm) = reverse.plus[i - 1];
        if end - start <= max_product {
            found.push(Product {
                contig: contig.to_owned(),
                start,
                end,
                strand: Strand::Minus,
                mismatches_forward: fmm,
                mismatches_reverse: rmm,
                sequence: String::from_utf8_lossy(&revcomp_bytes(&upper(&seq[start..end])))
                    .into_owned(),
                method: Method::Pcr,
            });
        }
    }
    found
}

/// Products with the fewest primer mismatches in total. Weaker products of the same pair are
/// other loci (the groEL1 paralog for the hsp65 primers, unrelated genes hit with 3 + 3
/// mismatches); copies of a multi-copy target (rRNA operons) tie and are all kept.
#[must_use]
pub fn best(found: Vec<Product>) -> Vec<Product> {
    let Some(fewest) = found.iter().map(Product::mismatches).min() else {
        return found;
    };
    found
        .into_iter()
        .filter(|p| p.mismatches() == fewest)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iupac_primer_against_n_in_sequence() {
        // N in the primer allows any base, but an N in the sequence mismatches even N.
        assert_eq!(find_sites(&encode("ACGT"), "ANGT", 0), [(0, 0)]);
        assert_eq!(find_sites(&encode("ANGT"), "ANGT", 0), []);
        assert_eq!(find_sites(&encode("ANGT"), "ANGT", 1), [(0, 1)]);
        assert_eq!(find_sites(&encode("acgt"), "ACGT", 0), [(0, 0)]);
    }

    #[test]
    fn finds_every_window() {
        let sites = find_sites(&encode("AAAACAAAA"), "AAAA", 1);
        assert_eq!(sites, [(0, 0), (1, 1), (2, 1), (3, 1), (4, 1), (5, 0)]);
        assert!(find_sites(&encode("AC"), "ACGT", 3).is_empty());
    }

    /// A small deterministic generator (xorshift), so the test needs no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick(&mut self, choices: &[u8]) -> u8 {
            choices[usize::try_from(self.next() % choices.len() as u64).unwrap()]
        }
    }

    #[test]
    fn bit_parallel_equals_scan() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..300 {
            // Low-complexity sequences, so that sites with every mismatch count occur.
            let alphabet: &[u8] = if round % 2 == 0 { b"ACGTN" } else { b"AAAACG" };
            let seq: Vec<u8> = (0..400).map(|_| rng.pick(alphabet)).collect();
            let length = 1 + usize::try_from(rng.next() % 32).unwrap();
            let primer: String = (0..length)
                .map(|_| char::from(rng.pick(b"ACGTACGTACGTRYSWKMBDHVN")))
                .collect();
            let codes = encode_bytes(&seq);
            let table = mismatch_table(&primer);
            for max in 0..=7 {
                assert_eq!(
                    find_sites_parallel(&codes, &table, max),
                    find_sites_scan(&codes, &table, max),
                    "primer {primer}, max {max}"
                );
            }
        }
    }

    #[test]
    fn long_primers_use_the_scan() {
        let primer = "ACGT".repeat(9); // 36 nt
        let seq = format!("TT{primer}TT");
        assert_eq!(find_sites(&encode(&seq), &primer, 0), [(2, 0)]);
    }

    #[test]
    fn mismatches_count_length_difference() {
        assert_eq!(mismatches("ACGT", "ACGT"), 0);
        assert_eq!(mismatches("RCGT", "GCGA"), 1);
        assert_eq!(mismatches("ACGT", "AC"), 2);
        assert_eq!(mismatches("NNNN", "ANNA"), 2);
    }

    fn pcr(seq: &str, forward: &str, reverse: &str, max_product: usize) -> Vec<Product> {
        let codes = encode(seq);
        products(
            "c",
            seq.as_bytes(),
            &primer_sites(&codes, forward, 0),
            &primer_sites(&codes, reverse, 0),
            max_product,
        )
    }

    #[test]
    fn nearest_reverse_site_plus_strand() {
        // F = AAAC, R = GGGT (binds as ACCC on the plus strand). Two reverse sites: the nearer wins.
        let seq = "ttAAACttACCCttACCCtt";
        let found = pcr(seq, "AAAC", "GGGT", 3000);
        assert_eq!(found.len(), 1);
        let p = &found[0];
        assert_eq!((p.start, p.end, p.strand), (2, 12, Strand::Plus));
        assert_eq!(p.sequence, "AAACTTACCC");
    }

    #[test]
    fn nearest_reverse_site_minus_strand() {
        // The mirror image: the forward primer binds the minus strand (GTTT on plus), the
        // reverse primer the plus strand as written (GGGT); the nearest upstream site wins.
        let seq = "ttGGGTccGGGTccGTTTcc";
        let found = pcr(seq, "AAAC", "GGGT", 3000);
        assert_eq!(found.len(), 1);
        let p = &found[0];
        assert_eq!((p.start, p.end, p.strand), (8, 18, Strand::Minus));
        assert_eq!(p.sequence, "AAACGGACCC");
    }

    #[test]
    fn product_length_limit() {
        let seq = format!("AAAC{}ACCC", "T".repeat(92)); // 100 bp product
        assert_eq!(pcr(&seq, "AAAC", "GGGT", 100).len(), 1);
        assert!(pcr(&seq, "AAAC", "GGGT", 99).is_empty());
    }

    fn product(contig: &str, start: usize, f: usize, r: usize) -> Product {
        Product {
            contig: contig.to_owned(),
            start,
            end: start + 10,
            strand: Strand::Plus,
            mismatches_forward: f,
            mismatches_reverse: r,
            sequence: String::new(),
            method: Method::Pcr,
        }
    }

    #[test]
    fn best_keeps_tied_copies() {
        let found = vec![
            product("a", 1, 0, 1),
            product("a", 50, 2, 2),
            product("b", 7, 1, 0),
            product("b", 90, 3, 3),
        ];
        let kept = best(found);
        assert_eq!(
            kept.iter()
                .map(|p| (p.contig.as_str(), p.start))
                .collect::<Vec<_>>(),
            [("a", 1), ("b", 7)]
        );
        assert!(best(Vec::new()).is_empty());
    }
}
