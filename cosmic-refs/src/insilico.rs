//! Primer matching (cosmic-seq `insilico.py`): IUPAC codes of the primer honoured, substitutions
//! only, no gaps. A sequence base other than A/C/G/T (code 4) mismatches every primer base, N
//! included; lower-case bases count as upper case.
//!
//! Phase 3 needs only [`find_sites`] (binding sites of the sequencing primers in the bundle);
//! products and the genome-wide search follow in phase 4.

use crate::iupac::allowed;

pub const MAX_MISMATCHES: usize = 3;

/// Code of a base that is not A, C, G or T.
const UNKNOWN: u8 = 4;

/// A sequence as codes 0–3 (A, C, G, T) and 4 (anything else).
#[must_use]
pub fn encode(seq: &str) -> Vec<u8> {
    seq.bytes()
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
                row["ACGT".find(base).expect("IUPAC bases are ACGT")] = false;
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
    let length = table.len();
    if length == 0 || codes.len() < length {
        return Vec::new();
    }
    let mut sites = Vec::new();
    for start in 0..=codes.len() - length {
        let mut count = 0;
        for (row, &code) in table.iter().zip(&codes[start..start + length]) {
            count += usize::from(row[usize::from(code)]);
            if count > max_mismatches {
                break;
            }
        }
        if count <= max_mismatches {
            sites.push((start, count));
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

    #[test]
    fn mismatches_count_length_difference() {
        assert_eq!(mismatches("ACGT", "ACGT"), 0);
        assert_eq!(mismatches("RCGT", "GCGA"), 1);
        assert_eq!(mismatches("ACGT", "AC"), 2);
        assert_eq!(mismatches("NNNN", "ANNA"), 2);
    }
}
