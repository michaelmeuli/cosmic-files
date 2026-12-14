//! IUPAC nucleotide codes, reverse complement and primer clean-up (cosmic-seq `insilico.py`).

use crate::{Error, Result};

/// Each IUPAC code with the bases it allows.
pub const IUPAC: [(char, &str); 15] = [
    ('A', "A"),
    ('C', "C"),
    ('G', "G"),
    ('T', "T"),
    ('R', "AG"),
    ('Y', "CT"),
    ('S', "CG"),
    ('W', "AT"),
    ('K', "GT"),
    ('M', "AC"),
    ('B', "CGT"),
    ('D', "AGT"),
    ('H', "ACT"),
    ('V', "ACG"),
    ('N', "ACGT"),
];

/// The bases (`A`, `C`, `G`, `T`) an upper-case IUPAC code allows; `None` for anything else.
#[must_use]
pub fn allowed(code: char) -> Option<&'static str> {
    IUPAC
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, bases)| *bases)
}

/// Complement of an IUPAC code, keeping its case; any other character is returned unchanged.
#[must_use]
pub fn complement(base: char) -> char {
    const FROM: &str = "ACGTRYSWKMBDHVNacgtryswkmbdhvn";
    const TO: &str = "TGCAYRSWMKVHDBNtgcayrswmkvhdbn";
    FROM.chars()
        .zip(TO.chars())
        .find(|(from, _)| *from == base)
        .map_or(base, |(_, to)| to)
}

/// Reverse complement, IUPAC-aware (`R` ↔ `Y`, `K` ↔ `M`, `B` ↔ `V`, `D` ↔ `H`; `S`, `W`, `N`
/// stay), case kept.
#[must_use]
pub fn revcomp(seq: &str) -> String {
    seq.chars().rev().map(complement).collect()
}

/// [`revcomp`] of bytes (genome sequences); bytes that are no IUPAC code are kept.
#[must_use]
pub fn revcomp_bytes(seq: &[u8]) -> Vec<u8> {
    seq.iter()
        .rev()
        .map(|&b| {
            if b.is_ascii() {
                // Every IUPAC code and its complement are ASCII.
                u8::try_from(u32::from(complement(char::from(b)))).unwrap_or(b)
            } else {
                b
            }
        })
        .collect()
}

/// A primer as written in a protocol (spaces, triplets, lower case, `U`) → upper-case IUPAC.
///
/// # Errors
///
/// [`Error::NotAPrimer`] if the result is empty or has a character that is no IUPAC code.
pub fn clean_primer(sequence: &str) -> Result<String> {
    let primer: String = sequence
        .split_whitespace()
        .collect::<String>()
        .to_uppercase()
        .replace('U', "T");
    let mut bad: Vec<char> = primer.chars().filter(|c| allowed(*c).is_none()).collect();
    bad.sort_unstable();
    bad.dedup();
    if bad.is_empty() && !primer.is_empty() {
        Ok(primer)
    } else {
        Err(Error::NotAPrimer {
            sequence: sequence.to_owned(),
            unexpected: bad.into_iter().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revcomp_handles_iupac_and_case() {
        assert_eq!(revcomp("ACGTRYSWKMBDHVN"), "NBDHVKMWSRYACGT");
        assert_eq!(revcomp("acgtn"), "nacgt");
        assert_eq!(revcomp("AC-X"), "X-GT");
        assert_eq!(revcomp(&revcomp("GATTRYKMBDHV")), "GATTRYKMBDHV");
    }

    #[test]
    fn clean_primer_normalises() {
        assert_eq!(clean_primer(" gag ttt\tgau ").unwrap(), "GAGTTTGAT");
        assert_eq!(clean_primer("ACG NRY").unwrap(), "ACGNRY");
    }

    #[test]
    fn clean_primer_refuses_junk() {
        assert!(matches!(
            clean_primer("ACGX-TZ"),
            Err(Error::NotAPrimer { unexpected, .. }) if unexpected == "-XZ"
        ));
        assert!(matches!(clean_primer("  "), Err(Error::NotAPrimer { .. })));
    }

    #[test]
    fn every_code_allows_only_acgt() {
        for (code, bases) in IUPAC {
            assert_eq!(allowed(code), Some(bases));
            assert!(bases.chars().all(|b| "ACGT".contains(b)));
        }
        assert_eq!(allowed('U'), None);
    }
}
