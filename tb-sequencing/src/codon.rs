//! The genetic code, and reading a codon out of an alignment.
//!
//! Gene-agnostic machinery, shared by every module that translates bases to amino acids:
//! [`catalogue_cds`](crate::catalogue_cds) and through it the eleven WHO-catalogue coding genes,
//! and [`rpob`](crate::rpob), which has a calling engine of its own. It lived in
//! [`pnca`](crate::pnca) while pncA was the only gene called this way; nothing here is about
//! pncA, and keeping it there made the shared engine depend on one of its own callers.
//!
//! What a read shows at a codon is not always one amino acid: a mixed basecall (an IUPAC code
//! such as `M` = A/C) can encode several, and an `N` encodes none. [`translate_read_codon`]
//! states all of them, so a caller can see a mixture for what it is instead of losing it to a
//! single letter.

use super::iupac_bases;
use std::collections::BTreeSet;

/// Standard 3-letter amino acid codes used by the WHO catalogue `p.` notation.
pub(super) const AA3: [&str; 20] = [
    "Ala", "Arg", "Asn", "Asp", "Cys", "Gln", "Glu", "Gly", "His", "Ile", "Leu", "Lys", "Met",
    "Phe", "Pro", "Ser", "Thr", "Trp", "Tyr", "Val",
];

/// The amino acid of a codon the read leaves unresolved
/// ([`CdsCallKind::Codon::query_aa`](crate::catalogue_cds::CdsCallKind::Codon::query_aa)).
pub(super) const UNRESOLVED_AA: &str = "?";

/// Translate a single codon to its 3-letter amino acid code (`"*"` for a stop codon).
/// Returns `None` for incomplete codons or non-ACGT bytes.
pub(super) fn translate_codon(codon: &[u8]) -> Option<&'static str> {
    let c = [
        codon.first()?.to_ascii_uppercase(),
        codon.get(1)?.to_ascii_uppercase(),
        codon.get(2)?.to_ascii_uppercase(),
    ];
    Some(match &c {
        b"TTT" | b"TTC" => "Phe",
        b"TTA" | b"TTG" | b"CTT" | b"CTC" | b"CTA" | b"CTG" => "Leu",
        b"ATT" | b"ATC" | b"ATA" => "Ile",
        b"ATG" => "Met",
        b"GTT" | b"GTC" | b"GTA" | b"GTG" => "Val",
        b"TCT" | b"TCC" | b"TCA" | b"TCG" | b"AGT" | b"AGC" => "Ser",
        b"CCT" | b"CCC" | b"CCA" | b"CCG" => "Pro",
        b"ACT" | b"ACC" | b"ACA" | b"ACG" => "Thr",
        b"GCT" | b"GCC" | b"GCA" | b"GCG" => "Ala",
        b"TAT" | b"TAC" => "Tyr",
        b"TAA" | b"TAG" | b"TGA" => "*",
        b"CAT" | b"CAC" => "His",
        b"CAA" | b"CAG" => "Gln",
        b"AAT" | b"AAC" => "Asn",
        b"AAA" | b"AAG" => "Lys",
        b"GAT" | b"GAC" => "Asp",
        b"GAA" | b"GAG" => "Glu",
        b"TGT" | b"TGC" => "Cys",
        b"TGG" => "Trp",
        b"CGT" | b"CGC" | b"CGA" | b"CGG" | b"AGA" | b"AGG" => "Arg",
        b"GGT" | b"GGC" | b"GGA" | b"GGG" => "Gly",
        _ => return None,
    })
}

/// The amino acid of a read's codon. A codon with a mixed basecall (IUPAC code such as `M` =
/// A/C) gives every amino acid it can encode, sorted and joined by `/` (e.g. `"His/Pro"`), or
/// just one if they all agree; a codon with an `N` or other unresolvable base gives
/// [`UNRESOLVED_AA`].
pub(super) fn translate_read_codon(codon: &[u8]) -> String {
    if let Some(aa) = translate_codon(codon) {
        return aa.to_string();
    }
    let options: Vec<&[u8]> = codon.iter().map(|&b| iupac_bases(b)).collect();
    if options.len() != 3 || options.iter().any(|o| o.is_empty()) {
        return UNRESOLVED_AA.to_string();
    }
    let mut aas = BTreeSet::new();
    for &a in options[0] {
        for &b in options[1] {
            for &c in options[2] {
                aas.extend(translate_codon(&[a, b, c]));
            }
        }
    }
    if aas.is_empty() {
        return UNRESOLVED_AA.to_string();
    }
    aas.into_iter().collect::<Vec<_>>().join("/")
}

/// Collect 3 consecutive non-deleted query bases at reference positions `ref_pos..ref_pos+3`.
/// Returns `None` if the position is outside the aligned region or any of the 3 ref positions
/// has a deletion in the query (indels are called separately).
pub(super) fn codon_at_ref_pos(
    gapped_query: &[u8],
    gapped_ref: &[u8],
    ref_start: usize,
    ref_pos: usize,
) -> Option<[u8; 3]> {
    if ref_pos < ref_start {
        return None;
    }
    let mut current = ref_start;
    let mut codon = [0u8; 3];
    let mut idx = 0usize;
    let mut collecting = false;
    for (&q, &r) in gapped_query.iter().zip(gapped_ref.iter()) {
        if r != b'-' {
            if current == ref_pos {
                collecting = true;
            }
            if collecting {
                if q == b'-' {
                    return None;
                }
                codon[idx] = q.to_ascii_uppercase();
                idx += 1;
                if idx == 3 {
                    return Some(codon);
                }
            }
            current += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_translate_codon() {
        assert_eq!(translate_codon(b"ATG"), Some("Met"));
        assert_eq!(translate_codon(b"atg"), Some("Met")); // case-insensitive
        assert_eq!(translate_codon(b"TGA"), Some("*"));
        assert_eq!(translate_codon(b"GCC"), Some("Ala"));
        assert_eq!(translate_codon(b"NNN"), None);
        assert_eq!(translate_codon(b"AT"), None); // incomplete
    }

    #[test]
    fn mixed_codons_translate_to_every_amino_acid() {
        assert_eq!(translate_read_codon(b"CAC"), "His");
        assert_eq!(translate_read_codon(b"CMC"), "His/Pro");
        assert_eq!(translate_read_codon(b"CAY"), "His");
        assert_eq!(translate_read_codon(b"CAN"), UNRESOLVED_AA);
    }
}
