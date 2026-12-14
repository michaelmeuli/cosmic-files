//! Canonical species names: the genus as GTDB writes it (cosmic-seq `names.py`).
//!
//! GTDB keeps one genus *Mycobacterium*; NCBI uses the 2018 split genera (Gupta et al.), and NCBI
//! deflines also write `[Mycobacterium] chelonae` for taxa not yet moved. cosmic-files matches
//! species the same way (`MYCOBACTERIUM_SYNONYMS` in its `src/sequencing/mod.rs`, to be replaced
//! by this module in phase 5 of `docs/COSMIC_REFS_PLAN.md`).

/// Genera split from *Mycobacterium* in 2018, treated as *Mycobacterium*.
pub const MYCOBACTERIUM_SYNONYMS: &[&str] = &[
    "Mycobacteroides",
    "Mycolicibacterium",
    "Mycolicibacter",
    "Mycolicibacillus",
];

/// "Mycobacteroides abscessus" / "\[Mycobacterium\] chelonae" → "Mycobacterium abscessus" /
/// "Mycobacterium chelonae". Only the genus changes; the rest (subspecies, strain) is kept as
/// written after the first space.
#[must_use]
pub fn canonical_species(name: &str) -> String {
    let name = name.trim();
    let (genus, rest) = match name.split_once(' ') {
        Some((genus, rest)) => (genus, Some(rest)),
        None => (name, None),
    };
    let genus = genus.trim_matches(['[', ']']);
    let genus = if MYCOBACTERIUM_SYNONYMS.contains(&genus) {
        "Mycobacterium"
    } else {
        genus
    };
    match rest {
        Some(rest) => format!("{genus} {rest}"),
        None => genus.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_split_genera_and_brackets() {
        assert_eq!(
            canonical_species("Mycobacteroides abscessus subsp. massiliense"),
            "Mycobacterium abscessus subsp. massiliense"
        );
        assert_eq!(
            canonical_species(" [Mycobacterium] chelonae "),
            "Mycobacterium chelonae"
        );
        assert_eq!(
            canonical_species("Mycolicibacterium fortuitum"),
            "Mycobacterium fortuitum"
        );
        assert_eq!(
            canonical_species("Nocardia asteroides"),
            "Nocardia asteroides"
        );
        assert_eq!(canonical_species("Mycolicibacter"), "Mycobacterium");
        // Like Python's str.partition(" "): only the first space separates the genus.
        assert_eq!(
            canonical_species("Mycolicibacter  terrae"),
            "Mycobacterium  terrae"
        );
    }
}
