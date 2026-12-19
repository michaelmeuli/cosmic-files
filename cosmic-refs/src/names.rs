//! Canonical species names: the genus as GTDB writes it (cosmic-seq `names.py`).
//!
//! GTDB keeps one genus *Mycobacterium*; NCBI uses the 2018 split genera (Gupta et al. 2018,
//! paper `gupta-2018-mycobacterium-genera` in cosmic-files `docs/PAPERS.md`), and NCBI
//! deflines also write `[Mycobacterium] chelonae` for taxa not yet moved. The generator
//! ([`canonical_species`], species-groups step) and cosmic-files ([`canonical_binomial`], its
//! species-group lookup and species calls) share [`MYCOBACTERIUM_SYNONYMS`] and
//! [`canonical_genus`].

/// Genera split from *Mycobacterium* in 2018 (Gupta et al. 2018, paper
/// `gupta-2018-mycobacterium-genera`), treated as *Mycobacterium*.
pub const MYCOBACTERIUM_SYNONYMS: &[&str] = &[
    "Mycobacteroides",
    "Mycolicibacterium",
    "Mycolicibacter",
    "Mycolicibacillus",
];

/// The genus as GTDB writes it: [`MYCOBACTERIUM_SYNONYMS`] become *Mycobacterium*, others stay.
/// Brackets must already be removed.
#[must_use]
pub fn canonical_genus(genus: &str) -> &str {
    if MYCOBACTERIUM_SYNONYMS.contains(&genus) {
        "Mycobacterium"
    } else {
        genus
    }
}

/// "Genus epithet" of a species name or hit description with the genus as GTDB writes it:
/// NCBI's brackets for misplaced taxa are dropped and [`MYCOBACTERIUM_SYNONYMS`] become
/// *Mycobacterium*, e.g. "\[Mycobacterium\] chelonae subsp. bovistauri" →
/// "Mycobacterium chelonae", "Mycobacteroides abscessus subsp. massiliense" →
/// "Mycobacterium abscessus". `None` with fewer than two words.
#[must_use]
pub fn canonical_binomial(description: &str) -> Option<String> {
    let mut words = description.split_whitespace();
    let genus = words.next()?.trim_start_matches('[').trim_end_matches(']');
    let epithet = words.next()?;
    Some(format!("{} {epithet}", canonical_genus(genus)))
}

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
    let genus = canonical_genus(genus.trim_matches(['[', ']']));
    match rest {
        Some(rest) => format!("{genus} {rest}"),
        None => genus.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binomials() {
        assert_eq!(
            canonical_binomial("[Mycobacterium] chelonae subsp. bovistauri").as_deref(),
            Some("Mycobacterium chelonae")
        );
        assert_eq!(
            canonical_binomial("Mycobacteroides  abscessus subsp. massiliense").as_deref(),
            Some("Mycobacterium abscessus")
        );
        assert_eq!(
            canonical_binomial("Nocardia asteroides").as_deref(),
            Some("Nocardia asteroides")
        );
        assert_eq!(canonical_binomial("Mycobacterium"), None);
        assert_eq!(canonical_binomial(""), None);
    }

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
