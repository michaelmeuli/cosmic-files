//! Where this crate deliberately differs from the cosmic-seq golden run.
//!
//! `tests/golden/` holds the outputs of the last cosmic-seq run, and both the step-04 test
//! ([`crate::species_groups`]) and the export test reproduce them byte for byte — except for the
//! rows listed here. Each is a correction, not a drift, so each is named and counted: an
//! unexpected change to any other row still fails.

/// The *M. tuberculosis* complex members NCBI demoted to `BIOTYPE` nodes
/// ("Mycobacterium tuberculosis variant bovis"). cosmic-seq, and this crate before it read those
/// nodes, left them out of the group, so a hit or a lab name spelled with the former species name
/// was not recognised as a complex member.
pub const MTBC_VARIANTS: [&str; 5] = [
    "Mycobacterium africanum",
    "Mycobacterium bovis",
    "Mycobacterium caprae",
    "Mycobacterium microti",
    "Mycobacterium pinnipedii",
];

/// A curated group NCBI does not have, added because 16S does not separate its members and the
/// laboratory reports the complex (validation against the laboratory's identifications).
pub const GORDONAE_COMPLEX: &str = "Mycobacterium gordonae complex";

/// Species whose curated row overrides the NCBI placement (`override` in the note). NCBI puts
/// *M. vulneris* in subgenus *Mycolicibacterium*, which would label it "M. fortuitum complex",
/// but it was described as a member of the *M. avium* complex (van Ingen et al. 2009, paper
/// `vaningen-2009-vulneris` in cosmic-files `docs/PAPERS.md`).
pub const OVERRIDDEN_SPECIES: [&str; 1] = ["Mycobacterium vulneris"];

/// Species in no NCBI group that a curated `override` row adds to one. NCBI does not place
/// *M. farcinogenes* (taxid 1802) in subgenus *Mycolicibacterium*, so the golden run has no row
/// for it, but it falls in one subclade with *M. senegalense*, *M. houstonense* and
/// *M. fortuitum* (Hamid 2014, paper `hamid-2014-farcy` in cosmic-files `docs/PAPERS.md`), and a
/// 16S tie between it and those two named no complex (ticket lab-comparison/05).
pub const ADDED_SPECIES: [&str; 1] = ["Mycobacterium farcinogenes"];

/// Rows of `species_groups.tsv` that differ from the golden run, in either file: the added
/// members of a group and the moved species. The first three columns (group, label, species) are
/// the same in the step's own output and in the bundle's shorter form, so this reads both.
pub fn divergent_species_row(line: &str) -> bool {
    let fields: Vec<&str> = line.split('\t').collect();
    let (group, species) = (
        fields.first().copied().unwrap_or_default(),
        fields.get(2).copied().unwrap_or_default(),
    );
    group == GORDONAE_COMPLEX
        || MTBC_VARIANTS.contains(&species)
        || OVERRIDDEN_SPECIES.contains(&species)
        || ADDED_SPECIES.contains(&species)
}
