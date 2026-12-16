//! Formats of the bundle cosmic-files embeds (`res/sequences/references/`): written by the
//! generator ([`crate::amplicons`], [`crate::export`]) and read by the app with the same code.
//!
//! - FASTA records: `>ACCESSION|amplicon|n Genus species [length=.. mismatches=f+r copies=..]`,
//!   ` method=homology` before the `]` for homology records ([`record_id`], [`fasta_header`],
//!   [`record_accession`], [`gtdb_epithet`]);
//! - `tables/primers.tsv` ([`PRIMERS_PATH`]): `name`, `sequence`, `direction` (F/R)
//!   ([`primers_tsv`], [`parse_primers_tsv`]); names are compared [compacted](compact_primer_name);
//! - `tables/amplicons.tsv` ([`AMPLICONS_PATH`]): `name`, `forward`, `reverse` of every
//!   primer pair ([`amplicons_tsv`], [`parse_amplicons_tsv`]); `name` is the FASTA's stem and
//!   the `amplicon` of its record ids;
//! - `tables/species_groups.tsv` ([`SPECIES_GROUPS_PATH`]): [`BUNDLE_SPECIES_GROUPS_HEADER`]
//!   ([`species_labels`], [`species_ncbi_names`]).
//!
//! The FASTAs sit at the top of the bundle, the lookup tables in its `tables/` folder.

use std::fmt::Write as _;

use ordermap::OrderMap;

use crate::{Amplicon, Direction, Primer};

/// Path of the species → group table in the bundle.
pub const SPECIES_GROUPS_PATH: &str = "tables/species_groups.tsv";
/// Path of the primer table in the bundle.
pub const PRIMERS_PATH: &str = "tables/primers.tsv";
/// Path of the primer-pair table in the bundle.
pub const AMPLICONS_PATH: &str = "tables/amplicons.tsv";

/// Columns of the bundle's `species_groups.tsv`: the species-groups step's columns without
/// `ncbi_assemblies`.
pub const BUNDLE_SPECIES_GROUPS_HEADER: [&str; 7] = [
    "group",
    "label",
    "species",
    "source",
    "group_taxid",
    "species_taxid",
    "ncbi_name",
];
/// Columns of the bundle's `primers.tsv`.
pub const PRIMERS_HEADER: [&str; 3] = ["name", "sequence", "direction"];
/// Columns of the bundle's `amplicons.tsv`.
pub const AMPLICONS_HEADER: [&str; 3] = ["name", "forward", "reverse"];

/// Record id of a reference amplicon: `ACCESSION|amplicon|n` (`n` counts the distinct sequences
/// of the genome, from 1).
#[must_use]
pub fn record_id(accession: &str, amplicon: &str, n: usize) -> String {
    format!("{accession}|{amplicon}|{n}")
}

/// A FASTA header line of a reference amplicon, without the newline.
#[must_use]
pub fn fasta_header(
    record_id: &str,
    species: &str,
    length: usize,
    mismatches: (usize, usize),
    copies: usize,
    homology: bool,
) -> String {
    let method = if homology { " method=homology" } else { "" };
    format!(
        ">{record_id} {species} [length={length} mismatches={}+{} copies={copies}{method}]",
        mismatches.0, mismatches.1
    )
}

/// The genome accession of a FASTA id: the part before the first `|` of a reference amplicon's
/// [`record_id`]; `None` for an id without `|` (other references, e.g. NCBI accessions).
#[must_use]
pub fn record_accession(id: &str) -> Option<&str> {
    id.split_once('|').map(|(accession, _)| accession)
}

/// A species epithet without GTDB's one-letter disambiguation suffix: `salmonicida_A` →
/// `salmonicida`.
#[must_use]
pub fn gtdb_epithet(epithet: &str) -> &str {
    match epithet.rsplit_once('_') {
        Some((base, suffix))
            if suffix.len() == 1 && suffix.chars().all(|c| c.is_ascii_uppercase()) =>
        {
            base
        }
        _ => epithet,
    }
}

/// A primer name in lower-case ASCII letters and digits only, so `SP2 R mod`, `sp2rmod` and
/// `SP2-R-mod` are the same name.
#[must_use]
pub fn compact_primer_name(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The bundle's `primers.tsv`: every primer of `primers` in its order.
#[must_use]
pub fn primers_tsv(primers: &OrderMap<String, Primer>) -> String {
    let mut out = PRIMERS_HEADER.join("\t");
    out.push('\n');
    for primer in primers.values() {
        let direction = match primer.direction {
            Direction::Forward => "F",
            Direction::Reverse => "R",
        };
        let _ = writeln!(out, "{}\t{}\t{direction}", primer.name, primer.sequence);
    }
    out
}

/// A row of the bundle's `primers.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundlePrimer<'a> {
    pub name: &'a str,
    /// Upper case.
    pub sequence: String,
    /// `None` for another value than F or R.
    pub direction: Option<Direction>,
}

/// Reads the bundle's `primers.tsv` (lenient: the header line is skipped, fields are trimmed,
/// rows without name or sequence are left out).
#[must_use]
pub fn parse_primers_tsv(text: &str) -> Vec<BundlePrimer<'_>> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.trim_end_matches('\r').split('\t');
            let name = fields.next()?.trim();
            let sequence = fields.next()?.trim().to_ascii_uppercase();
            let direction = match fields.next().map(str::trim) {
                Some("F") => Some(Direction::Forward),
                Some("R") => Some(Direction::Reverse),
                _ => None,
            };
            (!name.is_empty() && !sequence.is_empty()).then_some(BundlePrimer {
                name,
                sequence,
                direction,
            })
        })
        .collect()
}

/// The bundle's `amplicons.tsv`: name and primer names of every amplicon of `amplicons`, in
/// its order.
#[must_use]
pub fn amplicons_tsv(amplicons: &OrderMap<String, Amplicon>) -> String {
    let mut out = AMPLICONS_HEADER.join("\t");
    out.push('\n');
    for a in amplicons.values() {
        let _ = writeln!(out, "{}\t{}\t{}", a.name, a.forward, a.reverse);
    }
    out
}

/// A row of the bundle's `amplicons.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleAmplicon<'a> {
    /// Stem of the amplicon's FASTA, e.g. `hsp65_TB11_TB12`.
    pub name: &'a str,
    /// Name of the forward primer, as in `primers.tsv`.
    pub forward: &'a str,
    /// Name of the reverse primer, as in `primers.tsv`.
    pub reverse: &'a str,
}

/// Reads the bundle's `amplicons.tsv` (lenient: the header line is skipped, fields are trimmed,
/// rows with an empty field are left out).
#[must_use]
pub fn parse_amplicons_tsv(text: &str) -> Vec<BundleAmplicon<'_>> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.trim_end_matches('\r').split('\t').map(str::trim);
            let (name, forward, reverse) = (fields.next()?, fields.next()?, fields.next()?);
            (!name.is_empty() && !forward.is_empty() && !reverse.is_empty()).then_some(
                BundleAmplicon {
                    name,
                    forward,
                    reverse,
                },
            )
        })
        .collect()
}

/// (`species`, `label`) of every row of a `species_groups.tsv` with a label, columns found by
/// header name (lenient: short rows are left out; the label is trimmed). Empty if the header has
/// no `label` or `species` column.
#[must_use]
pub fn species_labels(text: &str) -> Vec<(&str, &str)> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
    let column = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(label), Some(species)) = (column("label"), column("species")) else {
        return Vec::new();
    };
    lines
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let label = fields.get(label)?.trim();
            let species = *fields.get(species)?;
            (!label.is_empty()).then_some((species, label))
        })
        .collect()
}

/// (`species`, `ncbi_name`) of every row of a `species_groups.tsv` whose `ncbi_name` is set: the
/// name NCBI now uses for a former species, e.g. ("Mycobacterium chimaera", "Mycobacterium
/// intracellulare subsp. chimaera"). Columns found by header name (lenient like
/// [`species_labels`]). Empty if the header has no `species` or `ncbi_name` column.
#[must_use]
pub fn species_ncbi_names(text: &str) -> Vec<(&str, &str)> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
    let column = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(species), Some(ncbi_name)) = (column("species"), column("ncbi_name")) else {
        return Vec::new();
    };
    lines
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let ncbi_name = fields.get(ncbi_name)?.trim();
            let species = fields.get(species)?.trim();
            (!ncbi_name.is_empty()).then_some((species, ncbi_name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::parse_primers;

    #[test]
    fn reads_ncbi_names() {
        let tsv = "group\tlabel\tspecies\tsource\tgroup_taxid\tspecies_taxid\tncbi_name\n\
                   MAC\tMAC\tMycobacterium chimaera\tncbi\t120793\t222805\tMycobacterium intracellulare subsp. chimaera\n\
                   MAC\tMAC\tMycobacterium colombiense\tncbi\t120793\t339268\t\n\
                   MAC\tMAC\tshort row\n";
        assert_eq!(
            species_ncbi_names(tsv),
            vec![(
                "Mycobacterium chimaera",
                "Mycobacterium intracellulare subsp. chimaera"
            )]
        );
        assert!(species_ncbi_names("species\tlabel\nx\ty\n").is_empty());
    }

    #[test]
    fn header_round_trip() {
        let id = record_id("GCF_040639495.1", "rplC_5_3", 1);
        let header = fasta_header(&id, "Nocardia salmonicida_A", 8, (3, 3), 1, false);
        assert_eq!(
            header,
            ">GCF_040639495.1|rplC_5_3|1 Nocardia salmonicida_A [length=8 mismatches=3+3 copies=1]"
        );
        let first = header[1..].split(' ').next().unwrap();
        assert_eq!(record_accession(first), Some("GCF_040639495.1"));
        assert_eq!(record_accession("NC_022663.1"), None);
        assert!(
            fasta_header(&id, "M x", 8, (0, 1), 2, true).ends_with("copies=2 method=homology]")
        );
    }

    #[test]
    fn gtdb_suffixes() {
        assert_eq!(gtdb_epithet("salmonicida_A"), "salmonicida");
        assert_eq!(gtdb_epithet("salmonicida_AB"), "salmonicida_AB");
        assert_eq!(gtdb_epithet("sp040639495"), "sp040639495");
        assert_eq!(gtdb_epithet("x_a"), "x_a");
    }

    #[test]
    fn compacts_names() {
        assert_eq!(compact_primer_name("SP2 R mod"), "sp2rmod");
        assert_eq!(compact_primer_name("#289"), "289");
        assert_eq!(compact_primer_name("rpoB-2573f"), "rpob2573f");
    }

    #[test]
    fn primers_round_trip() {
        let primers = parse_primers(
            "p",
            "primer\ttarget\tscope\tdirection\tsequence\trole\tprotocol\tsource_file
SP2 R mod\tt\ts\treverse\tACGTN\tr\tp\tf
TB-11\tt\ts\tforward\tACCAACGATGGTGTGTCCAT\tr\tp\tf
",
        )
        .unwrap();
        let text = primers_tsv(&primers);
        let read = parse_primers_tsv(&text);
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].name, "SP2 R mod");
        assert_eq!(read[0].sequence, "ACGTN");
        assert_eq!(read[0].direction, Some(Direction::Reverse));
        assert_eq!(read[1].direction, Some(Direction::Forward));
        let lenient =
            parse_primers_tsv("name\tsequence\tdirection\r\n a \tacg\tX\r\n\tACG\tF\nb\n");
        assert_eq!(
            lenient,
            [BundlePrimer {
                name: "a",
                sequence: "ACG".to_owned(),
                direction: None
            }]
        );
    }

    #[test]
    fn amplicons_round_trip() {
        let primers = parse_primers(
            "p",
            "primer\ttarget\tscope\tdirection\tsequence\trole\tprotocol\tsource_file
TB-11\tt\ts\tforward\tACCAACGATGGTGTGTCCAT\tr\tp\tf
TB-12\tt\ts\treverse\tCTTGTCGAACCGCATACCCT\tr\tp\tf
",
        )
        .unwrap();
        let amplicons = crate::tables::parse_amplicons(
            "a",
            "amplicon\ttarget\tscope\tforward\treverse\tdocumented_bp\tuse\tsequenced_with\tprotocol\tfallback
hsp65_TB11_TB12\thsp65\tNTM\tTB-11\tTB-12\t439\troutine\tTB-11\t1\t
",
            &primers,
        )
        .unwrap();
        let text = amplicons_tsv(&amplicons);
        assert_eq!(
            text,
            "name\tforward\treverse\nhsp65_TB11_TB12\tTB-11\tTB-12\n"
        );
        assert_eq!(
            parse_amplicons_tsv(&text),
            [BundleAmplicon {
                name: "hsp65_TB11_TB12",
                forward: "TB-11",
                reverse: "TB-12"
            }]
        );
        assert!(parse_amplicons_tsv("name\tforward\treverse\nx\t\ty\nshort\n").is_empty());
    }

    #[test]
    fn labels_by_header_name() {
        let text = "group\tlabel\tspecies\nG\tM. x complex\tMycobacterium x\nH\t \tMycobacterium y\nshort\n";
        assert_eq!(species_labels(text), [("Mycobacterium x", "M. x complex")]);
        assert!(species_labels("a\tb\nx\ty\n").is_empty());
    }
}
