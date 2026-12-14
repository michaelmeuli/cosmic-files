//! The curated input tables of `cosmic-refs/data/` (cosmic-seq `tables.py` and `genomes.py`):
//! `primers.tsv` (one row per primer), `amplicons.tsv` (one row per primer pair), the GTDB
//! representatives, `extra_genomes.tsv` and `unavailable_accessions.txt`.
//!
//! The validations are those of the Python pipeline, with the same messages.

use std::fmt;
use std::path::{Path, PathBuf};

use ordermap::OrderMap;

use crate::iupac::clean_primer;
use crate::tsv::Table;
use crate::{Error, Result};

pub const PRIMERS_TSV: &str = "primers.tsv";
pub const AMPLICONS_TSV: &str = "amplicons.tsv";
pub const REPRESENTATIVES_TSV: &str = "mycobacteriaceae_representatives.tsv";
pub const EXTRA_GENOMES_TSV: &str = "extra_genomes.tsv";
pub const UNAVAILABLE_ACCESSIONS_TXT: &str = "unavailable_accessions.txt";
/// The curated species-groups table (input of the species-groups step, phase 2).
pub const SPECIES_GROUPS_TSV: &str = "species_groups.tsv";

/// Orientation of a primer in its protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Forward,
    Reverse,
}

impl Direction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Reverse => "reverse",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "forward" => Some(Self::Forward),
            "reverse" => Some(Self::Reverse),
            _ => None,
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `fallback` column of `amplicons.tsv`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Fallback {
    #[default]
    None,
    /// Genomes without a primer product get the region homologous to the product on
    /// *M. tuberculosis* `H37Rv`.
    Homology,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Primer {
    pub name: String,
    pub target: String,
    pub scope: String,
    pub direction: Direction,
    /// Upper-case IUPAC, 5'→3' ([`clean_primer`]).
    pub sequence: String,
    pub role: String,
    pub protocol: String,
    /// Handbook file the primer comes from.
    pub source_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amplicon {
    pub name: String,
    pub target: String,
    pub scope: String,
    /// Name of the forward primer (checked against the primer table).
    pub forward: String,
    /// Name of the reverse primer (checked against the primer table).
    pub reverse: String,
    /// Product length written in the protocol.
    pub documented_bp: Option<u32>,
    pub r#use: String,
    pub sequenced_with: String,
    pub protocol: String,
    pub fallback: Fallback,
}

/// A row of `extra_genomes.tsv`: a genome added to the GTDB representatives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraGenome {
    pub accession: String,
    /// "Genus species ..." as written; used as the species of the genome.
    pub label: String,
    pub reason: String,
}

/// A genome of the in-silico PCR: a representative or an extra genome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genome {
    pub accession: String,
    pub genus: String,
    /// GTDB species as written (not canonicalised); for an extra genome its label, whitespace
    /// collapsed.
    pub species: String,
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Parses `primers.tsv`; `file` names it in error messages.
///
/// # Errors
///
/// A missing column, a bad sequence, a primer listed twice, or a direction other than
/// `forward`/`reverse`.
pub fn parse_primers(file: &str, text: &str) -> Result<OrderMap<String, Primer>> {
    let table = Table::parse(file, text)?;
    table.require(&[
        "primer",
        "target",
        "scope",
        "direction",
        "sequence",
        "role",
        "protocol",
        "source_file",
    ])?;
    let mut primers = OrderMap::new();
    for row in table.rows() {
        let name = row.get("primer").to_owned();
        let sequence = clean_primer(row.get("sequence")).map_err(|error| match error {
            Error::NotAPrimer {
                sequence,
                unexpected,
            } => Error::InvalidPrimerSequence {
                file: file.to_owned(),
                name: name.clone(),
                sequence,
                unexpected,
            },
            other => other,
        })?;
        if primers.contains_key(&name) {
            return Err(Error::DuplicatePrimer {
                file: file.to_owned(),
                name,
            });
        }
        let direction =
            Direction::parse(row.get("direction")).ok_or_else(|| Error::InvalidDirection {
                file: file.to_owned(),
                name: name.clone(),
                direction: row.get("direction").to_owned(),
            })?;
        let primer = Primer {
            name: name.clone(),
            target: row.get("target").to_owned(),
            scope: row.get("scope").to_owned(),
            direction,
            sequence,
            role: row.get("role").to_owned(),
            protocol: row.get("protocol").to_owned(),
            source_file: row.get("source_file").to_owned(),
        };
        primers.insert(name, primer);
    }
    Ok(primers)
}

/// Reads `primers.tsv`. See [`parse_primers`].
///
/// # Errors
///
/// As [`parse_primers`], or the file can't be read.
pub fn load_primers(path: &Path) -> Result<OrderMap<String, Primer>> {
    parse_primers(&file_name(path), &read(path)?)
}

/// Parses `amplicons.tsv` against the primer table; `file` names it in error messages. The
/// `fallback` column is optional.
///
/// # Errors
///
/// A missing column, a non-numeric `documented_bp`, an unknown fallback, an amplicon listed
/// twice, an unknown primer, or a primer used in the other direction than the primer table says.
pub fn parse_amplicons(
    file: &str,
    text: &str,
    primers: &OrderMap<String, Primer>,
) -> Result<OrderMap<String, Amplicon>> {
    let table = Table::parse(file, text)?;
    table.require(&[
        "amplicon",
        "target",
        "scope",
        "forward",
        "reverse",
        "documented_bp",
        "use",
        "sequenced_with",
        "protocol",
    ])?;
    let mut amplicons = OrderMap::new();
    for row in table.rows() {
        let name = row.get("amplicon").to_owned();
        let documented_bp = match row.get("documented_bp") {
            "" => None,
            value => Some(value.trim().parse().map_err(|_| Error::NotANumber {
                file: file.to_owned(),
                line: row.line,
                column: "documented_bp".to_owned(),
                value: value.to_owned(),
            })?),
        };
        let fallback = match row.get("fallback") {
            "" => Fallback::None,
            "homology" => Fallback::Homology,
            other => {
                return Err(Error::InvalidFallback {
                    file: file.to_owned(),
                    name,
                    fallback: other.to_owned(),
                });
            }
        };
        if amplicons.contains_key(&name) {
            return Err(Error::DuplicateAmplicon {
                file: file.to_owned(),
                name,
            });
        }
        let amplicon = Amplicon {
            name: name.clone(),
            target: row.get("target").to_owned(),
            scope: row.get("scope").to_owned(),
            forward: row.get("forward").to_owned(),
            reverse: row.get("reverse").to_owned(),
            documented_bp,
            r#use: row.get("use").to_owned(),
            sequenced_with: row.get("sequenced_with").to_owned(),
            protocol: row.get("protocol").to_owned(),
            fallback,
        };
        for (primer, used_as) in [
            (&amplicon.forward, Direction::Forward),
            (&amplicon.reverse, Direction::Reverse),
        ] {
            let Some(listed) = primers.get(primer) else {
                return Err(Error::UnknownPrimer {
                    file: file.to_owned(),
                    amplicon: name,
                    primer: primer.clone(),
                });
            };
            if listed.direction != used_as {
                return Err(Error::WrongDirection {
                    file: file.to_owned(),
                    amplicon: name,
                    primer: primer.clone(),
                    used_as,
                    listed_as: listed.direction,
                });
            }
        }
        amplicons.insert(name, amplicon);
    }
    Ok(amplicons)
}

/// Reads `amplicons.tsv`. See [`parse_amplicons`].
///
/// # Errors
///
/// As [`parse_amplicons`], or the file can't be read.
pub fn load_amplicons(
    path: &Path,
    primers: &OrderMap<String, Primer>,
) -> Result<OrderMap<String, Amplicon>> {
    parse_amplicons(&file_name(path), &read(path)?, primers)
}

/// Parses `extra_genomes.tsv` (accession, label, reason).
///
/// # Errors
///
/// A missing column, a label with fewer than two words, or an accession listed twice.
pub fn parse_extra_genomes(file: &str, text: &str) -> Result<Vec<ExtraGenome>> {
    let table = Table::parse(file, text)?;
    table.require(&["accession", "label", "reason"])?;
    let mut extra: Vec<ExtraGenome> = Vec::new();
    for row in table.rows() {
        let accession = row.get("accession").to_owned();
        if row.get("label").split_whitespace().count() < 2 {
            return Err(Error::InvalidLabel {
                file: file.to_owned(),
                accession,
            });
        }
        if extra.iter().any(|e| e.accession == accession) {
            return Err(Error::DuplicateExtraGenome {
                file: file.to_owned(),
                accession,
            });
        }
        extra.push(ExtraGenome {
            accession,
            label: row.get("label").to_owned(),
            reason: row.get("reason").to_owned(),
        });
    }
    Ok(extra)
}

/// Reads `extra_genomes.tsv`; empty if the file doesn't exist. See [`parse_extra_genomes`].
///
/// # Errors
///
/// As [`parse_extra_genomes`], or the file exists but can't be read.
pub fn load_extra_genomes(path: &Path) -> Result<Vec<ExtraGenome>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    parse_extra_genomes(&file_name(path), &read(path)?)
}

/// Parses the GTDB representatives (accession, genus, species), in file order.
///
/// # Errors
///
/// A missing column.
pub fn parse_representatives(file: &str, text: &str) -> Result<Vec<Genome>> {
    let table = Table::parse(file, text)?;
    table.require(&["accession", "genus", "species"])?;
    Ok(table
        .rows()
        .map(|row| Genome {
            accession: row.get("accession").to_owned(),
            genus: row.get("genus").to_owned(),
            species: row.get("species").to_owned(),
        })
        .collect())
}

/// The genome list of the in-silico PCR: the representatives, then the extra genomes (species =
/// label with whitespace collapsed, genus = its first word). `extra_file` names the extra table
/// in error messages.
///
/// # Errors
///
/// [`Error::ExtraIsRepresentative`] if an extra genome is already a representative.
pub fn combine_genomes(
    representatives: Vec<Genome>,
    extra: &[ExtraGenome],
    extra_file: &str,
) -> Result<Vec<Genome>> {
    let mut genomes = representatives;
    let known: std::collections::HashSet<String> =
        genomes.iter().map(|g| g.accession.clone()).collect();
    for row in extra {
        if known.contains(&row.accession) {
            return Err(Error::ExtraIsRepresentative {
                file: extra_file.to_owned(),
                accession: row.accession.clone(),
            });
        }
        let label = row.label.split_whitespace().collect::<Vec<_>>().join(" ");
        genomes.push(Genome {
            accession: row.accession.clone(),
            genus: label.split(' ').next().unwrap_or_default().to_owned(),
            species: label,
        });
    }
    Ok(genomes)
}

/// Reads the representatives and, if given, the extra genomes (cosmic-seq `load_genomes`).
///
/// # Errors
///
/// A file can't be read or fails its checks ([`parse_representatives`],
/// [`parse_extra_genomes`], [`combine_genomes`]).
pub fn load_genomes(representatives: &Path, extra: Option<&Path>) -> Result<Vec<Genome>> {
    let genomes = parse_representatives(&file_name(representatives), &read(representatives)?)?;
    match extra {
        Some(extra) => combine_genomes(genomes, &load_extra_genomes(extra)?, &file_name(extra)),
        None => Ok(genomes),
    }
}

/// Parses `unavailable_accessions.txt`: one accession per line, blank lines ignored.
#[must_use]
pub fn parse_unavailable(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Reads `unavailable_accessions.txt`; empty if the file doesn't exist.
///
/// # Errors
///
/// The file exists but can't be read.
pub fn load_unavailable(path: &Path) -> Result<Vec<String>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    Ok(parse_unavailable(&read(path)?))
}

/// All inputs of `cosmic-refs/data/` but the curated species groups (read by the species-groups
/// step).
#[derive(Clone, Debug)]
pub struct Inputs {
    pub dir: PathBuf,
    pub primers: OrderMap<String, Primer>,
    pub amplicons: OrderMap<String, Amplicon>,
    /// Representatives, then extra genomes.
    pub genomes: Vec<Genome>,
    pub unavailable: Vec<String>,
}

impl Inputs {
    /// Reads and checks every table of `dir` (normally `cosmic-refs/data`).
    ///
    /// # Errors
    ///
    /// The first table that can't be read or fails its checks.
    pub fn load(dir: &Path) -> Result<Self> {
        let primers = load_primers(&dir.join(PRIMERS_TSV))?;
        let amplicons = load_amplicons(&dir.join(AMPLICONS_TSV), &primers)?;
        let genomes = load_genomes(
            &dir.join(REPRESENTATIVES_TSV),
            Some(&dir.join(EXTRA_GENOMES_TSV)),
        )?;
        let unavailable = load_unavailable(&dir.join(UNAVAILABLE_ACCESSIONS_TXT))?;
        Ok(Self {
            dir: dir.to_owned(),
            primers,
            amplicons,
            genomes,
            unavailable,
        })
    }

    /// The data directory of this crate's source tree.
    #[must_use]
    pub fn default_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("data")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMER_HEADER: &str =
        "primer\ttarget\tscope\tdirection\tsequence\trole\tprotocol\tsource_file\n";
    const AMPLICON_HEADER: &str = "amplicon\ttarget\tscope\tforward\treverse\tdocumented_bp\tuse\tsequenced_with\tprotocol\tfallback\n";

    fn primer_row(name: &str, direction: &str, sequence: &str) -> String {
        format!("{name}\tt\ts\t{direction}\t{sequence}\tamplification\t1\tf.docx\n")
    }

    fn primers() -> OrderMap<String, Primer> {
        let text = format!(
            "{PRIMER_HEADER}{}{}",
            primer_row("F1", "forward", "acg tu"),
            primer_row("R1", "reverse", "GGNRY")
        );
        parse_primers("primers.tsv", &text).unwrap()
    }

    fn amplicon_row(name: &str, forward: &str, reverse: &str, bp: &str, fallback: &str) -> String {
        format!("{name}\tt\ts\t{forward}\t{reverse}\t{bp}\tu\tF1\tp\t{fallback}\n")
    }

    #[test]
    fn primers_are_cleaned_and_ordered() {
        let primers = primers();
        assert_eq!(primers.keys().collect::<Vec<_>>(), ["F1", "R1"]);
        assert_eq!(primers["F1"].sequence, "ACGTT");
        assert_eq!(primers["R1"].direction, Direction::Reverse);
    }

    #[test]
    fn duplicate_primer() {
        let text = format!(
            "{PRIMER_HEADER}{}{}",
            primer_row("F1", "forward", "ACGT"),
            primer_row("F1", "forward", "ACGT")
        );
        let error = parse_primers("primers.tsv", &text).unwrap_err();
        assert!(matches!(&error, Error::DuplicatePrimer { name, .. } if name == "F1"));
        assert_eq!(error.to_string(), "primers.tsv: primer \"F1\" listed twice");
    }

    #[test]
    fn bad_primer_direction_and_sequence() {
        let text = format!("{PRIMER_HEADER}{}", primer_row("F1", "fwd", "ACGT"));
        assert!(matches!(
            parse_primers("primers.tsv", &text),
            Err(Error::InvalidDirection { direction, .. }) if direction == "fwd"
        ));
        let text = format!("{PRIMER_HEADER}{}", primer_row("F1", "forward", "AC-GT"));
        assert!(matches!(
            parse_primers("primers.tsv", &text),
            Err(Error::InvalidPrimerSequence { name, unexpected, .. }) if name == "F1" && unexpected == "-"
        ));
    }

    #[test]
    fn amplicons_parse() {
        let text = format!(
            "{AMPLICON_HEADER}{}{}",
            amplicon_row("A", "F1", "R1", "", "homology"),
            amplicon_row("B", "F1", "R1", "441", "")
        );
        let amplicons = parse_amplicons("amplicons.tsv", &text, &primers()).unwrap();
        assert_eq!(amplicons["A"].fallback, Fallback::Homology);
        assert_eq!(amplicons["A"].documented_bp, None);
        assert_eq!(amplicons["B"].documented_bp, Some(441));
        assert_eq!(amplicons["B"].fallback, Fallback::None);
    }

    #[test]
    fn fallback_column_is_optional() {
        let header = AMPLICON_HEADER.replace("\tfallback", "");
        let text = format!("{header}A\tt\ts\tF1\tR1\t\tu\tF1\tp\n");
        let amplicons = parse_amplicons("amplicons.tsv", &text, &primers()).unwrap();
        assert_eq!(amplicons["A"].fallback, Fallback::None);
    }

    #[test]
    fn bad_fallback() {
        let text = format!(
            "{AMPLICON_HEADER}{}",
            amplicon_row("A", "F1", "R1", "", "blast")
        );
        assert!(matches!(
            parse_amplicons("amplicons.tsv", &text, &primers()),
            Err(Error::InvalidFallback { fallback, .. }) if fallback == "blast"
        ));
    }

    #[test]
    fn bad_documented_bp() {
        let text = format!(
            "{AMPLICON_HEADER}{}",
            amplicon_row("A", "F1", "R1", "ca. 400", "")
        );
        assert!(matches!(
            parse_amplicons("amplicons.tsv", &text, &primers()),
            Err(Error::NotANumber { line: 2, .. })
        ));
    }

    #[test]
    fn duplicate_amplicon() {
        let row = amplicon_row("A", "F1", "R1", "", "");
        let text = format!("{AMPLICON_HEADER}{row}{row}");
        assert!(matches!(
            parse_amplicons("amplicons.tsv", &text, &primers()),
            Err(Error::DuplicateAmplicon { name, .. }) if name == "A"
        ));
    }

    #[test]
    fn unknown_primer() {
        let text = format!("{AMPLICON_HEADER}{}", amplicon_row("A", "F1", "R9", "", ""));
        assert!(matches!(
            parse_amplicons("amplicons.tsv", &text, &primers()),
            Err(Error::UnknownPrimer { primer, .. }) if primer == "R9"
        ));
    }

    #[test]
    fn wrong_direction() {
        let text = format!("{AMPLICON_HEADER}{}", amplicon_row("A", "R1", "F1", "", ""));
        let error = parse_amplicons("amplicons.tsv", &text, &primers()).unwrap_err();
        assert!(matches!(
            &error,
            Error::WrongDirection { primer, used_as: Direction::Forward, listed_as: Direction::Reverse, .. }
                if primer == "R1"
        ));
        assert_eq!(
            error.to_string(),
            "amplicons.tsv: amplicon \"A\" uses \"R1\" as forward primer, primers.tsv says reverse"
        );
    }

    #[test]
    fn extra_genomes_checks() {
        let header = "accession\tlabel\treason\n";
        let ok = parse_extra_genomes(
            "extra_genomes.tsv",
            &format!("{header}GCF_1\tMycobacterium  abscessus subsp. bolletii\tr\n"),
        )
        .unwrap();
        assert_eq!(ok.len(), 1);
        assert!(matches!(
            parse_extra_genomes(
                "extra_genomes.tsv",
                &format!("{header}GCF_1\tMycobacterium\tr\n")
            ),
            Err(Error::InvalidLabel { .. })
        ));
        assert!(matches!(
            parse_extra_genomes(
                "extra_genomes.tsv",
                &format!("{header}GCF_1\tM. a\tr\nGCF_1\tM. b\tr\n")
            ),
            Err(Error::DuplicateExtraGenome { .. })
        ));

        let reps = parse_representatives(
            "reps.tsv",
            "accession\tgenus\tspecies\nGCF_0\tMycobacterium\tMycobacterium abscessus\n",
        )
        .unwrap();
        let genomes = combine_genomes(reps.clone(), &ok, "extra_genomes.tsv").unwrap();
        assert_eq!(
            genomes[1],
            Genome {
                accession: "GCF_1".into(),
                genus: "Mycobacterium".into(),
                species: "Mycobacterium abscessus subsp. bolletii".into(),
            }
        );
        let clash = ExtraGenome {
            accession: "GCF_0".into(),
            label: "Mycobacterium x".into(),
            reason: String::new(),
        };
        let error = combine_genomes(reps, &[clash], "extra_genomes.tsv").unwrap_err();
        assert_eq!(
            error.to_string(),
            "GCF_0 of extra_genomes.tsv is already a representative"
        );
    }

    #[test]
    fn unavailable_skips_blank_lines() {
        assert_eq!(
            parse_unavailable("GCA_1\r\n\n GCA_2 \n"),
            ["GCA_1", "GCA_2"]
        );
    }

    #[test]
    fn missing_optional_files_are_empty() {
        let missing = Path::new("does/not/exist.tsv");
        assert!(load_extra_genomes(missing).unwrap().is_empty());
        assert!(load_unavailable(missing).unwrap().is_empty());
        assert!(matches!(load_primers(missing), Err(Error::Io { .. })));
    }
}
