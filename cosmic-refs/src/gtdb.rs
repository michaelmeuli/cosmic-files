//! GTDB release metadata → `data/mycobacteriaceae_representatives.tsv` (subcommand
//! `update-gtdb`; cosmic-seq step 01 did the same with `grep` and `awk`).
//!
//! GTDB publishes per release a table of every bacterial genome,
//! `bac120_metadata_r<N>.tsv.gz` ([`metadata_url`]). The representatives table keeps the rows
//! with `gtdb_representative == t` whose GTDB taxonomy is in [`FAMILY`], in file order:
//! accession without GTDB's `RS_`/`GB_` prefix, genus and species of `gtdb_taxonomy`.
//!
//! cosmic-seq selected the family with `grep -F f__Mycobacteriaceae` on the whole line, so it
//! also took genomes of other GTDB families whose NCBI or Greengenes taxonomy names the family
//! (12 of the 1,812 rows of r232, e.g. *Inquilinus*, an alphaproteobacterium). [`Match::Taxonomy`]
//! looks at `gtdb_taxonomy` only; [`Match::WholeLine`] reproduces cosmic-seq.
//!
//! Reading the table needs no network; downloading it and reading `.gz` files need feature
//! `fetch`.

use std::collections::HashMap;
use std::io::BufRead;

use crate::tables::Genome;
use crate::{Error, Result};

/// The GTDB family whose species representatives are the reference genomes.
pub const FAMILY: &str = "f__Mycobacteriaceae";

/// The release of the committed `data/mycobacteriaceae_representatives.tsv`.
pub const CURRENT_RELEASE: u32 = 232;

/// The metadata columns read.
const ACCESSION: &str = "accession";
const REPRESENTATIVE: &str = "gtdb_representative";
const TAXONOMY: &str = "gtdb_taxonomy";

/// How rows of the family are recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    /// The rank `f__…` of `gtdb_taxonomy` is the family.
    Taxonomy,
    /// The family's name occurs anywhere in the line (cosmic-seq step 01).
    WholeLine,
}

/// `bac120_metadata_r<N>.tsv.gz`.
#[must_use]
pub fn metadata_file_name(release: u32) -> String {
    format!("bac120_metadata_r{release}.tsv.gz")
}

/// Where GTDB serves the metadata of `release` (the URL cosmic-seq step 01 used).
#[must_use]
pub fn metadata_url(release: u32) -> String {
    format!(
        "https://data.gtdb.aau.ecogenomic.org/releases/release{release}/{release}.0/{}",
        metadata_file_name(release)
    )
}

/// The representatives of `family` in a GTDB metadata table (uncompressed), in file order.
/// `origin` names the table in error messages.
///
/// # Errors
///
/// The table can't be read, lacks a column, has a short row, an accession without the `RS_` /
/// `GB_` prefix, a taxonomy without genus or species, or no representative of the family.
pub fn representatives(
    reader: impl BufRead,
    origin: &str,
    family: &str,
    mode: Match,
) -> Result<Vec<Genome>> {
    let io = |source| Error::Io {
        path: origin.into(),
        source,
    };
    let bad = |line: usize, message: String| Error::Curated {
        file: origin.to_owned(),
        line,
        message,
    };
    let mut lines = reader.lines();
    let header = lines
        .next()
        .transpose()
        .map_err(io)?
        .ok_or_else(|| Error::EmptyTable {
            file: origin.to_owned(),
        })?;
    let header = header.trim_start_matches('\u{feff}');
    let columns: HashMap<&str, usize> = header
        .trim_end_matches('\r')
        .split('\t')
        .enumerate()
        .map(|(i, name)| (name, i))
        .collect();
    let column = |name: &str| {
        columns
            .get(name)
            .copied()
            .ok_or_else(|| Error::MissingColumn {
                file: origin.to_owned(),
                column: name.to_owned(),
            })
    };
    let (accession, representative, taxonomy) = (
        column(ACCESSION)?,
        column(REPRESENTATIVE)?,
        column(TAXONOMY)?,
    );
    let needed = accession.max(representative).max(taxonomy) + 1;
    let rank = format!(";{family};");
    let finder = memchr::memmem::Finder::new(family.as_bytes());

    let mut genomes = Vec::new();
    for (index, line) in lines.enumerate() {
        let line = line.map_err(io)?;
        // Most of the ~700,000 rows are of other families: look before splitting.
        if finder.find(line.as_bytes()).is_none() {
            continue;
        }
        let number = index + 2;
        let fields: Vec<&str> = line.trim_end_matches('\r').split('\t').collect();
        if fields.len() < needed {
            return Err(bad(
                number,
                format!("{} fields, need {needed}", fields.len()),
            ));
        }
        let lineage = fields[taxonomy];
        let in_family = match mode {
            Match::Taxonomy => format!(";{lineage};").contains(&rank),
            Match::WholeLine => true,
        };
        if !in_family || fields[representative] != "t" {
            continue;
        }
        let id = fields[accession];
        let bare = id
            .strip_prefix("RS_")
            .or_else(|| id.strip_prefix("GB_"))
            .ok_or_else(|| bad(number, format!("accession {id:?} lacks RS_/GB_")))?;
        let named = |prefix: &str| {
            lineage
                .split(';')
                .find_map(|r| r.strip_prefix(prefix))
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| bad(number, format!("{id}: no {prefix} in {lineage:?}")))
        };
        genomes.push(Genome {
            accession: bare.to_owned(),
            genus: named("g__")?,
            species: named("s__")?,
        });
    }
    if genomes.is_empty() {
        return Err(Error::Curated {
            file: origin.to_owned(),
            line: 1,
            message: format!("no representative of {family}"),
        });
    }
    Ok(genomes)
}

/// The representatives table as written to `data/` (`\n` line ends).
#[must_use]
pub fn render(genomes: &[Genome]) -> String {
    let rows: Vec<Vec<&str>> = genomes
        .iter()
        .map(|g| vec![g.accession.as_str(), g.genus.as_str(), g.species.as_str()])
        .collect();
    crate::tsv::render(&["accession", "genus", "species"], &rows)
}

/// Writes the representatives table to `path` (through `<path>.part`).
///
/// # Errors
///
/// The file can't be written.
pub fn write(path: &std::path::Path, genomes: &[Genome]) -> Result<()> {
    crate::tsv::write_atomic(path, render(genomes))
}

/// How a new representatives table differs from the old one, by accession.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: Vec<Genome>,
    pub removed: Vec<Genome>,
    /// Same accession, other genus or species: (old, new).
    pub renamed: Vec<(Genome, Genome)>,
}

impl Changes {
    #[must_use]
    pub fn between(old: &[Genome], new: &[Genome]) -> Self {
        let before: HashMap<&str, &Genome> =
            old.iter().map(|g| (g.accession.as_str(), g)).collect();
        let after: HashMap<&str, &Genome> = new.iter().map(|g| (g.accession.as_str(), g)).collect();
        let mut changes = Self::default();
        for genome in new {
            match before.get(genome.accession.as_str()) {
                None => changes.added.push(genome.clone()),
                Some(&previous) if previous != genome => {
                    changes.renamed.push((previous.clone(), genome.clone()));
                }
                Some(_) => {}
            }
        }
        changes.removed = old
            .iter()
            .filter(|g| !after.contains_key(g.accession.as_str()))
            .cloned()
            .collect();
        changes
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.renamed.is_empty()
    }
}

/// Opens a metadata table, gunzipping a `.gz` file.
///
/// # Errors
///
/// The file can't be opened.
#[cfg(feature = "fetch")]
pub fn open(path: &std::path::Path) -> Result<Box<dyn BufRead>> {
    let file = std::fs::File::open(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    Ok(if path.extension().is_some_and(|e| e == "gz") {
        Box::new(std::io::BufReader::with_capacity(
            1 << 20,
            flate2::read::MultiGzDecoder::new(std::io::BufReader::new(file)),
        ))
    } else {
        Box::new(std::io::BufReader::with_capacity(1 << 20, file))
    })
}

/// Downloads the metadata of `release` into `dir` unless it is there already; returns its
/// path. The file arrives as `<name>.part` and is renamed when complete, so an interrupted
/// download is not taken for a finished one. No API key or other personal data is sent (the
/// User-Agent is `cosmic-refs/<version>`).
///
/// # Errors
///
/// The directory can't be made, GTDB doesn't answer or has no such release, or the file can't
/// be written.
#[cfg(feature = "fetch")]
pub fn download(
    release: u32,
    dir: &std::path::Path,
    log: &dyn Fn(&str),
) -> Result<std::path::PathBuf> {
    let path = dir.join(metadata_file_name(release));
    if path.is_file() {
        log(&format!("{}: already downloaded", path.display()));
        return Ok(path);
    }
    let io = |path: &std::path::Path| {
        let path = path.to_owned();
        move |source| Error::Io { path, source }
    };
    std::fs::create_dir_all(dir).map_err(io(dir))?;
    let url = metadata_url(release);
    log(&format!("downloading {url}"));
    let http = |message: String| Error::Http {
        url: url.clone(),
        message,
    };
    let response = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(30))
        .timeout_read(std::time::Duration::from_mins(1))
        .user_agent(crate::ncbi::USER_AGENT)
        .build()
        .get(&url)
        .call()
        .map_err(|error| match error {
            ureq::Error::Status(404, _) => http(format!("GTDB has no release {release}")),
            other => http(other.to_string()),
        })?;
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = std::path::PathBuf::from(part);
    let mut file = std::fs::File::create(&part).map_err(io(&part))?;
    let bytes = std::io::copy(&mut response.into_reader(), &mut file)
        .map_err(|error| http(error.to_string()))?;
    file.sync_all().map_err(io(&part))?;
    drop(file);
    std::fs::rename(&part, &path).map_err(io(&path))?;
    #[allow(clippy::cast_precision_loss)] // A size for people.
    log(&format!(
        "{}: {:.0} MB",
        path.display(),
        bytes as f64 / 1_000_000.0
    ));
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "accession\tambiguous_bases\tgtdb_representative\tgtdb_taxonomy\tncbi_taxonomy\n\
        RS_GCF_1.1\t0\tt\td__Bacteria;o__Mycobacteriales;f__Mycobacteriaceae;g__Mycobacterium;s__Mycobacterium tuberculosis\tx\n\
        RS_GCF_2.1\t0\tf\td__Bacteria;o__Mycobacteriales;f__Mycobacteriaceae;g__Mycobacterium;s__Mycobacterium tuberculosis\tx\n\
        GB_GCA_3.1\t0\tt\td__Bacteria;f__Inquilinaceae;g__Inquilinus;s__Inquilinus sp3\td__Bacteria;f__Mycobacteriaceae;g__;s__\n\
        RS_GCF_4.1\t0\tt\td__Bacteria;f__Pseudonocardiaceae;g__Amycolatopsis;s__Amycolatopsis x\tf__Pseudonocardiaceae\n\
        GB_GCA_5.1\t0\tt\td__Bacteria;f__Mycobacteriaceae;g__Corynebacterium;s__Corynebacterium sp5\tx\r\n";

    fn read(mode: Match) -> Vec<Genome> {
        representatives(TABLE.as_bytes(), "m.tsv", FAMILY, mode).unwrap()
    }

    #[test]
    fn keeps_the_representatives_of_the_family() {
        let genomes = read(Match::Taxonomy);
        let accessions: Vec<&str> = genomes.iter().map(|g| g.accession.as_str()).collect();
        assert_eq!(accessions, ["GCF_1.1", "GCA_5.1"]);
        assert_eq!(genomes[0].genus, "Mycobacterium");
        assert_eq!(genomes[0].species, "Mycobacterium tuberculosis");
        assert_eq!(genomes[1].species, "Corynebacterium sp5");
        assert_eq!(
            render(&genomes),
            "accession\tgenus\tspecies\nGCF_1.1\tMycobacterium\tMycobacterium tuberculosis\n\
             GCA_5.1\tCorynebacterium\tCorynebacterium sp5\n"
        );
    }

    #[test]
    fn whole_line_also_takes_other_families_named_elsewhere() {
        let accessions: Vec<String> = read(Match::WholeLine)
            .into_iter()
            .map(|g| g.accession)
            .collect();
        assert_eq!(accessions, ["GCF_1.1", "GCA_3.1", "GCA_5.1"]);
    }

    #[test]
    fn checks_the_table() {
        let missing = "accession\tgtdb_taxonomy\nRS_GCF_1.1\tf__Mycobacteriaceae\n";
        assert!(matches!(
            representatives(missing.as_bytes(), "m", FAMILY, Match::Taxonomy),
            Err(Error::MissingColumn { column, .. }) if column == REPRESENTATIVE
        ));
        let none = "accession\tgtdb_representative\tgtdb_taxonomy\nRS_GCF_1.1\tt\tf__Other\n";
        assert!(representatives(none.as_bytes(), "m", FAMILY, Match::Taxonomy).is_err());
        let prefix = "accession\tgtdb_representative\tgtdb_taxonomy\n\
                      GCF_1.1\tt\td__B;f__Mycobacteriaceae;g__M;s__M x\n";
        assert!(representatives(prefix.as_bytes(), "m", FAMILY, Match::Taxonomy).is_err());
        let short =
            "accession\tgtdb_representative\tgtdb_taxonomy\nRS_GCF_1.1\tt f__Mycobacteriaceae\n";
        assert!(representatives(short.as_bytes(), "m", FAMILY, Match::Taxonomy).is_err());
    }

    #[test]
    fn changes_by_accession() {
        let genome = |accession: &str, species: &str| Genome {
            accession: accession.into(),
            genus: "Mycobacterium".into(),
            species: species.into(),
        };
        let old = [genome("A", "M a"), genome("B", "M b"), genome("C", "M c")];
        let new = [genome("B", "M b"), genome("C", "M c2"), genome("D", "M d")];
        let changes = Changes::between(&old, &new);
        assert_eq!(changes.added, [genome("D", "M d")]);
        assert_eq!(changes.removed, [genome("A", "M a")]);
        assert_eq!(changes.renamed, [(genome("C", "M c"), genome("C", "M c2"))]);
        assert!(Changes::between(&old, &old).is_empty());
    }

    #[test]
    fn url_of_a_release() {
        assert_eq!(
            metadata_url(232),
            "https://data.gtdb.aau.ecogenomic.org/releases/release232/232.0/bac120_metadata_r232.tsv.gz"
        );
    }
}
