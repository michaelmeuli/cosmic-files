//! Deserialization of TBProfiler's `*.results.json` output, and the TB→*E. coli* mutation
//! coordinate lookup used to display resistance mutations in the nomenclature most literature
//! references (see [`TB_ECOLI_MAPPING`]).

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Ranks a WHO-catalogue confidence label from strongest resistance evidence (0) to weakest /
/// unknown (5). Shared across modules so every gene's susceptibility call uses the same scale.
pub(crate) fn confidence_rank(conf: &str) -> u8 {
    match conf {
        "Assoc w R" => 0,
        "Assoc w R - Interim" => 1,
        "Uncertain significance" => 2,
        "Not assoc w R - Interim" => 3,
        "Not assoc w R" => 4,
        _ => 5, // unknown / fallback
    }
}

/// The sample ID of a TB-Profiler output file named `<sample>.results.<ext>`, or `None` for
/// any other file. Sample IDs may contain dots: `S1.2.results.json` belongs to `S1.2`.
/// The local and the remote listing both group `.results.*` files with this.
pub fn results_sample_id(file_name: &str) -> Option<&str> {
    file_name.split_once(".results.").map(|(sample, _)| sample)
}

/// Top-level shape of a TBProfiler `*.results.json` report.
#[derive(Debug, Deserialize, Clone)]
pub struct TbProfilerJson {
    pub pipeline: Pipeline,
    /// Drug-resistance variants called by TBProfiler; absent/empty when none were found.
    #[serde(default)]
    pub dr_variants: Vec<DrVariant>,
}

impl std::fmt::Display for TbProfilerJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TbProfilerJson")
            .field("pipeline", &self.pipeline)
            .field("dr_variants", &self.dr_variants)
            .finish()
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct Pipeline {
    pub db_version: DbVersion,
}

/// Identifies which resistance database (and its schema/tool version) produced the report,
/// shown in the UI so results can be traced back to a specific TBProfiler DB build.
#[derive(Debug, Deserialize, Clone)]
pub struct DbVersion {
    pub name: String,
    pub commit: String,
    #[serde(rename = "db-schema-version", default)]
    pub db_schema_version: Option<String>,
    /// The TB-Profiler versions the database is for (e.g. `">=6.6.0,<7.0.0"`); empty in
    /// reports of TB-Profiler before 6.6, which don't write it.
    #[serde(rename = "tb-profiler-version", default)]
    pub tb_profiler_version: String,
}

impl DbVersion {
    /// Whether this report was made with the tbdb commit whose catalogue the AB1 analysis
    /// embeds ([`TBDB_COMMIT`]). Reports carry a short commit, so a prefix in either direction
    /// matches; an empty commit or another database than tbdb doesn't.
    pub fn matches_embedded(&self) -> bool {
        self.name == "tbdb" && commits_match(&self.commit, TBDB_COMMIT)
    }
}

/// The tbdb commit (full SHA) whose `mutations.csv` is vendored as `tbprofiler/mutations.csv`,
/// from `tbprofiler/tbdb.toml`. The cluster's TB-Profiler must run with the same commit.
pub const TBDB_COMMIT: &str = env!("TBDB_COMMIT");

/// The commit date of [`TBDB_COMMIT`] (`YYYY-MM-DD`).
pub const TBDB_DATE: &str = env!("TBDB_DATE");

/// [`TBDB_COMMIT`] shortened to `len` hex digits (at most 40), as git and TB-Profiler show it.
pub fn tbdb_commit_short(len: usize) -> &'static str {
    &TBDB_COMMIT[..len.min(TBDB_COMMIT.len())]
}

/// Whether two git commit ids name the same commit: one is a prefix of the other (case
/// ignored), and the shorter has at least 7 digits.
pub fn commits_match(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim().to_ascii_lowercase(), b.trim().to_ascii_lowercase());
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    short.len() >= 7 && long.starts_with(&short)
}

/// A single drug-resistance variant called by TBProfiler for one gene.
#[derive(Debug, Deserialize, Clone)]
pub struct DrVariant {
    pub gene_id: String,
    pub gene_name: String,
    /// HGVS-style mutation description (e.g. `p.Ser450Leu`).
    pub change: String,
    /// Per-drug confidence entries; empty if TBProfiler didn't associate this variant with a
    /// drug.
    #[serde(default)]
    pub drugs: Vec<Drugs>,
}

impl DrVariant {
    /// Strongest (lowest-numbered) [`confidence_rank`] among this variant's drugs, or `5`
    /// (unknown) if it has none.
    pub fn highest_confidence_rank(&self) -> u8 {
        self.drugs
            .iter()
            .map(|d| confidence_rank(d.confidence.as_str()))
            .min() // strongest (lowest number)
            .unwrap_or(5)
    }
    /// Whether the strongest evidence among this variant's drugs falls at or below "Uncertain
    /// significance" — i.e. the variant isn't confidently resistance-conferring. A variant with
    /// no drugs listed is treated as susceptible.
    pub fn is_susceptible(&self) -> bool {
        self.drugs
            .iter()
            .map(|d| confidence_rank(d.confidence.as_str()))
            .min() // strongest (lowest rank)
            .map(|rank| rank >= 2)
            .unwrap_or(true) // if no drugs listed, treat as susceptible
    }
}

/// One drug association for a [`DrVariant`], with its WHO-catalogue confidence label (see
/// [`confidence_rank`]).
#[derive(Debug, Deserialize, Clone)]
pub struct Drugs {
    pub drug: String,
    pub confidence: String,
}

/// One row of `res/tb_ecoli_mapping.csv`.
#[derive(Debug, Deserialize, Clone)]
struct TBMappingRow {
    /// The mutation in *E. coli* numbering, shown instead of the TB one.
    ecoli: String,

    #[serde(rename = "Mutation")]
    mutation: String,
    #[serde(rename = "Gene")]
    gene: String,
}

/// Maps `(gene, TB mutation)` to the equivalent mutation in *E. coli* numbering, parsed once
/// from `res/tb_ecoli_mapping.csv`. Many resistance references (e.g. WHO catalogue, rrs/rrl
/// literature) number positions against the *E. coli* reference rather than the TB genome, so
/// this lets the UI show both.
pub static TB_ECOLI_MAPPING: LazyLock<HashMap<(String, String), String>> = LazyLock::new(|| {
    let mut rdr =
        csv::Reader::from_reader(include_str!("../../res/tb_ecoli_mapping.csv").as_bytes());
    let mut map = HashMap::new();
    for row in rdr.deserialize::<TBMappingRow>() {
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                log::warn!("tb_ecoli_mapping.csv: skipping unreadable row: {e}");
                continue;
            }
        };
        map.insert(
            (row.gene.trim().to_string(), row.mutation.trim().to_string()),
            row.ecoli.trim().to_string(),
        );
    }
    map
});

#[cfg(test)]
mod tests {
    use super::{
        TBDB_COMMIT, TbProfilerJson, commits_match, confidence_rank, results_sample_id,
        tbdb_commit_short,
    };

    /// `tbprofiler/mutations.csv`, the catalogue the gene modules embed.
    const MUTATIONS_CSV: &str = include_str!("../../tbprofiler/mutations.csv");
    /// A TB-Profiler 6.3.0 report (tbdb 72ef6fa; no `tb-profiler-version`).
    const RESULTS_6_3_0: &str = include_str!("testdata/tbprofiler/ERR10610040.6.3.0.results.json");
    /// The same sample run on the cluster with TB-Profiler 6.6.6 (tbdb 0a909094).
    const RESULTS_6_6_6: &str = include_str!("testdata/tbprofiler/ERR10610040.6.6.6.results.json");

    #[derive(serde::Deserialize)]
    struct CatalogueRow {
        #[serde(rename = "Gene")]
        gene: String,
        #[serde(rename = "Mutation")]
        mutation: String,
        drug: String,
        confidence: String,
    }

    fn catalogue() -> Vec<CatalogueRow> {
        csv::Reader::from_reader(MUTATIONS_CSV.as_bytes())
            .deserialize()
            .collect::<Result<_, _>>()
            .expect("tbprofiler/mutations.csv parses")
    }

    #[test]
    fn sample_id_keeps_dots_in_the_sample_name() {
        assert_eq!(results_sample_id("S1.results.json"), Some("S1"));
        assert_eq!(results_sample_id("S1.2.results.csv"), Some("S1.2"));
        assert_eq!(
            results_sample_id("MM-24.007.results.docx"),
            Some("MM-24.007")
        );
        assert_eq!(results_sample_id("S1_R1.fastq.gz"), None);
        assert_eq!(results_sample_id("notes.json"), None);
    }

    #[test]
    fn commits_match_by_prefix_of_at_least_seven_digits() {
        let full = "0a909094bb3e9f48919d38b37028a0fb95dc26ad";
        assert!(commits_match("0a909094", full));
        assert!(commits_match(full, "0A90909"));
        assert!(commits_match(full, full));
        assert!(!commits_match("0a90909", "0a90908"));
        assert!(!commits_match("0a9090", full), "six digits are too short");
        assert!(!commits_match("", full));
        assert!(!commits_match("618cf0f", full));
    }

    #[test]
    fn pinned_commit_is_a_full_sha() {
        assert_eq!(TBDB_COMMIT.len(), 40);
        assert!(TBDB_COMMIT.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(tbdb_commit_short(7), &TBDB_COMMIT[..7]);
        assert_eq!(tbdb_commit_short(99), TBDB_COMMIT);
    }

    /// Every grade in the catalogue must be one `confidence_rank` knows, or a row would be
    /// ranked as unknown (5) and silently lose its resistance call.
    #[test]
    fn every_catalogue_confidence_is_ranked() {
        let mut unknown: Vec<String> = catalogue()
            .into_iter()
            .map(|r| r.confidence)
            .filter(|c| !c.trim().is_empty() && confidence_rank(c.trim()) == 5)
            .collect();
        unknown.sort();
        unknown.dedup();
        assert!(
            unknown.is_empty(),
            "unranked confidence values: {unknown:?}"
        );
    }

    /// `tbprofiler/filtered_mutations.csv` must be the "Assoc w R" rows of `mutations.csv`
    /// (`cargo run --example tbassocwr` writes it).
    #[test]
    fn filtered_mutations_are_the_assoc_w_r_rows() {
        fn rows(text: &str, keep: impl Fn(&csv::StringRecord) -> bool) -> Vec<Vec<String>> {
            csv::Reader::from_reader(text.as_bytes())
                .records()
                .map(|r| r.expect("csv row"))
                .filter(|r| keep(r))
                .map(|r| r.iter().map(str::to_string).collect())
                .collect()
        }
        let want = rows(MUTATIONS_CSV, |r| r.get(5) == Some("Assoc w R"));
        let have = rows(
            include_str!("../../tbprofiler/filtered_mutations.csv"),
            |_| true,
        );
        assert_eq!(
            have, want,
            "tbprofiler/filtered_mutations.csv is stale: run `cargo run --example tbassocwr`"
        );
    }

    #[test]
    fn results_6_3_0_parse_without_tb_profiler_version() {
        let json: TbProfilerJson = serde_json::from_str(RESULTS_6_3_0).expect("6.3.0 parses");
        let db = &json.pipeline.db_version;
        assert_eq!(db.name, "tbdb");
        assert_eq!(db.commit, "72ef6fa");
        assert_eq!(db.tb_profiler_version, "");
        assert!(!db.matches_embedded());
        assert_eq!(json.dr_variants.len(), 6);
    }

    #[test]
    fn results_6_6_6_parse_and_match_the_embedded_catalogue() {
        let json: TbProfilerJson = serde_json::from_str(RESULTS_6_6_6).expect("6.6.6 parses");
        let db = &json.pipeline.db_version;
        assert_eq!(db.name, "tbdb");
        assert_eq!(db.commit, "0a909094");
        assert_eq!(db.db_schema_version.as_deref(), Some("2.0.0"));
        assert_eq!(db.tb_profiler_version, ">=6.6.0,<7.0.0");
        assert!(
            db.matches_embedded(),
            "the cluster's report (tbdb {}) doesn't match tbprofiler/tbdb.toml ({TBDB_COMMIT})",
            db.commit
        );
        let variants: Vec<(&str, &str, u8, bool)> = json
            .dr_variants
            .iter()
            .map(|v| {
                (
                    v.gene_name.as_str(),
                    v.change.as_str(),
                    v.highest_confidence_rank(),
                    v.is_susceptible(),
                )
            })
            .collect();
        assert_eq!(
            variants,
            [
                ("rpoB", "p.Ser450Leu", 0, false),
                ("rpsL", "p.Lys88Arg", 0, false),
                ("inhA", "c.-777C>T", 0, false),
                ("inhA", "p.Ile194Thr", 2, true),
                ("embB", "p.Met306Val", 0, false),
                ("ethR", "p.Ala95Thr", 2, true),
            ]
        );
    }

    /// The grades the cluster's TB-Profiler gave this sample's variants are the grades the
    /// embedded catalogue has for them: the two use the same tbdb.
    #[test]
    fn cluster_grades_equal_the_embedded_catalogue() {
        let json: TbProfilerJson = serde_json::from_str(RESULTS_6_6_6).expect("6.6.6 parses");
        let rows = catalogue();
        let mut checked = 0;
        for v in &json.dr_variants {
            for d in &v.drugs {
                let row = rows
                    .iter()
                    .find(|r| r.gene == v.gene_name && r.mutation == v.change && r.drug == d.drug)
                    .unwrap_or_else(|| {
                        panic!(
                            "{} {} ({}) not in the catalogue",
                            v.gene_name, v.change, d.drug
                        )
                    });
                assert_eq!(
                    row.confidence, d.confidence,
                    "{} {} ({})",
                    v.gene_name, v.change, d.drug
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 8);
    }
}
