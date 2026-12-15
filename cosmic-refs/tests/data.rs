//! The committed inputs of `data/` load without errors and agree with the golden outputs of the
//! Python pipeline.

use std::path::Path;

use cosmic_refs::{Fallback, Inputs};

fn inputs() -> Inputs {
    Inputs::load(&Inputs::default_dir()).expect("data/ loads")
}

#[test]
fn data_loads() {
    let inputs = inputs();
    assert_eq!(inputs.primers.len(), 115);
    assert_eq!(inputs.amplicons.len(), 59);
    // 1,800 GTDB r232 representatives, then the two extra genomes.
    assert_eq!(inputs.genomes.len(), 1802);
    assert_eq!(inputs.genomes[1800].accession, "GCF_003609715.1");
    assert_eq!(
        inputs.genomes[1801].species,
        "Mycobacterium abscessus subsp. massiliense"
    );
    assert_eq!(inputs.unavailable.len(), 11);
    assert!(
        inputs
            .amplicons
            .values()
            .any(|a| a.fallback == Fallback::Homology)
    );
    // The ATCC 19977 representative keeps the plain GTDB label.
    assert!(
        inputs
            .genomes
            .iter()
            .any(|g| g.species == "Mycobacterium abscessus")
    );
}

/// Amplicon order of `amplicons.tsv` = row order of the golden `coverage.tsv`.
#[test]
fn amplicon_order_matches_golden_coverage() {
    let coverage = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/references/coverage.tsv"),
    )
    .unwrap();
    let golden: Vec<&str> = coverage
        .lines()
        .skip(1)
        .filter_map(|line| line.split('\t').next())
        .collect();
    let inputs = inputs();
    let ours: Vec<&str> = inputs.amplicons.keys().map(String::as_str).collect();
    assert_eq!(ours, golden);
}

/// The genomes of other GTDB families that cosmic-seq's whole-line `grep` took as
/// Mycobacteriaceae, dropped on 2026-12-15 (`update-gtdb` without `--whole-line`).
const DROPPED: [&str; 12] = [
    "GCA_964613585.1",
    "GCF_900188115.1",
    "GCA_964526565.1",
    "GCA_964406375.1",
    "GCA_964399515.1",
    "GCF_005938675.2",
    "GCA_964615535.1",
    "GCA_025965515.1",
    "GCA_903970145.1",
    "GCA_963630875.1",
    "GCA_964196535.1",
    "GCA_050262655.1",
];

/// Every accession of the golden `amplicons.tsv` is one of our genomes, or one of the dropped
/// genomes of other families.
#[test]
fn golden_accessions_are_known_genomes() {
    let table = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/references/amplicons.tsv"),
    )
    .unwrap();
    let mut lines = table.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let column = header.iter().position(|c| *c == "accession").unwrap();
    let inputs = inputs();
    let known: std::collections::HashSet<&str> = inputs
        .genomes
        .iter()
        .map(|g| g.accession.as_str())
        .collect();
    for accession in DROPPED {
        assert!(!known.contains(accession), "{accession} is back");
    }
    for line in lines {
        let accession = line.split('\t').nth(column).unwrap();
        assert!(
            known.contains(accession) || DROPPED.contains(&accession),
            "{accession}"
        );
    }
}
