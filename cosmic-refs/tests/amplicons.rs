//! In-silico PCR of selected genomes, downloaded from NCBI, against the golden cosmic-seq run
//! (`tests/golden/references/amplicons.tsv`). Network: run with
//! `cargo test -p cosmic-refs --features fetch -- --ignored`.
#![cfg(feature = "fetch")]

use std::collections::HashSet;
use std::path::Path;

use cosmic_refs::Inputs;
use cosmic_refs::amplicons::{self, Run, Settings};
use cosmic_refs::ncbi::{Client, NcbiGenomes};

/// H37Rv; 16S homology on three rRNA copies (*Corynebacterium durum*); homology on the minus
/// strand (*Nocardia*); a 16S product with four copies; hsp65 on the minus strand next to the
/// groEL1 paralog; a GenBank-only (GCA) genome; the two extra genomes.
const ACCESSIONS: [&str; 8] = [
    "GCF_000195955.2",
    "GCF_030408675.1",
    "GCF_050955845.1",
    "GCF_000738175.1",
    "GCF_047975165.1",
    "GCA_023418505.1",
    "GCF_003609715.1",
    "GCF_000497265.2",
];

#[test]
#[ignore = "downloads 8 genomes from NCBI"]
fn selected_genomes_match_golden() {
    let inputs = Inputs::load(&Inputs::default_dir()).unwrap();
    let wanted: HashSet<&str> = ACCESSIONS.into_iter().collect();
    let genomes: Vec<_> = inputs
        .genomes
        .iter()
        .filter(|g| wanted.contains(g.accession.as_str()))
        .cloned()
        .collect();
    assert_eq!(genomes.len(), ACCESSIONS.len());
    let source = NcbiGenomes {
        client: Client::new(),
        keep: None,
    };
    let outcome = amplicons::run(
        &Run {
            primers: &inputs.primers,
            amplicons: &inputs.amplicons,
            genomes: &genomes,
            settings: Settings::default(),
            cache: None,
            fresh: false,
            skip: HashSet::new(),
            jobs: None,
        },
        &source,
        &|line| eprintln!("{line}"),
    )
    .unwrap();
    assert!(outcome.missing.is_empty(), "{:?}", outcome.missing);
    let tables = amplicons::tables(&inputs.amplicons, &genomes, &outcome.records, &[]);

    let golden_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/references/amplicons.tsv");
    let golden = std::fs::read_to_string(golden_path).unwrap();
    let expected: Vec<&str> = golden
        .lines()
        .enumerate()
        .filter(|(i, line)| *i == 0 || wanted.contains(line.split('\t').nth(1).unwrap_or("")))
        .map(|(_, line)| line)
        .collect();
    let found: Vec<&str> = tables.amplicons_tsv.lines().collect();
    assert_eq!(found.len(), expected.len());
    for (found, expected) in found.iter().zip(&expected) {
        assert_eq!(found, expected);
    }
    assert!(found.iter().any(|line| line.ends_with("\t-\thomology")));
}
