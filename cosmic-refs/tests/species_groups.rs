//! Step 04 from the saved NCBI answers of the golden run reproduces its outputs byte for byte,
//! except for the rows of [`MTBC_VARIANTS`], one deliberate correction of cosmic-seq.

use std::path::{Path, PathBuf};

use cosmic_refs::species_groups::{MYCOBACTERIACEAE_TAXID, RawDir, build, load_curated};

fn golden() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/species_groups")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The *M. tuberculosis* complex members NCBI demoted to `BIOTYPE` nodes
/// ("Mycobacterium tuberculosis variant bovis"). cosmic-seq, and this crate before it read those
/// nodes, left them out of the group, so a hit or a lab name spelled with the former species name
/// was not recognised as a complex member. They are the only difference from the golden run.
const MTBC_VARIANTS: [&str; 5] = [
    "Mycobacterium africanum",
    "Mycobacterium bovis",
    "Mycobacterium caprae",
    "Mycobacterium microti",
    "Mycobacterium pinnipedii",
];

/// `tsv` without the rows added for [`MTBC_VARIANTS`], and how many were dropped.
fn without_mtbc_variants(tsv: &str) -> (String, usize) {
    let mut kept = String::new();
    let mut dropped = 0;
    for line in tsv.lines() {
        let species = line.split('\t').nth(2).unwrap_or_default();
        if MTBC_VARIANTS.contains(&species) {
            dropped += 1;
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    (kept, dropped)
}

#[test]
fn from_raw_matches_golden() {
    let curated_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/species_groups.tsv");
    let curated = load_curated(&curated_path).unwrap();
    let mut raw = RawDir(golden().join("raw"));
    let result = build(
        &curated,
        "species_groups.tsv",
        MYCOBACTERIACEAE_TAXID,
        &mut raw,
    )
    .unwrap();
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    // Compare line by line first for a readable failure, then as a whole.
    let (species_groups, dropped) = without_mtbc_variants(&result.species_groups_tsv());
    assert_eq!(
        dropped,
        MTBC_VARIANTS.len(),
        "every MTBC variant is listed as a species of the complex"
    );
    for (name, ours) in [
        ("species_groups.tsv", species_groups),
        ("groups.tsv", result.groups_tsv()),
    ] {
        let expected = read(&golden().join(name));
        for (i, (a, b)) in ours.lines().zip(expected.lines()).enumerate() {
            assert_eq!(a, b, "{name} line {}", i + 1);
        }
        assert_eq!(ours, expected, "{name}");
    }
}

/// The saved answers are in the format `ncbi::python_json` writes, so a live run's `raw/`
/// can be diffed against them.
#[cfg(feature = "fetch")]
#[test]
fn golden_raw_answers_round_trip() {
    let mut files = 0;
    for dir in [golden().join("raw"), golden().join("raw/species")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "json") {
                let text = read(&path);
                let again = cosmic_refs::ncbi::python_json(&text, "golden").unwrap();
                assert!(again == text, "{}", path.display());
                files += 1;
            }
        }
    }
    assert_eq!(files, 204);
}
