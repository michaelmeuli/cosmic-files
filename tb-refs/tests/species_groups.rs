//! Step 04 from the saved NCBI answers of the golden run reproduces its outputs byte for byte,
//! except for the deliberate corrections of [`common`].

mod common;

use std::path::{Path, PathBuf};

use common::{
    ADDED_SPECIES, GORDONAE_COMPLEX, MTBC_VARIANTS, OVERRIDDEN_SPECIES, divergent_species_row,
};
use tb_refs::species_groups::{MYCOBACTERIACEAE_TAXID, RawDir, build, load_curated};

fn golden() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/species_groups")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Lines of `tsv` that [`divergent_species_row`] keeps out of the byte comparison.
fn split_divergent(tsv: &str) -> (String, Vec<String>) {
    let mut kept = String::new();
    let mut diverging = Vec::new();
    for line in tsv.lines() {
        if divergent_species_row(line) {
            diverging.push(line.to_owned());
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    (kept, diverging)
}

/// The group, label and species of a `species_groups.tsv` row.
fn triple(line: &str) -> (&str, &str) {
    let fields: Vec<&str> = line.split('\t').collect();
    (
        fields.first().copied().unwrap_or_default(),
        fields.get(2).copied().unwrap_or_default(),
    )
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

    let (ours, added) = split_divergent(&result.species_groups_tsv());
    let (expected, removed) = split_divergent(&read(&golden().join("species_groups.tsv")));
    // Compare line by line first for a readable failure, then as a whole.
    for (i, (a, b)) in ours.lines().zip(expected.lines()).enumerate() {
        assert_eq!(a, b, "species_groups.tsv line {}", i + 1);
    }
    assert_eq!(ours, expected, "species_groups.tsv");

    // The golden run's only diverging row is M. vulneris under the NCBI subgenus.
    let removed: Vec<(&str, &str)> = removed.iter().map(|l| triple(l)).collect();
    assert_eq!(
        removed,
        vec![(
            "Mycobacterium (subgen. Mycolicibacterium)",
            OVERRIDDEN_SPECIES[0]
        )],
        "rows of the golden run this crate does not write"
    );
    // Ours adds the MTBC variants, the curated gordonae complex, M. vulneris under the MAC, and
    // M. farcinogenes under the subgenus.
    let added: Vec<(&str, &str)> = added.iter().map(|l| triple(l)).collect();
    for species in MTBC_VARIANTS {
        assert!(
            added.contains(&("Mycobacterium tuberculosis complex", species)),
            "{species} is a member of the complex"
        );
    }
    assert_eq!(
        added.iter().filter(|(g, _)| *g == GORDONAE_COMPLEX).count(),
        5,
        "the curated gordonae complex"
    );
    assert!(
        added.contains(&("Mycobacterium avium complex (MAC)", OVERRIDDEN_SPECIES[0])),
        "M. vulneris is overridden into the MAC"
    );
    assert!(
        added.contains(&(
            "Mycobacterium (subgen. Mycolicibacterium)",
            ADDED_SPECIES[0]
        )),
        "M. farcinogenes is curated into the M. fortuitum complex"
    );
    assert_eq!(
        added.len(),
        MTBC_VARIANTS.len() + 5 + OVERRIDDEN_SPECIES.len() + ADDED_SPECIES.len(),
        "{added:?}"
    );

    groups_match_golden(&result.groups_tsv());
}

/// `groups.tsv`: the curated gordonae group is the only new row. The MTBC variants and the
/// override change no count, since both are rows the curated table places, not subtree nodes.
fn groups_match_golden(ours: &str) {
    let expected = read(&golden().join("groups.tsv"));
    let mut golden_rows = expected.lines();
    for line in ours.lines() {
        if line.starts_with(GORDONAE_COMPLEX) {
            continue;
        }
        let Some(want) = golden_rows.next() else {
            panic!("groups.tsv has a row the golden run does not: {line}");
        };
        assert_eq!(line, want, "groups.tsv");
    }
    assert!(golden_rows.next().is_none(), "groups.tsv is missing a row");
    assert!(
        ours.lines().any(|l| l.starts_with(GORDONAE_COMPLEX)),
        "the curated gordonae group"
    );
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
                let again = tb_refs::ncbi::python_json(&text, "golden").unwrap();
                assert!(again == text, "{}", path.display());
                files += 1;
            }
        }
    }
    assert_eq!(files, 204);
}
