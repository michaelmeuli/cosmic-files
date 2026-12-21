//! An export from the golden inputs (the FASTAs of `res/sequences/references/`, the golden
//! species groups) reproduces the committed bundle, apart from `MANIFEST.txt` and the rows of
//! the species-group table that [`common`] names as deliberate corrections of the golden run.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::divergent_species_row;
use cosmic_refs::Inputs;
use cosmic_refs::export::{Export, Manifest, embedded_references, export};

fn crate_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn bundle() -> PathBuf {
    crate_dir().join("../res/sequences/references")
}

/// A fresh directory below the system temp dir, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cosmic-refs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Paths of the files below `dir`, relative to it, with `/` separators.
fn files(dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut dirs = vec![dir.to_owned()];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let rel = path.strip_prefix(dir).unwrap();
                out.insert(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
}

fn golden_export(
    out: &Path,
    embedded: BTreeSet<String>,
) -> cosmic_refs::Result<cosmic_refs::export::Report> {
    let inputs = Inputs::load(&Inputs::default_dir()).unwrap();
    export(
        &inputs,
        &Export {
            fasta_dir: bundle(),
            species_groups: crate_dir().join("tests/golden/species_groups/species_groups.tsv"),
            out: out.to_owned(),
            embedded,
            manifest: Manifest::default(),
            dry_run: false,
        },
    )
}

#[test]
fn golden_export_reproduces_the_bundle() {
    let out = TempDir::new("export");
    let embedded: std::collections::BTreeSet<String> = cosmic_refs::export::EMBEDDING_SOURCES
        .iter()
        .flat_map(|dir| embedded_references(&crate_dir().join("..").join(dir)).unwrap())
        .collect();
    assert!(
        embedded.contains(cosmic_refs::bundle::SPECIES_GROUPS_PATH)
            && embedded.contains(cosmic_refs::bundle::PRIMERS_PATH)
    );
    let report = golden_export(&out.0, embedded).unwrap();
    assert_eq!(report.removed, 0);
    assert_eq!(files(&out.0), files(&bundle()));
    for name in files(&bundle()) {
        if name == "MANIFEST.txt" {
            continue;
        }
        let (ours, committed) = (text(&out.0.join(&name)), text(&bundle().join(&name)));
        if name == cosmic_refs::bundle::SPECIES_GROUPS_PATH {
            // The committed table carries the corrections of the golden run; the rest matches.
            let rows = |tsv: &str| {
                tsv.lines()
                    .filter(|line| !divergent_species_row(line))
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            };
            assert_eq!(rows(&ours), rows(&committed), "{name}");
            assert!(
                committed
                    .lines()
                    .filter(|l| divergent_species_row(l))
                    .count()
                    > ours.lines().filter(|l| divergent_species_row(l)).count(),
                "{name}: the committed table adds the corrected rows"
            );
            continue;
        }
        assert!(
            ours == committed,
            "{name} differs from the committed bundle"
        );
    }
    // Every PCR record starts and ends with its primers, as in the cosmic-seq export.
    assert!(
        !report.checks.iter().any(|l| l.contains("<-- not all")),
        "{:#?}",
        report.checks
    );
}

#[test]
fn stale_fastas_are_removed_unless_embedded() {
    let out = TempDir::new("stale");
    std::fs::write(out.0.join("old_amplicon.fasta"), ">a|b|1 M. x\nACGT\n").unwrap();
    let report = golden_export(&out.0, BTreeSet::new()).unwrap();
    assert_eq!(report.removed, 1);
    assert!(!out.0.join("old_amplicon.fasta").exists());

    // An embedded file the source lacks stops the export before anything is written.
    let out = TempDir::new("embedded");
    let embedded = BTreeSet::from(["gone.fasta".to_owned()]);
    let error = golden_export(&out.0, embedded).unwrap_err();
    assert!(error.to_string().contains("gone.fasta"), "{error}");
    assert!(files(&out.0).is_empty());
}

#[test]
fn second_export_changes_nothing() {
    let out = TempDir::new("again");
    golden_export(&out.0, BTreeSet::new()).unwrap();
    let report = golden_export(&out.0, BTreeSet::new()).unwrap();
    assert_eq!((report.added, report.changed, report.removed), (0, 0, 0));
}
