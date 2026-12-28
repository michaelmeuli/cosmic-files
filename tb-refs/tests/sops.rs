//! `docs/sops.tsv` indexes every SOP (lab protocol) the repository follows, so that
//! `just sop-check` and the content comparisons have one list to work from
//! (`tickets/sop-sync/02-sop-index.md`).
//!
//! The index lives in `docs/`, outside this crate, but the table it has to agree with
//! (`data/primers.tsv`) is this crate's input, so the check belongs here, where CI already runs
//! `cargo test -p tb-refs`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use tb_refs::Inputs;

/// Columns of `docs/sops.tsv`, in order.
const COLUMNS: [&str; 6] = [
    "protocol",
    "revision",
    "path",
    "title",
    "family",
    "followed_by",
];

/// The families the content-comparison tickets of `tickets/sop-sync/` divide the index into
/// (05 MTBC resistance, 06 identification, 07 NTM resistance, 08 NZM protocols,
/// 09 identification algorithm, 10 lab numbers).
const FAMILIES: [&str; 6] = [
    "identification",
    "identification-algorithm",
    "lab-numbers",
    "mtbc-resistance",
    "ntm-resistance",
    "nzm-protocols",
];

/// One row of the index: a lab protocol, where its document is and who follows it.
struct Sop<'a> {
    /// `32.43604`, or `NZM <n>` for the research protocols outside the handbook.
    protocol: &'a str,
    /// The revision the file name carries, or `-` where it carries none.
    revision: &'a str,
    /// The document, relative to `X:\Diagnostik\Arbeitshandbuecher`, with forward slashes.
    path: &'a str,
    /// The comparison family, one of [`FAMILIES`].
    family: &'a str,
    /// The documents and modules of this repository that follow the protocol.
    followed_by: &'a str,
}

impl<'a> Sop<'a> {
    /// The document's file name, which carries the protocol and its revision.
    fn file(&self) -> &'a str {
        self.path.rsplit('/').next().expect("a file name")
    }
}

fn index_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/sops.tsv")
}

fn index_text() -> String {
    let path = index_path();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} is missing: {e}", path.display()))
}

/// The index, one [`Sop`] per row, with the header checked.
fn index(text: &str) -> Vec<Sop<'_>> {
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let header: Vec<&str> = lines
        .next()
        .expect("docs/sops.tsv is empty")
        .split('\t')
        .collect();
    assert_eq!(header, COLUMNS, "docs/sops.tsv: unexpected columns");
    lines
        .enumerate()
        .map(|(i, line)| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(
                fields.len(),
                COLUMNS.len(),
                "docs/sops.tsv line {}: {} fields, expected {}",
                i + 2,
                fields.len(),
                COLUMNS.len()
            );
            Sop {
                protocol: fields[0],
                revision: fields[1],
                path: fields[2],
                family: fields[4],
                followed_by: fields[5],
            }
        })
        .collect()
}

/// Every SOP that `primers.tsv` cites is in the index under the same protocol number, so a primer
/// can always be traced to a protocol whose revision `just sop-check` watches.
#[test]
fn every_primer_source_file_is_indexed() {
    let inputs = Inputs::load(&Inputs::default_dir()).expect("data/ loads");
    let text = index_text();
    let indexed: BTreeMap<&str, &str> = index(&text)
        .iter()
        .map(|sop| (sop.path, sop.protocol))
        .collect();
    let mut missing = BTreeSet::new();
    for primer in inputs.primers.values() {
        let (file, protocol) = (primer.source_file.as_str(), primer.protocol.as_str());
        match indexed.get(file) {
            None => {
                missing.insert(file);
            }
            Some(indexed_as) => assert_eq!(
                *indexed_as, protocol,
                "{file} is protocol {protocol} in primers.tsv, {indexed_as} in docs/sops.tsv"
            ),
        }
    }
    assert!(
        missing.is_empty(),
        "primers.tsv cites handbook files that docs/sops.tsv does not index:\n{}",
        missing
            .iter()
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// `protocol` and `revision` are what the handbook file is named, so that `just sop-check` can
/// tell a newer revision beside it (`32.43604-2-…` superseded by `32.43604-3-…`) from a row that
/// was typed wrong. Protocols outside the handbook (`NZM <n>`) and files whose name carries no
/// revision have `-`.
#[test]
fn protocol_and_revision_match_the_file_name() {
    let text = index_text();
    for sop in index(&text) {
        let (protocol, revision, file) = (sop.protocol, sop.revision, sop.file());
        let stem = file
            .strip_suffix(".docx")
            .or_else(|| file.strip_suffix(".doc"))
            .unwrap_or_else(|| panic!("{protocol}: {file} is not a Word document"));
        if let Some(number) = protocol.strip_prefix("NZM") {
            assert_eq!(revision, "-", "{protocol}: NZM protocols carry no revision");
            let number = number.trim();
            if number.chars().all(|c| c.is_ascii_digit()) {
                assert!(
                    stem.starts_with(&format!("{number}-")),
                    "{protocol}: {file} does not start with the protocol number"
                );
            }
            continue;
        }
        // In the molecular handbook `32.43604-2-<title>`, in the mycobacteriology one
        // `ahb_32-43604-2_<title>`; `ahb_32-54007_<title>` has no revision in its name.
        let named = stem.strip_prefix("ahb_").unwrap_or(stem);
        let after = named
            .strip_prefix(&protocol.replace('.', "-"))
            .or_else(|| named.strip_prefix(protocol))
            .unwrap_or_else(|| panic!("{protocol}: {file} does not name the protocol"));
        let in_name: String = after
            .strip_prefix('-')
            .unwrap_or_default()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        let in_name = if in_name.is_empty() { "-" } else { &in_name };
        assert_eq!(
            in_name, revision,
            "{protocol}: {file} is revision {in_name}, the row says {revision}"
        );
    }
}

/// Every SOP is in one comparison family and has someone following it, so no row falls out of the
/// comparisons or sits there without a reason to be indexed.
#[test]
fn every_row_has_a_known_family_and_a_follower() {
    let text = index_text();
    for sop in index(&text) {
        assert!(
            FAMILIES.contains(&sop.family),
            "{}: unknown family {:?}",
            sop.protocol,
            sop.family
        );
        assert!(
            !sop.followed_by.is_empty(),
            "{}: no document or module follows it",
            sop.protocol
        );
    }
}

/// No handbook file is indexed twice, and paths are written the way `primers.tsv` writes them, so
/// that `just sop-check` can join them to the `X:` root.
#[test]
fn every_path_is_written_once_with_forward_slashes() {
    let text = index_text();
    let mut paths = BTreeSet::new();
    for sop in index(&text) {
        assert!(
            !sop.path.contains('\\'),
            "{}: paths are written with forward slashes",
            sop.protocol
        );
        assert!(paths.insert(sop.path), "{} is indexed twice", sop.path);
    }
}
