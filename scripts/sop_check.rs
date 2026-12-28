//! Checks `docs/sops.tsv` against the lab's handbook share (`just sop-check`).
//!
//! Standalone, no dependencies, like `scripts/board.rs`: `just sop-check` compiles it with plain
//! `rustc`. It reaches the share, so it is a local recipe, in neither `just test` nor CI.
//!
//! Exit code 1 when a row no longer matches the share.

use std::path::Path;
use std::{env, fs, process};

/// The index, read from the repository root.
const INDEX: &str = "docs/sops.tsv";

/// Where the lab keeps its handbooks. Reachable from lab PCs only, so `TB_SOP_DIR` points the
/// check at a copy of the share.
const DEFAULT_ROOT: &str = r"X:\Diagnostik\Arbeitshandbuecher";

/// One row of `docs/sops.tsv`: a lab protocol and the document that carries it.
struct Sop<'a> {
    /// `32.43604`, or `NZM <n>` for the research protocols outside the handbook.
    protocol: &'a str,
    /// The revision the file name carries, `None` where it carries none (`-` in the index).
    revision: Option<u32>,
    /// The document, relative to the share's root, with forward slashes.
    path: &'a str,
}

impl Sop<'_> {
    /// The document's folder on the share, where a newer revision would sit.
    fn folder(&self) -> &str {
        self.path.rsplit_once('/').map_or("", |(folder, _)| folder)
    }
}

/// The index without its header row.
fn index_rows(index: &str) -> Vec<Sop<'_>> {
    index
        .lines()
        .skip(1)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            Sop {
                protocol: fields.first().copied().unwrap_or_default(),
                revision: fields.get(1).and_then(|r| r.parse().ok()),
                path: fields.get(2).copied().unwrap_or_default(),
            }
        })
        .collect()
}

/// The revision `file` carries for `protocol`, or `None` when its name carries none for it.
///
/// The molecular handbook names a document `32.43604-2-<title>.doc`, the mycobacteriology one
/// `ahb_32-43604-2_<title>.docx`; `ahb_32-54007_<title>.docx` carries no revision. The same rule
/// holds the index's `revision` column to its `path` (`tb-refs/tests/sops.rs`).
fn revision_in_name(file: &str, protocol: &str) -> Option<u32> {
    let stem = file
        .strip_suffix(".docx")
        .or_else(|| file.strip_suffix(".doc"))?;
    let named = stem.strip_prefix("ahb_").unwrap_or(stem);
    let after = named
        .strip_prefix(&protocol.replace('.', "-"))
        .or_else(|| named.strip_prefix(protocol))?;
    after
        .strip_prefix('-')?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

/// The file names in `folder`, sorted.
fn names(folder: &Path) -> std::io::Result<Vec<String>> {
    let mut names = fs::read_dir(folder)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

/// What every row of `docs/sops.tsv` has to agree with on the share, one line per disagreement.
fn check(root: &Path, index: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for sop in index_rows(index) {
        let (protocol, path) = (sop.protocol, sop.path);
        let Ok(beside) = names(&root.join(sop.folder())) else {
            problems.push(format!("{protocol}: the folder {} is gone", sop.folder()));
            continue;
        };
        // A new revision replaces its predecessor, which moves to `Archiv\`, so it explains a
        // document that is no longer there: report the newer revision instead of the absence.
        let newer = sop.revision.and_then(|revision| {
            beside
                .iter()
                .filter_map(|file| Some((revision_in_name(file, protocol)?, file)))
                .filter(|(on_share, _)| *on_share > revision)
                .max_by_key(|(on_share, _)| *on_share)
                .map(|(on_share, file)| (revision, on_share, file))
        });
        if let Some((revision, on_share, file)) = newer {
            problems.push(format!(
                "{protocol}: the index has revision {revision}, the share has {on_share} ({file})"
            ));
        } else if !root.join(path).is_file() {
            problems.push(format!("{protocol}: {path} is no longer on the share"));
        }
    }
    problems
}

fn main() -> std::io::Result<()> {
    let root = env::var("TB_SOP_DIR").unwrap_or_else(|_| DEFAULT_ROOT.to_string());
    let root = Path::new(&root);
    if !root.is_dir() {
        eprintln!("{} is not reachable: set TB_SOP_DIR to the share", root.display());
        process::exit(1);
    }
    let index = fs::read_to_string(INDEX)?;
    let (rows, problems) = (index_rows(&index).len(), check(root, &index));
    if problems.is_empty() {
        println!("{INDEX}: {rows} SOPs, every one current in {}", root.display());
    } else {
        println!("{INDEX}: {rows} SOPs, {} out of step:", problems.len());
        for problem in &problems {
            eprintln!("  {problem}");
        }
    }
    process::exit(i32::from(!problems.is_empty()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// An empty directory to build a share in.
    fn temp_tree(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("sop-check-{}-{name}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a temp directory");
        dir
    }

    /// Puts an empty document at `path` below `root`, folders and all.
    fn put(root: &Path, path: &str) {
        let file = root.join(path);
        fs::create_dir_all(file.parent().expect("a folder")).expect("the folders");
        fs::write(&file, "").expect("the document");
    }

    /// An index of `(protocol, revision, path)` rows, with the columns of `docs/sops.tsv`.
    fn index(rows: &[(&str, &str, &str)]) -> String {
        let mut text = String::from("protocol\trevision\tpath\ttitle\tfamily\tfollowed_by\n");
        for (protocol, revision, path) in rows {
            text.push_str(&format!(
                "{protocol}\t{revision}\t{path}\tTitle\tmtbc-resistance\tdocs/PRIMERS.md\n"
            ));
        }
        text
    }

    #[test]
    fn a_row_whose_document_is_gone_is_reported() {
        let root = temp_tree("gone");
        put(&root, "Mol/32.43604-2-Linezolid.doc");
        let problems = check(
            &root,
            &index(&[
                ("32.43604", "2", "Mol/32.43604-2-Linezolid.doc"),
                ("32.43616", "4", "Mol/32.43616-4-pncA.doc"),
            ]),
        );
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(problems[0].contains("32.43616"), "{}", problems[0]);
    }

    #[test]
    fn a_newer_revision_beside_the_row_is_reported_as_superseded() {
        let root = temp_tree("superseded");
        put(&root, "Mol/32.43604-3-Linezolid.doc");
        let problems = check(
            &root,
            &index(&[("32.43604", "2", "Mol/32.43604-2-Linezolid.doc")]),
        );
        assert_eq!(problems.len(), 1, "{problems:#?}");
        let problem = &problems[0];
        assert!(problem.contains("32.43604"), "{problem}");
        assert!(problem.contains("32.43604-3-Linezolid.doc"), "{problem}");
        assert!(!problem.contains("no longer on the share"), "{problem}");
    }

    /// The real index against a share that holds exactly what it names: `just sop-check`'s pass on
    /// the lab PC in miniature. Every row has to be found, the `-` ones included, and no document
    /// may be read as a newer revision of another — over the names the handbooks really use, which
    /// is what a rule tried on invented names can get wrong: neighbouring numbers in one folder
    /// (`32.43604-2-…` beside `32.43616-4-…`) and the mycobacteriology handbook's
    /// `ahb_32-50103-15_…`.
    #[test]
    fn the_committed_index_is_quiet_on_a_share_that_matches_it() {
        let index = fs::read_to_string(INDEX).expect("docs/sops.tsv, from the repository root");
        let root = temp_tree("committed");
        for sop in index_rows(&index) {
            put(&root, sop.path);
        }
        assert_eq!(check(&root, &index), Vec::<String>::new());
    }
}
