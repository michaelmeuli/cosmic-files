//! The documentation's checkable claims, pinned against the code.
//!
//! The documents are accurate because somebody was careful; this module is what happens when the
//! next careful pass is the short one. On 2026-12-27 three catalogue genes landed in a day and 17
//! documents were kept in sync by hand, and the one place care missed was the one place no test
//! looked. [`docs-audit/03`](../../../tickets/docs-audit/issues/03-pinned-claims.md) settled which
//! classes of claim a test should pin and why; this module builds three of them. The fourth,
//! internal links and anchors, is
//! [`docs-audit/10`](../../../tickets/docs-audit/issues/10-doc-link-check.md): it will live in
//! `scripts/`, because it reads `tickets/` and `GLOSSARY.md`, which sit outside every crate.
//!
//! It lives inside the crate rather than in `scripts/`, like
//! [`evidence`](super::evidence) and [`golden_calls`](super::golden_calls), so that it runs in
//! `just test` and in all four of CI's `cargo test` invocations by construction, with no CI step
//! to add and none to forget. The documents come in through [`include_str!`], so editing one
//! rebuilds the test; the *code* files a constant row names are read from disk, since the rows
//! name some thirty files across three crates and the set is data, not a fixed list.
//!
//! What is checked, and how each claim is keyed:
//!
//! - **Constants** ([`constants`]) — every row of `docs/SEQUENCING_CONSTANTS.md` naming a
//!   constant whose value is numeric, keyed on **(file, name)**: the file from a link in the
//!   row's own name cell, else from its "Defined in" link, else from the nearest heading that
//!   carries one. Not on the name alone —
//!   `LINE_H`, `LABEL_CHARS`, `UPSTREAM_FLANK` and `CDS_LEN` each exist in several modules, and a
//!   by-name check reports three mismatches that are all false. Rows whose value is prose
//!   (`+1 / −1`, `Phred 20`, `see the code`) carry no number and are skipped.
//! - **Counts** ([`counts`]) — a count over data inside the repository, marked inline with
//!   `<!-- count: <kind> <gene-or-path> [label] -->` immediately before the number it
//!   introduces: rows and variants of a WHO-catalogue gene, or the rows of a committed file. A
//!   number written as approximate ("about 48,300") simply carries no marker and is not checked:
//!   a number written exact is checked exact, a number hedged is not checked at all, and no
//!   tolerance is invented in between.
//! - **Completeness** ([`completeness`]) — a list marked `<!-- complete: CdsGene -->` must name
//!   all eleven catalogue genes, and one marked `<!-- complete: IgnoredTests section -->` every
//!   `#[ignore]`d test of the app and this crate. An unmarked list is never checked, so the
//!   deliberately partial ten-gene lists (every catalogue gene but pncA, which is documented on
//!   its own) stay legal without padding honest prose.
//! - **The head line** ([`dated_line`], [`historical_line`]) — every audited document carries,
//!   directly under its title, `_Read against the code: not yet._` or
//!   `_Read against the code: YYYY-MM-DD, at commit abc1234._`, and every historical record
//!   `_Historical record of <what>, <date>; not kept in step with the code._`, which is all a
//!   historical record is held to. The check verifies only that the line is there and parses.
//!   It must **never** check that the date is recent: a check that
//!   fails because nobody has read a document in three months is a check that gets silenced, and
//!   silencing it costs the three classes that do work.
//!
//! Every problem is collected and reported at once, never the first. That is what makes the
//! completeness class useful: a twelfth catalogue gene should print every file and line that
//! needs an edit, so the failure output *is* the work list.

use super::catalogue_cds::{CdsGene, RESISTANT_RANK_BELOW};
use super::tb_data::confidence_rank;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// A document and its text, as [`include_str!`] gives it.
type Document = (&'static str, &'static str);

/// The audited documents: hand-written, their claims checked here and corrected in place.
///
/// Paths are relative to the workspace root, and the order is the order of the failure report.
/// [`every_markdown_document_is_classified`](tests::every_markdown_document_is_classified) holds
/// this list against the directory, so a new page under `docs/` cannot be left unclassified.
const AUDITED: &[Document] = &[
    ("CLAUDE.md", include_str!("../../CLAUDE.md")),
    (
        "docs/AB1_REPORT_CALLS.md",
        include_str!("../../docs/AB1_REPORT_CALLS.md"),
    ),
    ("docs/CACHE.md", include_str!("../../docs/CACHE.md")),
    (
        "docs/CONFIGURATION.md",
        include_str!("../../docs/CONFIGURATION.md"),
    ),
    (
        "docs/FILENAME_PARSING.md",
        include_str!("../../docs/FILENAME_PARSING.md"),
    ),
    ("docs/JUSTFILE.md", include_str!("../../docs/JUSTFILE.md")),
    ("docs/LOGGING.md", include_str!("../../docs/LOGGING.md")),
    (
        "docs/MAINTENANCE.md",
        include_str!("../../docs/MAINTENANCE.md"),
    ),
    ("docs/NCBI.md", include_str!("../../docs/NCBI.md")),
    (
        "docs/NOTIFICATIONS.md",
        include_str!("../../docs/NOTIFICATIONS.md"),
    ),
    ("docs/PAPERS.md", include_str!("../../docs/PAPERS.md")),
    ("docs/PREVIEWS.md", include_str!("../../docs/PREVIEWS.md")),
    ("docs/PRIMERS.md", include_str!("../../docs/PRIMERS.md")),
    ("docs/README.md", include_str!("../../docs/README.md")),
    (
        "docs/REFERENCES.md",
        include_str!("../../docs/REFERENCES.md"),
    ),
    ("docs/RELEASE.md", include_str!("../../docs/RELEASE.md")),
    ("docs/REPORTS.md", include_str!("../../docs/REPORTS.md")),
    (
        "docs/RESISTANCE.md",
        include_str!("../../docs/RESISTANCE.md"),
    ),
    (
        "docs/SCAN_SCHEDULING.md",
        include_str!("../../docs/SCAN_SCHEDULING.md"),
    ),
    (
        "docs/SEQUENCING.md",
        include_str!("../../docs/SEQUENCING.md"),
    ),
    (
        "docs/SEQUENCING_CONSTANTS.md",
        include_str!("../../docs/SEQUENCING_CONSTANTS.md"),
    ),
    (
        "docs/SEQUENCING_INTERNALS.md",
        include_str!("../../docs/SEQUENCING_INTERNALS.md"),
    ),
    (
        "docs/SEQUENCING_TESTING.md",
        include_str!("../../docs/SEQUENCING_TESTING.md"),
    ),
    (
        "docs/SHORT_REFERENCES.md",
        include_str!("../../docs/SHORT_REFERENCES.md"),
    ),
    ("docs/SSH.md", include_str!("../../docs/SSH.md")),
    (
        "docs/SUSCEPTIBILITY_REPORT.md",
        include_str!("../../docs/SUSCEPTIBILITY_REPORT.md"),
    ),
    (
        "docs/TBPROFILER.md",
        include_str!("../../docs/TBPROFILER.md"),
    ),
];

/// Historical records: a plan carried out, a review done, kept as written and never brought in
/// step with the code. They are held only to the [`historical_line`] in their head, which says so;
/// a marker in one would be a claim nobody keeps, so they carry none.
const HISTORICAL: &[Document] = &[
    (
        "docs/PREVIEW_REVIEW.md",
        include_str!("../../docs/PREVIEW_REVIEW.md"),
    ),
    (
        "docs/TB_REFS_PLAN.md",
        include_str!("../../docs/TB_REFS_PLAN.md"),
    ),
];

/// Generated documents: written by a recipe from the code, with no hand-written fact to check.
/// Their generator is their check, so they carry neither the markers nor a head line.
const GENERATED: &[&str] = &["docs/EVIDENCE.md"];

/// What the audited set covers, and what it deliberately leaves out.
///
/// `docs/*.md` and `CLAUDE.md`, which is the scope
/// [`docs-audit/03`](../../../tickets/docs-audit/issues/03-pinned-claims.md) §9 set: pages of
/// dense checkable fact about this code. Outside it, for a reason each:
///
/// - `docs/adr/*.md` records what was decided and when. An ADR is not re-read against the code —
///   the code moving on is what supersedes it, and a dated line would invite editing the record.
/// - `docs/agents/*.md`, `GLOSSARY.md` and `TESTING.md` describe process and vocabulary rather
///   than code, so classes 1 to 3 have nothing to hold them to. The link check of
///   [`docs-audit/10`](../../../tickets/docs-audit/issues/10-doc-link-check.md) covers them,
///   since it reads every tracked markdown file.
/// - `tickets/**` is a work record, not documentation.
///
/// [`every_markdown_document_is_classified`](tests::every_markdown_document_is_classified) holds
/// only the top level of `docs/` to this list, which is exactly the boundary above.
const AUDITED_SCOPE: &str = "docs/*.md and CLAUDE.md";

/// Where the constant rows live.
const CONSTANTS_DOC: &str = "docs/SEQUENCING_CONSTANTS.md";

/// The WHO catalogue the [`counts`] pass counts over.
const MUTATIONS_CSV: &str = include_str!("../../tbprofiler/mutations.csv");

/// How far [`defined_numbers`] reads past a constant's `=`. Long enough for the longest array the
/// document gives values for, short enough that a definition whose `;` is far away — a `LazyLock`
/// body — costs nothing.
const VALUE_SCAN_CHARS: usize = 2_000;

// --- the catalogue genes, for the completeness marker -----------------------------------

/// Every catalogue gene, spelled as the documents spell its [`CdsGene`] variant.
///
/// [`variant_name`] is the guard that keeps this list honest: its `match` is exhaustive, so a
/// twelfth gene stops this module compiling, and the author is then standing in the one file that
/// also holds the array.
const CDS_GENES: [CdsGene; 11] = [
    CdsGene::PncA,
    CdsGene::InhA,
    CdsGene::KatG,
    CdsGene::Rv0678,
    CdsGene::AtpE,
    CdsGene::EthA,
    CdsGene::Ddn,
    CdsGene::EmbB,
    CdsGene::GyrA,
    CdsGene::RpsL,
    CdsGene::TlyA,
];

/// The variant's own name. Matched as a whole word, case-insensitively, which covers all three
/// spellings the documents use — the variant (`PncA`), the gene (`pncA`) and the module (`pnca`) —
/// with no spelling table to keep.
fn variant_name(gene: CdsGene) -> &'static str {
    match gene {
        CdsGene::PncA => "PncA",
        CdsGene::InhA => "InhA",
        CdsGene::KatG => "KatG",
        CdsGene::Rv0678 => "Rv0678",
        CdsGene::AtpE => "AtpE",
        CdsGene::EthA => "EthA",
        CdsGene::Ddn => "Ddn",
        CdsGene::EmbB => "EmbB",
        CdsGene::GyrA => "GyrA",
        CdsGene::RpsL => "RpsL",
        CdsGene::TlyA => "TlyA",
    }
}

/// The families a `<!-- complete: … -->` marker may name.
///
/// Two: `CdsGene`, the family that grew from eight genes to eleven in a month and so the one
/// where a pin pays first, and `IgnoredTests`, which replaces the two counts
/// [`docs-audit/09`](../../../tickets/docs-audit/issues/09-docs-check-module.md) deleted — a
/// number beside the list it counts is a second copy of the list, and the copy is what rots.
/// The rest (`Ab1Gene`, `LofKind`, `RpoBRegion`, the Fluent families) wait for
/// [`docs-audit/11`](../../../tickets/docs-audit/issues/11-mark-remaining-families.md), which can
/// judge their spelling problem against a checker that has proved itself.
fn family_members(family: &str) -> Option<Vec<String>> {
    match family {
        "CdsGene" => Some(
            CDS_GENES
                .into_iter()
                .map(|g| variant_name(g).to_owned())
                .collect(),
        ),
        "IgnoredTests" => Some(ignored_tests()),
        _ => None,
    }
}

/// The crates whose `#[ignore]`d tests `docs/SEQUENCING_TESTING.md` §6 lists.
const TEST_SOURCES: [&str; 2] = ["tb-sequencing/src", "src"];

/// The function a Rust signature line declares, whatever `pub`, `async`, `const` or `unsafe`
/// stands in front of `fn`. `None` for any other line, so a scan can walk attributes and doc
/// comments until it reaches the signature.
fn signature_name(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("fn ") {
            return after.split(['(', '<']).next().map(str::trim);
        }
        let (word, tail) = rest.split_once(' ')?;
        if !matches!(
            word,
            "pub" | "async" | "const" | "unsafe" | "extern" | "default"
        ) && !word.starts_with("pub(")
        {
            return None;
        }
        rest = tail.trim_start();
    }
}

/// Every `#[ignore]`d test of the app and the analysis crate, by name.
///
/// Read from the sources rather than from a list here: the list is what drifted, twice, and a
/// second copy of it in this module would drift the same way.
fn ignored_tests() -> Vec<String> {
    fn walk(dir: &std::path::Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let lines: Vec<&str> = text.lines().collect();
                for (idx, line) in lines.iter().enumerate() {
                    if !line.trim_start().starts_with("#[ignore") {
                        continue;
                    }
                    // The test's own name is on the next signature line, however many further
                    // attributes and doc comments stand between. Reading only the first few
                    // lines, or only a bare `fn`, would drop a test from the list the moment one
                    // gained an attribute or a `pub` — and a dropped test is silently no longer
                    // required to be documented.
                    if let Some(name) = lines[idx + 1..].iter().find_map(|l| signature_name(l)) {
                        out.push(name.to_owned());
                    }
                }
            }
        }
    }
    let root = workspace_root();
    let mut out = Vec::new();
    for dir in TEST_SOURCES {
        walk(&root.join(dir), &mut out);
    }
    out.sort_unstable();
    out.dedup();
    out
}

// --- problems ---------------------------------------------------------------------------

/// One thing the documents say that the code does not.
struct Problem {
    file: String,
    line: usize,
    what: String,
}

/// Collects the problems of all four passes, in the order of [`AUDITED`].
#[derive(Default)]
struct Report {
    problems: Vec<Problem>,
}

impl Report {
    fn push(&mut self, file: &str, line: usize, what: impl Into<String>) {
        self.problems.push(Problem {
            file: file.to_owned(),
            line,
            what: what.into(),
        });
    }

    /// The house format: one summary line, then `  <file>:<line>: <what is wrong>` per problem,
    /// so the output can be worked through from top to bottom.
    fn into_message(self) -> Option<String> {
        if self.problems.is_empty() {
            return None;
        }
        let mut out = format!(
            "{} documented claim(s) no longer match the code:\n",
            self.problems.len()
        );
        for p in &self.problems {
            let _ = writeln!(out, "  {}:{}: {}", p.file, p.line, p.what);
        }
        out.push_str(
            "\nCorrect the document (or the code); an audit records its pass in the document's \
             `_Read against the code: …._` line (docs/agents/doc-audit.md). docs/README.md, \
             \"How these pages are checked\", explains the markers.",
        );
        Some(out)
    }
}

// --- small text helpers -------------------------------------------------------------------

/// Whether `text[at]` starts a word: a letter, digit or `_` is not a boundary.
fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether `haystack` contains `needle` as a whole word, ignoring case.
fn contains_word(haystack: &str, needle: &str) -> bool {
    let (hay, need) = (haystack.to_ascii_lowercase(), needle.to_ascii_lowercase());
    let mut from = 0;
    while let Some(rel) = hay[from..].find(&need) {
        let start = from + rel;
        let end = start + need.len();
        let before_ok = hay[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_word_char(c));
        let after_ok = hay[end..].chars().next().is_none_or(|c| !is_word_char(c));
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Every number in `text`, in order, with `,` read as a thousands separator.
///
/// A digit run touching a letter on either side is not a number, so the `4` of "A4 landscape", the
/// `1` of "p.Met1?" and the `65` of "hsp65" are left out. That is what keeps a value cell's prose
/// — "297 × 210 (A4 landscape)" — from pairing a third value against two names.
fn numbers_in(text: &str) -> Vec<f64> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        // The digit run, with thousands separators and at most one decimal point.
        let mut seen_dot = false;
        while i < chars.len() {
            let c = chars[i];
            if c.is_ascii_digit()
                || (c == ',' && chars.get(i + 1).is_some_and(char::is_ascii_digit))
            {
                i += 1;
            } else if c == '.' && !seen_dot && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()
            {
                seen_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        let touches_letter = chars[..start]
            .last()
            .is_some_and(|c| c.is_ascii_alphabetic())
            || chars.get(i).is_some_and(|c| c.is_ascii_alphabetic());
        if !touches_letter {
            let literal: String = chars[start..i].iter().filter(|c| **c != ',').collect();
            if let Ok(v) = literal.parse::<f64>() {
                out.push(v);
            }
        }
    }
    out
}

/// Every `[text](path)` link of `text` whose target ends in `.rs`, workspace-relative.
///
/// Doc links are written from `docs/`, so one leading `../` is dropped; `CLAUDE.md` holds none of
/// the rows this matters for.
fn rust_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        let Some(close) = after.find(')') else { break };
        let target = &after[..close];
        if target.ends_with(".rs") {
            out.push(target.strip_prefix("../").unwrap_or(target).to_owned());
        }
        rest = &after[close..];
    }
    out
}

/// The cells of a markdown table row, outer pipes dropped and each cell trimmed.
fn table_cells(line: &str) -> Vec<&str> {
    line.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(str::trim)
        .collect()
}

/// Whether the line is a table's `|---|---|` separator.
fn is_separator_row(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|') && t.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
}

/// The line with every HTML comment taken out, to tell a marker that ends a line of prose from
/// one that stands on a line of its own.
fn without_comments(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(open) = rest.find("<!--") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 4..];
        match after.find("-->") {
            Some(close) => rest = &after[close + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Whether each line of the document sits inside a fenced code block.
///
/// A marker inside a fence is an example of the syntax, not a use of it — `docs/README.md`
/// documents all three markers — so the passes look for markers outside the fences only. A marker
/// placed *before* a fence still claims what is inside it, which is how the verdict-order diagram
/// of `docs/RESISTANCE.md` is marked.
fn fenced_lines(text: &str) -> Vec<bool> {
    let mut inside = false;
    text.lines()
        .map(|line| {
            if line.trim_start().starts_with("```") {
                inside = !inside;
                return true;
            }
            inside
        })
        .collect()
}

/// One marker found in a line: its body after `tag`, and the rest of the line behind it.
///
/// The tail is carried out of the scan rather than recovered afterwards by rebuilding the
/// marker's text. Rebuilding it meant a comment spelled with other spacing — `<!--count: x-->` —
/// matched nothing, leaving the tail empty, so a count marker silently read the *next* line's
/// first number and compared the claim against something unrelated.
struct Marker<'a> {
    body: &'a str,
    tail: &'a str,
}

/// Every HTML comment of `line` introduced by `tag`, e.g. `complete: `.
///
/// Inline code spans are left out: a marker written between backticks is being quoted, which is
/// what lets `docs/README.md` document the syntax.
fn markers_with_tails<'a>(line: &'a str, tag: &str) -> Vec<Marker<'a>> {
    let mut out = Vec::new();
    // Each odd piece of a backtick split is inside a code span. Scanning the pieces keeps the
    // borrow on `line`, and a tail that stops at the next backtick is no loss: a marker's number
    // never sits inside a code span.
    for piece in line.split('`').step_by(2) {
        let mut rest = piece;
        while let Some(open) = rest.find("<!--") {
            let after = &rest[open + 4..];
            let Some(close) = after.find("-->") else {
                break;
            };
            let body = after[..close].trim();
            if let Some(value) = body.strip_prefix(tag) {
                out.push(Marker {
                    body: value.trim(),
                    tail: &after[close + 3..],
                });
            }
            rest = &after[close + 3..];
        }
    }
    out
}

/// The bodies of [`markers_with_tails`], for the passes that do not need the tail.
fn markers<'a>(line: &'a str, tag: &str) -> Vec<&'a str> {
    markers_with_tails(line, tag)
        .into_iter()
        .map(|m| m.body)
        .collect()
}

// --- the workspace root ---------------------------------------------------------------

/// The workspace root, from which the documents' links are resolved.
fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tb-sequencing sits in the workspace")
        .to_path_buf()
}

// --- class 1: constants -----------------------------------------------------------------

/// A constant row's claim: this name, in this file, has these numbers.
struct ConstantClaim {
    line: usize,
    name: String,
    file: String,
    expected: Vec<f64>,
}

/// Expands the document's `_SUFFIX` shorthand: `PDF_MARGIN_L` / `_T` / `_B` names three constants.
///
/// A suffix with no name before it to grow from is left as written, so the row reports "defines
/// no `_T`" rather than dropping the name and checking nothing.
fn expand_name(name: &str, previous: Option<&str>) -> String {
    if let Some(suffix) = name.strip_prefix('_')
        && let Some(stem) = previous
            .and_then(|p| p.rsplit_once('_'))
            .map(|(stem, _)| stem)
    {
        return format!("{stem}_{suffix}");
    }
    name.to_owned()
}

/// The backticked constant names of a row's first cell, in order.
fn names_in_cell(cell: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in cell.split('`').skip(1).step_by(2) {
        let token = part.trim();
        let plausible = token.len() > 1
            && token
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if !plausible {
            continue;
        }
        let full = expand_name(token, out.last().map(String::as_str));
        out.push(full);
    }
    out
}

/// Reads every constant claim out of `docs/SEQUENCING_CONSTANTS.md`.
///
/// A table is read only if its header names a value column ("Value" or "Default"); that leaves out
/// the sequence, anchor, reference-file and static tables, whose first cell is not a numeric
/// constant row. The file of a row comes from its "Defined in" column, or — where the table has
/// none, as in §10's PDF layout — from the nearest heading carrying a `.rs` link.
fn constant_claims(text: &str, report: &mut Report) -> Vec<ConstantClaim> {
    let lines: Vec<&str> = text.lines().collect();
    let mut claims = Vec::new();
    let mut heading_file: Option<String> = None;
    let mut value_col: Option<usize> = None;
    let mut file_col: Option<usize> = None;
    let mut header_cols = 0;

    for (idx, raw) in lines.iter().enumerate() {
        let no = idx + 1;
        let line = raw.trim_end();

        if line.starts_with('#') {
            heading_file = rust_links(line).into_iter().next();
            value_col = None;
            file_col = None;
            continue;
        }
        if !line.trim_start().starts_with('|') {
            if line.trim().is_empty() {
                value_col = None;
                file_col = None;
            }
            continue;
        }
        if is_separator_row(line) {
            continue;
        }
        // A header row is the one followed by the separator.
        if lines.get(idx + 1).is_some_and(|l| is_separator_row(l)) {
            let cells = table_cells(line);
            header_cols = cells.len();
            value_col = cells
                .iter()
                .position(|c| c.eq_ignore_ascii_case("value") || c.eq_ignore_ascii_case("default"));
            file_col = cells
                .iter()
                .position(|c| c.eq_ignore_ascii_case("defined in"));
            continue;
        }
        let Some(value_col) = value_col else { continue };

        let cells = table_cells(line);
        // Cells are split on every `|`, so a pipe written inside one shifts every column after
        // it. Say so rather than read the wrong cell and pass.
        if cells.len() != header_cols {
            report.push(
                CONSTANTS_DOC,
                no,
                format!(
                    "the row has {} cells where the table's header has {header_cols}; a `|` \
                     inside a cell moves the \"Value\" and \"Defined in\" columns",
                    cells.len()
                ),
            );
            continue;
        }
        let Some(value_cell) = cells.get(value_col) else {
            continue;
        };
        let names = names_in_cell(cells.first().copied().unwrap_or_default());
        if names.is_empty() {
            continue;
        }
        let values = numbers_in(value_cell);
        if values.is_empty() {
            continue; // a prose value: "see the code", "Phred 20" is not in a named row
        }
        // The row's own name cell wins, then the "Defined in" column, then the heading. The
        // first is for the row that sits under one heading but names a constant defined
        // elsewhere, as §10's page size does: it comes from `alignment_pdf/canvas.rs`, not from
        // the *M. kansasii* module the heading links.
        let name_cell = cells.first().copied().unwrap_or_default();
        let files: Vec<String> = match rust_links(name_cell) {
            own if !own.is_empty() => own,
            _ => match file_col.and_then(|c| cells.get(c)) {
                Some(cell) => rust_links(cell),
                None => heading_file.iter().cloned().collect(),
            },
        };
        if files.is_empty() {
            continue; // no "Defined in" link and no heading to inherit one from
        }

        // Pair names, values and files. Three shapes cover the document; anything else is
        // reported rather than guessed at, since a wrong pairing is a false failure.
        if names.len() > 1 {
            if names.len() != values.len() {
                report.push(
                    CONSTANTS_DOC,
                    no,
                    format!(
                        "the row names {} constants but {} value(s); write one value per name",
                        names.len(),
                        values.len()
                    ),
                );
                continue;
            }
            for (name, value) in names.iter().zip(&values) {
                for file in &files {
                    claims.push(ConstantClaim {
                        line: no,
                        name: name.clone(),
                        file: file.clone(),
                        expected: vec![*value],
                    });
                }
            }
        } else if files.len() > 1 && values.len() == files.len() {
            for (file, value) in files.iter().zip(&values) {
                claims.push(ConstantClaim {
                    line: no,
                    name: names[0].clone(),
                    file: file.clone(),
                    expected: vec![*value],
                });
            }
        } else {
            for file in &files {
                claims.push(ConstantClaim {
                    line: no,
                    name: names[0].clone(),
                    file: file.clone(),
                    expected: values.clone(),
                });
            }
        }
    }
    claims
}

/// The numbers of a constant's definition in `source`, or `None` if it defines no such constant.
///
/// The right-hand side is what counts; where it holds no number the type annotation does, so
/// `const AA3: [&str; 20]` answers the row that calls it "20 three-letter codes".
fn defined_numbers(source: &str, name: &str) -> Option<Vec<f64>> {
    for keyword in ["const", "static"] {
        let needle = format!("{keyword} {name}:");
        let mut from = 0;
        while let Some(rel) = source[from..].find(&needle) {
            let at = from + rel;
            let before_ok = source[..at]
                .chars()
                .next_back()
                .is_none_or(|c| !is_word_char(c));
            if !before_ok {
                from = at + 1;
                continue;
            }
            let after = &source[at + needle.len()..];
            // No `=` behind this occurrence: it is not a definition — a mention inside a string
            // or a comment — so keep looking rather than giving up on the whole file.
            let Some(eq) = after.find('=') else {
                from = at + 1;
                continue;
            };
            let (annotation, rhs) = after.split_at(eq);
            // The value runs to the statement's `;`. The cap bounds the scan for a definition
            // that has none nearby, and is counted in characters so it cannot split one.
            let value: String = rhs[1..]
                .chars()
                .take_while(|c| *c != ';')
                .take(VALUE_SCAN_CHARS)
                .collect();
            let mut found = numbers_in(&value);
            if found.is_empty() {
                found = numbers_in(annotation);
            }
            return Some(found);
        }
    }
    None
}

/// Checks every constant row of `docs/SEQUENCING_CONSTANTS.md` against the file it names.
fn constants(text: &str, report: &mut Report) {
    let root = workspace_root();
    let mut sources: BTreeMap<String, Option<String>> = BTreeMap::new();
    for claim in constant_claims(text, report) {
        let source = sources
            .entry(claim.file.clone())
            .or_insert_with(|| std::fs::read_to_string(root.join(&claim.file)).ok());
        let Some(source) = source else {
            report.push(
                CONSTANTS_DOC,
                claim.line,
                format!(
                    "the \"Defined in\" link points at {}, which is not there",
                    claim.file
                ),
            );
            continue;
        };
        let Some(found) = defined_numbers(source, &claim.name) else {
            report.push(
                CONSTANTS_DOC,
                claim.line,
                format!("{} defines no `{}`", claim.file, claim.name),
            );
            continue;
        };
        // Compare the whole sequence where the two agree on how many numbers there are — an
        // array against an array — and otherwise only the first, since the code spells a duration
        // as `from_secs(12 * 60 * 60)` where the document says "12 h".
        let same = if found.len() == claim.expected.len() {
            found == claim.expected
        } else {
            found.first() == claim.expected.first()
        };
        if !same {
            let show = |v: &[f64]| {
                v.iter()
                    .map(|n| {
                        if n.fract() == 0.0 {
                            format!("{n:.0}")
                        } else {
                            n.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            report.push(
                CONSTANTS_DOC,
                claim.line,
                format!(
                    "`{}` in {} is {}, the row says {}",
                    claim.name,
                    claim.file,
                    show(&found),
                    show(&claim.expected)
                ),
            );
        }
    }
}

// --- class 2: counts ---------------------------------------------------------------------

/// One catalogue row, as the counts read it.
struct CatalogueRow<'a> {
    gene: &'a str,
    mutation: &'a str,
    confidence: &'a str,
}

/// The WHO catalogue's rows. The file has no quoted fields in the columns these counts read.
fn catalogue_rows() -> Vec<CatalogueRow<'static>> {
    MUTATIONS_CSV
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut f = line.split(',');
            Some(CatalogueRow {
                gene: f.next()?,
                mutation: f.next()?,
                confidence: {
                    let mut rest = f.skip(3);
                    rest.next()?
                },
            })
        })
        .collect()
}

/// What a `<!-- count: … -->` marker can ask for. Each is a count over the repository's own data;
/// a count over anything outside it — NCBI's records, RefSeq's coding sequences — cannot be
/// pinned without the network and carries no marker.
///
/// The first eight are keyed on a catalogue gene, the last on a repository-relative path.
/// [`every_count_kind_earns_its_place`](tests::every_count_kind_earns_its_place) holds this list
/// against the markers, so a kind no document uses is removed rather than left unexercised.
const COUNT_KINDS: [&str; 9] = [
    "rows",
    "variants",
    "graded",
    "graded-frameshift",
    "graded-stop",
    "graded-lof-named",
    "graded-missense",
    "confidence",
    "tsv-rows",
];

/// The `tsv-rows` count of a committed table: its data rows, the header and blank lines left out.
///
/// The path is repository-relative and may not climb out of it, so a marker cannot be pointed at
/// the machine's own files.
fn tsv_rows(path: &str) -> Option<usize> {
    if path.split(['/', '\\']).any(|part| part == "..") {
        return None;
    }
    let text = std::fs::read_to_string(workspace_root().join(path)).ok()?;
    let lines = text.lines().filter(|l| !l.trim().is_empty()).count();
    Some(lines.saturating_sub(1))
}

/// The number a marker's key asks for: `<kind> <key> [label]`, where the key is a catalogue gene
/// or, for `tsv-rows`, a repository-relative path.
fn marked_count(kind: &str, key: &str, label: &str) -> Option<usize> {
    if kind == "tsv-rows" {
        tsv_rows(key)
    } else {
        catalogue_count(kind, key, label)
    }
}

/// A count over the WHO catalogue, for one gene.
fn catalogue_count(kind: &str, gene: &str, label: &str) -> Option<usize> {
    let rows = catalogue_rows();
    let of_gene = || rows.iter().filter(|r| r.gene == gene);
    // A mutation listed for several drugs is one variant, counted once.
    let distinct = |keep: &dyn Fn(&CatalogueRow<'_>) -> bool| -> usize {
        of_gene()
            .filter(|r| keep(r))
            .map(|r| r.mutation)
            .collect::<BTreeSet<_>>()
            .len()
    };
    let graded = |r: &CatalogueRow<'_>| confidence_rank(r.confidence) < RESISTANT_RANK_BELOW;
    let shaped = |r: &CatalogueRow<'_>, want: MutationShape| {
        graded(r) && MutationShape::of(r.mutation) == want
    };
    match kind {
        "rows" => Some(of_gene().count()),
        "variants" => Some(distinct(&|_| true)),
        "graded" => Some(distinct(&graded)),
        "graded-frameshift" => Some(distinct(&|r| shaped(r, MutationShape::Frameshift))),
        "graded-stop" => Some(distinct(&|r| shaped(r, MutationShape::Stop))),
        "graded-lof-named" => Some(distinct(&|r| {
            graded(r)
                && matches!(
                    MutationShape::of(r.mutation),
                    MutationShape::Frameshift | MutationShape::Stop
                )
        })),
        "graded-missense" => Some(distinct(&|r| shaped(r, MutationShape::Missense))),
        "confidence" => Some(distinct(&|r| r.confidence == label)),
        _ => None,
    }
}

/// What a catalogue row's mutation column names, as far as the counts need to tell them apart.
///
/// An enum rather than a string, so a kind cannot be compared against a misspelling and quietly
/// count nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MutationShape {
    /// `p.Xxx123fs`: a frameshift at a named codon.
    Frameshift,
    /// `p.Xxx123*`: a premature stop at a named codon.
    Stop,
    /// `p.Xxx123Yyy`: one residue for another.
    Missense,
    /// `frameshift_variant`, `start_lost`, `p.Met1?` and the rest: a class or a nucleotide row,
    /// named by neither codon nor residue.
    Other,
}

impl MutationShape {
    fn of(mutation: &str) -> Self {
        if mutation.ends_with("fs") {
            Self::Frameshift
        } else if mutation.ends_with('*') {
            Self::Stop
        } else if mutation.starts_with("p.") && !mutation.ends_with('?') {
            Self::Missense
        } else {
            Self::Other
        }
    }
}

/// The number a count marker introduces: the first number after it on the same line, or — where
/// the marker ends the line, as it does in a wrapped paragraph — the first on the next.
///
/// Numbers up to twenty may be written as words, since "nine literature rows" is how the
/// documents read and padding them into digits to suit a checker is the wrong trade.
fn number_after(rest: &str, next_line: Option<&str>) -> Option<f64> {
    const WORDS: [&str; 21] = [
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
        "eleven",
        "twelve",
        "thirteen",
        "fourteen",
        "fifteen",
        "sixteen",
        "seventeen",
        "eighteen",
        "nineteen",
        "twenty",
    ];
    for text in [rest].into_iter().chain(next_line) {
        if text.trim().is_empty() {
            continue;
        }
        if let Some(n) = numbers_in(text).first() {
            return Some(*n);
        }
        if let Some(word) = text.split_whitespace().next() {
            let word = word.trim_matches(|c: char| !c.is_ascii_alphabetic());
            if let Some(i) = WORDS.iter().position(|w| w.eq_ignore_ascii_case(word)) {
                #[allow(clippy::cast_precision_loss)]
                return Some(i as f64);
            }
        }
        return None;
    }
    None
}

/// Checks every `<!-- count: … -->` marker of one document.
fn counts(file: &str, text: &str, report: &mut Report, used: &mut BTreeSet<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let fenced = fenced_lines(text);
    for (idx, line) in lines.iter().enumerate() {
        if fenced[idx] {
            continue;
        }
        let no = idx + 1;
        for marker in markers_with_tails(line, "count:") {
            let key = marker.body;
            let mut parts = key.split_whitespace();
            let (Some(kind), Some(gene)) = (parts.next(), parts.next()) else {
                report.push(file, no, format!("`count: {key}` names no kind and gene"));
                continue;
            };
            let label = parts.collect::<Vec<_>>().join(" ");
            let Some(expected) = marked_count(kind, gene, &label) else {
                report.push(
                    file,
                    no,
                    format!("`count: {key}` asks for an unknown count"),
                );
                continue;
            };
            used.insert(key.to_owned());
            // The number the marker introduces: what follows it on the line, and then the next
            // line, for a marker that ends one.
            let Some(written) = number_after(marker.tail, lines.get(idx + 1).copied()) else {
                report.push(
                    file,
                    no,
                    format!("`count: {key}` introduces no number; it marks the number after it"),
                );
                continue;
            };
            #[allow(clippy::cast_precision_loss)]
            if (written - expected as f64).abs() > f64::EPSILON {
                report.push(
                    file,
                    no,
                    format!("`{key}` is {expected}, the text says {written:.0}"),
                );
            }
        }
    }
}

// --- class 3: completeness -----------------------------------------------------------------

/// Whether the line opens a block of its own rather than continuing the one before it: a list
/// item, a table row, a heading or a quote.
fn opens_a_block(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("- ")
        || t.starts_with("* ")
        || t.starts_with('|')
        || t.starts_with('#')
        || t.starts_with("> ")
        || t.split_once(". ")
            .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The lines a marker on `line_no` claims, as one string.
///
/// A marker **inline at the end of a line** claims that line and the lines that wrap it — one
/// bullet of a tight list, one paragraph, one table row. A marker **on a line of its own** claims
/// the block that follows it. Inline is what a list and a table need, since an HTML comment on
/// its own line between two bullets ends the list and inside a table breaks it; on its own line
/// reads better before a paragraph.
fn marked_block(lines: &[&str], line_no: usize, marker_line_has_prose: bool) -> String {
    let mut start = if marker_line_has_prose {
        line_no
    } else {
        line_no + 1
    };
    // An inline marker ends the item it claims, which may have begun on an earlier line: walk
    // back over the lines a bullet or a paragraph wraps onto.
    if marker_line_has_prose {
        while start > 0
            && lines.get(start).is_some_and(|l| !opens_a_block(l))
            && lines[start - 1].trim() != ""
        {
            start -= 1;
        }
    }
    let mut block: Vec<&str> = Vec::new();
    for (offset, line) in lines[start.min(lines.len())..].iter().enumerate() {
        if line.trim().is_empty() {
            break;
        }
        if offset > 0 && opens_a_block(line) {
            break;
        }
        block.push(line);
        // A table row is a block of its own; its neighbours are separate claims.
        if offset == 0 && line.trim_start().starts_with('|') {
            break;
        }
    }
    block.join("\n")
}

/// Checks every `<!-- complete: … -->` marker of one document.
fn completeness(file: &str, text: &str, report: &mut Report) {
    let lines: Vec<&str> = text.lines().collect();
    let fenced = fenced_lines(text);
    for (idx, line) in lines.iter().enumerate() {
        if fenced[idx] {
            continue;
        }
        let no = idx + 1;
        for marker in markers(line, "complete:") {
            // `complete: <Family>` claims the block the marker sits in or introduces;
            // `complete: <Family> section` claims everything down to the next heading, for a
            // family whose members are spread over several tables and paragraphs.
            let (family, whole_section) = match marker.split_once(char::is_whitespace) {
                Some((head, tail)) if tail.trim() == "section" => (head, true),
                _ => (marker, false),
            };
            let Some(members) = family_members(family) else {
                report.push(
                    file,
                    no,
                    format!("`complete: {family}` names no family this module knows"),
                );
                continue;
            };
            let inline = !without_comments(line)
                .trim()
                .trim_matches('|')
                .trim()
                .is_empty();
            let block = if whole_section {
                lines[idx + 1..]
                    .iter()
                    .take_while(|l| !l.starts_with('#'))
                    .copied()
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                marked_block(&lines, idx, inline)
            };
            if block.trim().is_empty() {
                report.push(file, no, format!("`complete: {family}` marks nothing"));
                continue;
            }
            let missing: Vec<&str> = members
                .iter()
                .map(String::as_str)
                .filter(|m| !contains_word(&block, m))
                .collect();
            if !missing.is_empty() {
                report.push(
                    file,
                    if inline { no } else { no + 1 },
                    format!(
                        "the list is marked complete for {family} but does not name {}",
                        missing.join(", ")
                    ),
                );
            }
        }
    }
}

// --- class 5's replacement: the head line ------------------------------------------------------

/// The line under a document's title: the first non-blank line after a first line that is a `# `
/// heading, with its 1-based number. `None` if the document opens with anything else.
fn head_line(text: &str) -> Option<(usize, &str)> {
    let mut lines = text.lines().enumerate();
    let (_, title) = lines.find(|(_, l)| !l.trim().is_empty())?;
    if !title.starts_with("# ") {
        return None;
    }
    lines
        .find(|(_, l)| !l.trim().is_empty())
        .map(|(idx, l)| (idx + 1, l.trim()))
}

/// Whether `value` is a `YYYY-MM-DD` date. The year and the day are not weighed against each
/// other, and the date is never compared with today.
fn is_date(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
        && (1..=12).contains(&parts[1].parse::<u32>().unwrap_or(0))
        && (1..=31).contains(&parts[2].parse::<u32>().unwrap_or(0))
}

/// Whether the body of a dated line parses: `not yet`, or `YYYY-MM-DD, at commit <hash>` with a
/// short hash of 7 to 12 lower-case hex digits, as `git rev-parse --short` writes it.
fn is_dated_body(body: &str) -> bool {
    if body == "not yet" {
        return true;
    }
    let Some((date, commit)) = body.split_once(", at commit ") else {
        return false;
    };
    is_date(date)
        && (7..=12).contains(&commit.len())
        && commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks that an audited document's title is followed by its dated line, in one of the two forms
/// of [`docs/agents/doc-audit.md`](../../../docs/agents/doc-audit.md) §4:
///
/// - `_Read against the code: not yet._`
/// - `_Read against the code: 2027-01-03, at commit abc1234._`
///
/// It never checks that the date is recent, and must not be made to: the audit procedure
/// (`docs/agents/doc-audit.md`) writes the line, and a check that goes red because nobody has
/// read a page lately is a check that gets turned off, taking the three working classes with it.
fn dated_line(file: &str, text: &str, report: &mut Report) {
    let Some((no, line)) = head_line(text) else {
        report.push(
            file,
            1,
            "the document does not open with a `# ` title followed by \
             `_Read against the code: …._`",
        );
        return;
    };
    let body = line
        .strip_prefix("_Read against the code: ")
        .and_then(|rest| rest.strip_suffix("._"));
    if !body.is_some_and(is_dated_body) {
        report.push(
            file,
            no,
            format!(
                "the line under the title is not `_Read against the code: not yet._` or \
                 `_Read against the code: YYYY-MM-DD, at commit abc1234._`: {line}"
            ),
        );
    }
}

/// Checks that a historical record's title is followed by
/// `_Historical record of <what>, <YYYY-MM-DD>; not kept in step with the code._`, the one thing
/// such a document is held to, and that it carries no `count` or `complete` marker: no pass runs
/// over it, so a marker there would claim a check nobody makes.
fn historical_line(file: &str, text: &str, report: &mut Report) {
    const FORM: &str =
        "`_Historical record of <what>, <YYYY-MM-DD>; not kept in step with the code._`";
    let fenced = fenced_lines(text);
    for (idx, line) in text.lines().enumerate() {
        if !fenced[idx]
            && (!markers(line, "count:").is_empty() || !markers(line, "complete:").is_empty())
        {
            report.push(
                file,
                idx + 1,
                "a historical record is not checked against the code, so it carries no marker",
            );
        }
    }
    let Some((no, line)) = head_line(text) else {
        report.push(
            file,
            1,
            format!("the document does not open with a `# ` title followed by {FORM}"),
        );
        return;
    };
    let ok = line
        .strip_prefix("_Historical record of ")
        .and_then(|rest| rest.strip_suffix("; not kept in step with the code._"))
        .and_then(|body| body.rsplit_once(", "))
        .is_some_and(|(what, date)| !what.trim().is_empty() && is_date(date));
    if !ok {
        report.push(
            file,
            no,
            format!("the line under the title is not {FORM}: {line}"),
        );
    }
}

// --- the whole check -------------------------------------------------------------------

/// Runs every pass over every audited document, returning the failure message and the count keys
/// the documents actually used.
fn check() -> (Option<String>, BTreeSet<String>) {
    let mut report = Report::default();
    let mut used = BTreeSet::new();
    for (file, text) in AUDITED {
        dated_line(file, text, &mut report);
        completeness(file, text, &mut report);
        counts(file, text, &mut report, &mut used);
        if *file == CONSTANTS_DOC {
            constants(text, &mut report);
        }
    }
    for (file, text) in HISTORICAL {
        historical_line(file, text, &mut report);
    }
    (report.into_message(), used)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one test: every class, every document, every problem at once.
    #[test]
    fn documentation_matches_the_code() {
        if let (Some(message), _) = check() {
            panic!("{message}");
        }
    }

    /// Every count kind is asked for by some document, and the markers still parse. A kind
    /// nothing uses is a mechanism with no claim behind it: delete it, or mark the claim it was
    /// written for. The floor is the counts pass's guard against becoming a silent no-op, as
    /// [`the_constants_pass_reads_the_table`] is the constants pass's.
    #[test]
    fn every_count_kind_earns_its_place() {
        let (_, used) = check();
        assert!(
            used.len() >= 8,
            "only {} count marker key(s) parsed; the marker syntax has probably changed",
            used.len()
        );
        let kinds: BTreeSet<&str> = used
            .iter()
            .filter_map(|key| key.split_whitespace().next())
            .collect();
        let unused: Vec<&str> = COUNT_KINDS
            .into_iter()
            .filter(|k| !kinds.contains(k))
            .collect();
        assert!(
            unused.is_empty(),
            "no document asks for these count kinds: {}",
            unused.join(", ")
        );
    }

    /// A page under `docs/` is exactly one of audited, historical or generated: otherwise a new
    /// document would quietly escape all four classes and the head line.
    #[test]
    fn every_markdown_document_is_classified() {
        let root = workspace_root();
        let mut unclassified = Vec::new();
        for entry in std::fs::read_dir(root.join("docs")).expect("the docs folder") {
            let path = entry.expect("a docs entry").path();
            if path.extension().is_none_or(|e| e != "md") {
                continue;
            }
            let name = format!(
                "docs/{}",
                path.file_name().expect("a file name").to_string_lossy()
            );
            let kinds = usize::from(AUDITED.iter().any(|(f, _)| *f == name))
                + usize::from(HISTORICAL.iter().any(|(f, _)| *f == name))
                + usize::from(GENERATED.contains(&name.as_str()));
            if kinds != 1 {
                unclassified.push(name);
            }
        }
        assert!(
            unclassified.is_empty(),
            "these documents are not exactly one of audited, historical or generated; add each \
             to AUDITED (with `_Read against the code: not yet._` under its title), HISTORICAL \
             (with `_Historical record of <what>, <date>; not kept in step with the code._`) or \
             GENERATED, and to one only. The audited scope is {AUDITED_SCOPE}; see AUDITED_SCOPE \
             for what sits outside it and why:\n  {}",
            unclassified.join("\n  ")
        );
    }

    /// Whole-word, case-insensitive matching is what lets one marker cover the variant, the gene
    /// and the module spellings without a table of them.
    #[test]
    fn gene_names_match_every_spelling_and_nothing_else() {
        assert!(contains_word("the pncA call", "PncA"));
        assert!(contains_word("parsed by pnca.rs", "PncA"));
        assert!(contains_word("`PncA`,", "PncA"));
        assert!(contains_word("read pncA-Ber", "PncA"));
        assert!(!contains_word("the pncAx gene", "PncA"));
        assert!(!contains_word("rv06789", "Rv0678"));
        assert!(contains_word("Rv0678 / mmpR5", "Rv0678"));
    }

    /// A digit run touching a letter is part of a word, not a value: this is what keeps "A4
    /// landscape" from counting as a third value against two names.
    #[test]
    fn numbers_leave_out_digits_inside_words() {
        assert_eq!(numbers_in("297 × 210 (A4 landscape)"), vec![297.0, 210.0]);
        assert_eq!(numbers_in("1,055 rows"), vec![1055.0]);
        assert_eq!(numbers_in("0.80"), vec![0.80]);
        assert_eq!(numbers_in("p.Met1?"), Vec::<f64>::new());
        assert_eq!(numbers_in("hsp65 and 23S"), Vec::<f64>::new());
        assert_eq!(numbers_in("20 three-letter codes"), vec![20.0]);
        assert_eq!(numbers_in("426–452"), vec![426.0, 452.0]);
    }

    /// The `_SUFFIX` shorthand of `PDF_MARGIN_L` / `_T` / `_B`.
    #[test]
    fn suffix_shorthand_names_the_whole_constant() {
        assert_eq!(
            names_in_cell("`PDF_MARGIN_L` / `_T` / `_B`"),
            vec!["PDF_MARGIN_L", "PDF_MARGIN_T", "PDF_MARGIN_B"]
        );
        assert_eq!(
            names_in_cell("`PDF_PAGE_W` × `PDF_PAGE_H`"),
            vec!["PDF_PAGE_W", "PDF_PAGE_H"]
        );
        assert_eq!(
            names_in_cell("*(literal)* minimum quality"),
            Vec::<String>::new()
        );
        assert_eq!(names_in_cell("`pdf_col_headers()`"), Vec::<String>::new());
    }

    /// The right-hand side carries the value; the type annotation answers for an array of strings.
    #[test]
    fn a_constants_numbers_come_from_its_value() {
        let src = "const PDF_COL_X: [f32; 6] = [0.0, 60.0, 75.0, 125.0, 175.0, 193.0];";
        assert_eq!(
            defined_numbers(src, "PDF_COL_X"),
            Some(vec![0.0, 60.0, 75.0, 125.0, 175.0, 193.0])
        );
        let src = "pub(super) const AA3: [&str; 20] = [\n \"Ala\",\n];";
        assert_eq!(defined_numbers(src, "AA3"), Some(vec![20.0]));
        let src = "pub const POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);";
        assert_eq!(
            defined_numbers(src, "POLL_INTERVAL"),
            Some(vec![15.0, 60.0])
        );
        assert_eq!(defined_numbers(src, "LIST_TIMEOUT"), None);
    }

    /// The counts are over the repository's own catalogue, so they can be stated exactly.
    #[test]
    fn catalogue_counts_answer_their_keys() {
        assert_eq!(catalogue_count("rows", "Rv0678", ""), Some(461));
        assert_eq!(catalogue_count("rows", "mmpR5", ""), Some(9));
        assert_eq!(catalogue_count("graded", "tlyA", ""), Some(71));
        assert_eq!(catalogue_count("unknown-kind", "tlyA", ""), None);
    }

    /// The constants pass must not quietly become a no-op. A broken header or a renamed column
    /// would leave it checking nothing at all and reporting no problem, which is the one failure
    /// mode a green test cannot show. The floor is deliberately well below the ~90 claims the
    /// document yields today: it guards the mechanism, and is not a second copy of the table.
    #[test]
    fn the_constants_pass_reads_the_table() {
        let text = AUDITED
            .iter()
            .find(|(f, _)| *f == CONSTANTS_DOC)
            .expect("the constants document is audited")
            .1;
        let mut report = Report::default();
        let claims = constant_claims(text, &mut report);
        let names: BTreeSet<&str> = claims.iter().map(|c| c.name.as_str()).collect();
        assert!(
            claims.len() > 60 && names.len() > 40,
            "the constants pass found only {} claim(s) over {} name(s); the table's shape has \
             probably changed",
            claims.len(),
            names.len()
        );
    }

    /// What a drifted row, a renamed constant and a by-name collision each look like. The last
    /// is the reason the claims are keyed on (file, name): `UPSTREAM_FLANK` is 50 in `pnca.rs`
    /// and 1,000 in `inha.rs`, and a checker that knew only the name would call one of them wrong.
    #[test]
    fn a_drifted_row_is_reported_and_a_collision_is_not() {
        let doc = "\
# Fixture

| Name | Value | Defined in | Meaning |
|---|---|---|---|
| `UPSTREAM_FLANK` | 50 bp | [pnca.rs](../tb-sequencing/src/pnca.rs) | right |
| `UPSTREAM_FLANK` | 1,000 bp | [inha.rs](../tb-sequencing/src/inha.rs) | right |
| `UPSTREAM_FLANK` | 7 bp | [katg.rs](../tb-sequencing/src/katg.rs) | drifted |
| `NO_SUCH_CONSTANT` | 3 | [katg.rs](../tb-sequencing/src/katg.rs) | renamed or gone |
";
        let mut report = Report::default();
        constants(doc, &mut report);
        let found: Vec<&str> = report.problems.iter().map(|p| p.what.as_str()).collect();
        assert_eq!(found.len(), 2, "unexpected problems: {found:?}");
        assert!(
            found[0].contains("`UPSTREAM_FLANK`") && found[0].contains("is 600, the row says 7"),
            "{found:?}"
        );
        assert!(
            found[1].contains("defines no `NO_SUCH_CONSTANT`"),
            "{found:?}"
        );
    }

    /// A list marked complete must name every member, and the failure names the ones it misses
    /// rather than only saying that one is missing.
    #[test]
    fn a_marked_list_must_name_every_gene() {
        let doc = "\
# Fixture

<!-- complete: CdsGene -->
The engine is shared by pncA, inhA, katG, Rv0678, atpE, ethA, ddn,
embB and gyrA.

<!-- complete: NotAFamily -->
Anything.
";
        let mut report = Report::default();
        completeness("fixture.md", doc, &mut report);
        let found: Vec<&str> = report.problems.iter().map(|p| p.what.as_str()).collect();
        assert_eq!(found.len(), 2, "unexpected problems: {found:?}");
        assert!(found[0].ends_with("does not name RpsL, TlyA"), "{found:?}");
        assert!(found[1].contains("names no family"), "{found:?}");
    }

    /// A marker claims one bullet of a tight list or one table row, not everything after it.
    /// Without that, one marker in `CLAUDE.md` would cover twenty bullets and pass on any of
    /// them, and the per-list granularity the class rests on would be gone.
    #[test]
    fn a_marker_claims_one_item_not_the_whole_list() {
        let doc = "\
# Fixture

- a bullet naming pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL
  and tlyA. <!-- complete: CdsGene -->
- a bullet naming nothing at all.

| a | b |
|---|---|
| pncA, inhA, katG, Rv0678, atpE, ethA | ddn, embB, gyrA, rpsL, tlyA | <!-- complete: CdsGene -->
| nothing | here |
";
        let mut report = Report::default();
        completeness("fixture.md", doc, &mut report);
        assert!(
            report.problems.is_empty(),
            "{:?}",
            report
                .problems
                .iter()
                .map(|p| format!("{}: {}", p.line, p.what))
                .collect::<Vec<_>>()
        );
        // The second bullet is outside both blocks, so it is never asked to name anything.
        let doc = doc.replace("and tlyA.", "and nothing.");
        let mut report = Report::default();
        completeness("fixture.md", &doc, &mut report);
        assert_eq!(report.problems.len(), 1);
        assert!(report.problems[0].what.ends_with("does not name TlyA"));
    }

    /// Like [`the_constants_pass_reads_the_table`], a floor against the pass quietly becoming a
    /// no-op: a marker syntax that stopped being recognised would report nothing and pass. The
    /// floors sit well under what the documents carry today and are not a copy of any list.
    #[test]
    fn the_marker_and_dated_line_passes_reach_every_document() {
        let marked = AUDITED
            .iter()
            .filter(|(_, text)| text.contains("complete: CdsGene"))
            .count();
        let markers_found: usize = AUDITED
            .iter()
            .map(|(_, text)| {
                text.lines()
                    .map(|l| markers(l, "complete:").len())
                    .sum::<usize>()
            })
            .sum();
        assert!(
            marked >= 6 && markers_found >= 18,
            "only {markers_found} complete-marker(s) over {marked} document(s); the marker \
             syntax has probably changed"
        );
        for (file, text) in AUDITED {
            let mut report = Report::default();
            dated_line(file, text, &mut report);
            assert!(
                report.problems.is_empty(),
                "{file} has no usable dated line"
            );
        }
        for (file, text) in HISTORICAL {
            let mut report = Report::default();
            historical_line(file, text, &mut report);
            assert!(
                report.problems.is_empty(),
                "{file} has no usable historical-record line"
            );
        }
    }

    /// How many problems one head-line pass reports for a document.
    fn problems(pass: fn(&str, &str, &mut Report), text: &str) -> usize {
        let mut report = Report::default();
        pass("doc.md", text, &mut report);
        report.problems.len()
    }

    /// The two forms of `docs/agents/doc-audit.md` §4 parse, directly under the title; the old
    /// HTML comment, a malformed date or commit, and a line further down do not.
    #[test]
    fn the_dated_line_reads_in_two_forms_and_no_other() {
        for good in [
            "# T\n\n_Read against the code: not yet._\n\nBody.\n",
            "# T\n\n_Read against the code: 2027-01-03, at commit abc1234._\n",
            "# T\n\n_Read against the code: 2027-01-03, at commit 0123456789ab._\n",
        ] {
            assert_eq!(problems(dated_line, good), 0, "refused: {good:?}");
        }
        for bad in [
            "# T\n\n<!-- read against the code: 2026-12-29 -->\n",
            "# T\n\n_Read against the code: 2027-13-03, at commit abc1234._\n",
            "# T\n\n_Read against the code: 2027-01-03._\n",
            "# T\n\n_Read against the code: 2027-01-03, at commit abc12._\n",
            "# T\n\n_Read against the code: 2027-01-03, at commit 0123456789abc._\n",
            "# T\n\n_Read against the code: 2027-01-03, at commit abcdefg._\n",
            "# T\n\n_Read against the code: not yet_\n",
            "# T\n\nA paragraph first.\n\n_Read against the code: not yet._\n",
            "No title\n\n_Read against the code: not yet._\n",
            "# T\n\n_Historical record of a plan, 2026-12-14; not kept in step with the code._\n",
        ] {
            assert_eq!(problems(dated_line, bad), 1, "accepted: {bad:?}");
        }
    }

    /// A historical record names what it records and when, and carries no marker, since no pass
    /// would hold one to the code.
    #[test]
    fn a_historical_record_names_what_and_when() {
        const GOOD: &str =
            "# T\n\n_Historical record of the plan, 2026-12-14; not kept in step with the code._\n";
        assert_eq!(problems(historical_line, GOOD), 0);
        assert_eq!(
            problems(
                historical_line,
                &format!("{GOOD}\n```\n<!-- count: rows pncA -->1\n```\n")
            ),
            0,
            "a fenced marker is an example, not a marker"
        );
        for bad in [
            "# T\n\n_Read against the code: not yet._\n".to_owned(),
            "# T\n\n_Historical record of the plan; not kept in step with the code._\n".to_owned(),
            "# T\n\n_Historical record of , 2026-12-14; not kept in step with the code._\n"
                .to_owned(),
            "# T\n\n_Historical record of the plan, 2026-12-14._\n".to_owned(),
            format!("{GOOD}\nThe <!-- count: rows pncA -->5 rows.\n"),
            format!("{GOOD}\n- pncA, katG <!-- complete: CdsGene -->\n"),
        ] {
            assert_eq!(problems(historical_line, &bad), 1, "accepted: {bad:?}");
        }
    }

    /// The ignored tests are read from the sources, not from a list here — a second copy of the
    /// list would drift the way the two deleted counts did.
    #[test]
    fn the_ignored_tests_are_read_from_the_sources() {
        let found = ignored_tests();
        assert!(
            found.len() >= 9,
            "only {} ignored test(s) found: {found:?}",
            found.len()
        );
        for expected in [
            "microsynth_live",
            "export_real_files",
            "tbprofiler_live_results_db",
        ] {
            assert!(found.iter().any(|f| f == expected), "{expected} is missing");
        }
    }

    /// A marker inside backticks or a fence is an example of the syntax, not a use of it. Without
    /// this, `docs/README.md` could not document the markers at all.
    #[test]
    fn a_quoted_marker_is_not_a_marker() {
        assert_eq!(
            markers("<!-- complete: CdsGene -->", "complete:"),
            ["CdsGene"]
        );
        assert!(markers("write `<!-- complete: CdsGene -->` at the end", "complete:").is_empty());
        let doc = "text\n```markdown\n<!-- complete: CdsGene -->\n```\ntext\n";
        assert_eq!(fenced_lines(doc), vec![false, true, true, true, false]);
        let mut report = Report::default();
        completeness("fixture.md", doc, &mut report);
        assert!(report.problems.is_empty());
    }

    /// A count marker binds to its number however the comment is spaced. The tail is carried out
    /// of the scan for this reason: when it was recovered afterwards by rebuilding the marker's
    /// text, `<!--count: rows mmpR5-->` matched nothing, the tail came back empty, and the check
    /// silently compared the claim against the *next* line's first number.
    #[test]
    fn a_count_binds_to_its_number_whatever_the_spacing() {
        for line in [
            "the <!-- count: rows mmpR5 -->nine rows",
            "the <!--count: rows mmpR5-->nine rows",
            "the <!--   count: rows mmpR5   -->nine rows",
        ] {
            let found = markers_with_tails(line, "count:");
            assert_eq!(found.len(), 1, "{line}");
            assert_eq!(found[0].body, "rows mmpR5", "{line}");
            assert_eq!(number_after(found[0].tail, None), Some(9.0), "{line}");
        }
        // A marker whose number is on the next line still finds it; one whose line holds no
        // number must not silently reach past a line that does.
        let doc = "<!-- count: rows mmpR5 -->\nnine rows\n";
        let mut report = Report::default();
        let mut used = BTreeSet::new();
        counts("fixture.md", doc, &mut report, &mut used);
        assert!(report.problems.is_empty(), "{:?}", report.problems.len());
    }

    /// A `const NAME:` with no `=` behind it — a mention in a string or a comment — must not hide
    /// the real definition further down the file.
    #[test]
    fn a_mention_does_not_hide_the_definition() {
        let src = "// see `const BLOCK:` above\npub const BLOCK: usize = 80;";
        assert_eq!(defined_numbers(src, "BLOCK"), Some(vec![80.0]));
    }

    /// Any signature line yields the test's name, whatever stands in front of `fn` and however
    /// many attributes precede it. A dropped name is a test no document has to mention.
    #[test]
    fn every_signature_shape_yields_its_name() {
        assert_eq!(signature_name("    fn plain() {"), Some("plain"));
        assert_eq!(signature_name("pub async fn remote() {"), Some("remote"));
        assert_eq!(
            signature_name("    pub(super) fn inner(a: u8) {"),
            Some("inner")
        );
        assert_eq!(signature_name("fn generic<T>(x: T) {"), Some("generic"));
        assert_eq!(signature_name("    #[test]"), None);
        assert_eq!(signature_name("    /// A doc comment."), None);
        assert_eq!(signature_name("let fn_like = 1;"), None);
    }

    /// A count marker may introduce a number written as a word.
    #[test]
    fn a_count_may_be_written_as_a_word() {
        assert_eq!(number_after(" nine literature rows", None), Some(9.0));
        assert_eq!(number_after(" 461 rows", None), Some(461.0));
        assert_eq!(number_after("", Some("two missense rows")), Some(2.0));
    }
}
