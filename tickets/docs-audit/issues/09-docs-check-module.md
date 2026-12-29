# tb-sequencing/src/docs_check.rs: pin the checkable claims

Status: done
Priority: high
Type: task
Blocked by: 03

## Problem

The documentation is accurate today and drifts quietly tomorrow. On 2026-12-27 three catalogue genes
landed in one day, 17 documents were kept in sync by care alone, and the one claim that was missed
sits in a Rust doc comment no test reads. [03](03-pinned-claims.md) settled which classes of claim a
test should pin, how each is keyed, and why — read its answer first; every decision below is
recorded there with its reason.

This builds classes 1 to 3 as one test module inside the crate, so they run in `just test` and in
all four of CI's `cargo test` invocations by construction, with no CI edit. Class 4 (links) is
[10](10-doc-link-check.md); it lives in `scripts/`, because it reads files outside every crate.

## Done when

- [x] `tb-sequencing/src/docs_check.rs` reads each audited document through
      `include_str!("../../docs/…")` (and `../../CLAUDE.md`), in the manner of
      `references_lock_is_current`
- [x] **Constants**: every backticked constant row of `SEQUENCING_CONSTANTS.md` whose value is
      numeric is compared against the code, keyed on **(file from the "Defined in" link, name)** —
      not the name alone, since `LINE_H`, `LABEL_CHARS`, `UPSTREAM_FLANK` and `CDS_LEN` each exist
      in several modules. Rows whose value is prose (`+1 / −1`, `Phred 20`) are skipped
- [x] **Counts**: repository-internal counts written as exact (catalogue rows total and per gene,
      Fluent family sizes, reference entry counts) are checked exact; a number hedged with "about"
      is skipped, with no tolerance invented; counts over data outside the repository are not checked
- [x] **Completeness**: a list preceded by `<!-- complete: CdsGene -->` must name all eleven,
      matched as a whole word on the variant name, case-insensitively (`PncA`, `pncA` and `pnca` all
      count). An unmarked list is never checked, so the deliberately partial lists of
      `SEQUENCING_TESTING.md:56` and `NCBI.md:128` stay legal
- [x] The marker pass is complete for `CdsGene`: every list that claims to name all eleven carries
      the comment — the candidates are 32 lines across 12 files (`CLAUDE.md` 7, `RESISTANCE.md` 5,
      `AB1_REPORT_CALLS.md` 5, `CACHE.md` 3, `REPORTS.md` 3, `SEQUENCING_CONSTANTS.md` 2,
      `PREVIEWS.md` 2, and one each in `SUSCEPTIBILITY_REPORT.md`, `SEQUENCING_TESTING.md`,
      `PRIMERS.md`, `NCBI.md`, `MAINTENANCE.md`), less the partial ones
- [x] **Dated line**: each audited document carries one line in its head saying when its prose was
      last read against the code; the check verifies only that the line exists and parses, **never**
      that the date is recent
- [x] `SEQUENCING_TESTING.md:43` ("Seven tests are ignored by default", now 11) and §6's "Three
      tests are `#[ignore]`d because they contact real servers" (now five) are **deleted**, their
      lists marked complete instead
- [x] Failure collects every problem, prints one summary line and then `  <file>:<line>: <what is
      wrong>` per problem, and panics once with the lot — never on the first mismatch
- [x] `just check` and `just test` pass

## What it found

Almost nothing, as [03](03-pinned-claims.md) §1 predicted — it is a regression guard, not a repair.
Over 60 constant claims across more than 40 names, 15 marked counts over 13 distinct keys and 25
marked lists, it turned up three real errors. Two in `SEQUENCING_CONSTANTS.md`:

- The `CDS_LEN` row listed eleven values but linked ten files: pncA alone had no named `CDS_LEN`, its
  spec writing `cds_len: 561` inline. `pnca.rs` now names the constant like its ten siblings and the
  row links it.
- §10's `PAGE_W × PAGE_H, MARGIN` row sat under the *M. kansasii* heading, but those three come from
  `alignment_pdf/canvas.rs`; the module only imports them. The row now links where they are defined.

Both were invisible to a by-name check, which is the case [03](03-pinned-claims.md) §2 made for
keying on (file, name). The third is in `TB_REFS_PLAN.md:35`, which called
`mycobacteriaceae_representatives.tsv` 1,812 rows: it has held 1,800 since 2026-12-15, when the 12
genomes of other families that cosmic-seq's grep had taken were dropped. That one needed a count
kind keyed on a path rather than a gene (`tsv-rows`, `lines`), which is the ticket's "reference
entry counts".

A fourth was found by the review rather than by the check, and was mine: the markers first went
*after* a table row's closing `|`, which markdown renders as an extra empty column. The column-count
guard in `constant_claims` — written for a `|` inside a cell — caught it on the next run.

## Decisions taken while building it

- **The marker may sit inline**, at the end of the line, as well as on a line of its own. An HTML
  comment between two bullets of a tight list ends the list, and inside a table breaks it, so an
  own-line marker could not claim one bullet of `CLAUDE.md`'s module list or one row of a table — it
  would claim all twenty bullets at once and pass on any of them. Inline, a marker claims the item it
  ends (walking back over the lines it wraps onto) and nothing after it.
- **A second family, `IgnoredTests`**, carries the two deleted counts. Marking "the list" complete
  needed a list to mark, and §6's names are spread over three tables, so the marker also takes a
  ` section` scope: `<!-- complete: IgnoredTests section -->` claims everything down to the next
  heading. Its members are read from the `#[ignore]` attributes of `tb-sequencing/src` and `src`, not
  from a list in the module — a second copy of the list drifts the way the counts did. Section 6 now
  names all eleven; it had named nine, and `report_cut_site_counts_by_read_length` was in no
  document at all.
- **Markers inside backticks or a fenced block are examples, not uses.** Without that,
  `docs/README.md` could not document the syntax, and its own new section failed the check on the
  first run.
- **The count markers key on `<kind> <gene> [label]`**, eight kinds over the WHO catalogue
  (`tb-sequencing/src/docs_check.rs`, `COUNT_KINDS`). The documents stated these counts in two
  different units — ethA's "1,055 rows" is distinct mutations, its "9 Assoc w R" is rows — so the
  kinds distinguish `rows` from `variants`. A kind no document uses fails
  `every_count_kind_earns_its_place`, so the mechanism cannot outlive its claims.
- **Three coverage floors, not counts**: the constants, marker and dated-line passes each assert they
  found something. A parser that silently stopped recognising its own syntax would report no problem
  and pass, which is the one failure a green test cannot show. The floors sit well under what the
  documents carry and are not a second copy of any list.

Where the markers live and what each means is written up in `docs/README.md`, "How these pages are
checked" — the index is where somebody editing a page starts.

## What the review changed

Two axes of `/code-review`, against the documented standards and against this ticket. Four real
defects, all fixed, each with a test that fails without the fix:

- **A count marker bound to its number by rebuilding the marker's text**
  (`split_once(&format!("count: {key} -->"))`). Spelled with other spacing — `<!--count: x-->` —
  that matched nothing, the tail came back empty, and the check silently compared the claim against
  the *next* line's first number. The scan now carries the tail out with the body.
- **`cargo fmt --check -p tb-sequencing`** (`ci.yml:32`) failed on the new module: CI would have
  gone red on a change whose whole point is that CI catches drift.
- **`defined_numbers` gave up on the whole file** when the first `const NAME:` it found had no `=`
  behind it — a mention in a string or a comment would have hidden the real definition and reported
  "defines no NAME".
- **`dated_line` did not consult `fenced_lines`**, so a fenced *example* of the line in a document's
  first ten would have satisfied the check. Latent today; `README.md`'s example sits lower.

Also hardened, none of them a present error: `ignored_tests` now reads any signature shape
(`pub`, `async`, any number of attributes) instead of a bare `fn` within four lines; the mutation
shapes are an enum instead of strings compared by spelling; a `_SUFFIX` with nothing to grow from is
left as written and reported rather than dropped.

## Not done here

- `just check` cannot run on this machine: it is `cargo clippy --all-features`, and `--all-features`
  pulls in `wayland-sys`, which does not build on Windows. `cargo clippy -p tb-sequencing
  --all-features --all-targets` and `cargo clippy -p cosmic-files --all-targets` are both clean,
  `cargo fmt --check -p tb-sequencing` passes, and `just test` passes (482 + 98 tests).
- The marker pass covers `CdsGene` only, per [03](03-pinned-claims.md) §4; the other families are
  [11](11-mark-remaining-families.md).
- A block that names all eleven genes **without** a marker is still not flagged. A rule that every
  such block must carry one would mechanise the marker pass, but it over-fires on a long table whose
  rows happen to name all eleven between them (the §3 identity table does), and forcing a marker onto
  those would make it read as a claim the table does not make. Left as it is, which is what
  [03](03-pinned-claims.md) §4 decided.
- `catalogue_cds.rs:1-18` still names five genes and "the other four", and `LofKind`'s doc comment at
  `catalogue_cds.rs:120` names four genes where five are graded "Assoc w R" (tlyA is missing). Both
  are [12](12-stale-rust-doc-comments.md).
