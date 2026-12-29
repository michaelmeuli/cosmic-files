# tb-sequencing/src/docs_check.rs: pin the checkable claims

Status: ready-for-agent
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

- [ ] `tb-sequencing/src/docs_check.rs` reads each audited document through
      `include_str!("../../docs/…")` (and `../../CLAUDE.md`), in the manner of
      `references_lock_is_current`
- [ ] **Constants**: every backticked constant row of `SEQUENCING_CONSTANTS.md` whose value is
      numeric is compared against the code, keyed on **(file from the "Defined in" link, name)** —
      not the name alone, since `LINE_H`, `LABEL_CHARS`, `UPSTREAM_FLANK` and `CDS_LEN` each exist
      in several modules. Rows whose value is prose (`+1 / −1`, `Phred 20`) are skipped
- [ ] **Counts**: repository-internal counts written as exact (catalogue rows total and per gene,
      Fluent family sizes, reference entry counts) are checked exact; a number hedged with "about"
      is skipped, with no tolerance invented; counts over data outside the repository are not checked
- [ ] **Completeness**: a list preceded by `<!-- complete: CdsGene -->` must name all eleven,
      matched as a whole word on the variant name, case-insensitively (`PncA`, `pncA` and `pnca` all
      count). An unmarked list is never checked, so the deliberately partial lists of
      `SEQUENCING_TESTING.md:56` and `NCBI.md:128` stay legal
- [ ] The marker pass is complete for `CdsGene`: every list that claims to name all eleven carries
      the comment — the candidates are 32 lines across 12 files (`CLAUDE.md` 7, `RESISTANCE.md` 5,
      `AB1_REPORT_CALLS.md` 5, `CACHE.md` 3, `REPORTS.md` 3, `SEQUENCING_CONSTANTS.md` 2,
      `PREVIEWS.md` 2, and one each in `SUSCEPTIBILITY_REPORT.md`, `SEQUENCING_TESTING.md`,
      `PRIMERS.md`, `NCBI.md`, `MAINTENANCE.md`), less the partial ones
- [ ] **Dated line**: each audited document carries one line in its head saying when its prose was
      last read against the code; the check verifies only that the line exists and parses, **never**
      that the date is recent
- [ ] `SEQUENCING_TESTING.md:43` ("Seven tests are ignored by default", now 11) and §6's "Three
      tests are `#[ignore]`d because they contact real servers" (now five) are **deleted**, their
      lists marked complete instead
- [ ] Failure collects every problem, prints one summary line and then `  <file>:<line>: <what is
      wrong>` per problem, and panics once with the lot — never on the first mismatch
- [ ] `just check` and `just test` pass
