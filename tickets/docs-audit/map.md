# Documentation that can be trusted

## Destination

Every claim the fork's own documentation makes is checked against the code, and each area states
what the tests hold up and what they do not — including, for the laboratory reader, what has been
verified per gene and drug and what has only been exercised on synthetic reads.

## Notes

Domain: the AB1 analysis of this fork — the gene modules, the reports, the reference data, the scan
and sync. The documentation index is [docs/README.md](../../docs/README.md); vocabulary is
[GLOSSARY.md](../../GLOSSARY.md), decisions [docs/adr/](../../docs/adr).

Three readers, all in scope: a successor maintainer or agent (what the current docs are written
for), the author six months on, and the laboratory. The laboratory reader asks a different question
from the other two — "for this gene and this drug, what does the app claim, on what evidence, and
what has been checked?" — and gets a document of their own.

Every session: consult `grilling` and `domain-modeling`; the glossary's terms are settled language,
so use them rather than synonyms. `/wayfinder` conventions for this tracker are in
[docs/agents/issue-tracker.md](../../docs/agents/issue-tracker.md) §Wayfinding operations.

Standing preference for this effort: a claim nobody can check is worse than no claim. Prefer
"not checked" written plainly over prose that implies more assurance than the tests give.

## Decisions so far

- Charting (2026-12-27): the destination is the audit itself, not a coverage page bolted on;
  "all this" means today's documentation standard applied across the analysis, not re-documenting
  the start-codon change; all three readers count; line coverage stays unmeasured, since the
  question is which *calls* are verified, not which lines run.
- Coverage survey (2026-12-27): 426 `tb-sequencing`, 103 app and 81 `tb-refs` tests, enumerated per
  module as frame, call and plumbing tests, with the per-gene drug matrix, the six provenances of
  the test data and eight claims of
  [SEQUENCING_TESTING.md](../../docs/SEQUENCING_TESTING.md) §2, §3 and §6 the suite does not bear
  out — see [01](issues/01-coverage-survey.md). Three facts the later tickets turn on: no
  reverse-strand call test exists for seven of the eight catalogue-CDS genes; clofazimine and
  pretomanid are reportable output no test names; and §3's table omits `sample_summary.rs`, the
  largest area after `batch.rs` and `lib.rs`.

## Not yet specified

- Whether the 28 files in `docs/` are the right 28. Several overlap (`SEQUENCING.md`,
  `SEQUENCING_INTERNALS.md`, `SEQUENCING_CONSTANTS.md`, `RESISTANCE.md`, `AB1_REPORT_CALLS.md`),
  but which to merge, split or leave cannot be judged before the audit shows what each actually
  claims. Revisit once a few areas have been walked.
- Language. The reports and PDFs are localised (`de`, `de-CH`); the documentation is English only.
  Whether the laboratory reader needs German, and if so for which document, is open.
- How far `GLOSSARY.md` should grow. It holds the nine call-and-indel terms settled on 2026-12-26;
  the identification side (tied hit, refining gene, sample unit, placeholder species, poor read)
  has no entries yet, and whether those belong there or in the audit's wake is unclear.
- Per-gene verification evidence: the detail each gene needs cannot be drafted until the shape of
  the verification document is decided (ticket 02).

## Out of scope

- **Closing the real-read validation gap.** No resistance call is checked against a real read with
  a known result; every gene test runs on reads cut from the reference sequences with mutations
  planted by hand. `just lab-id-test` does this for identification, nothing does for resistance.
  Closing it needs held-out test data and a way to keep lab numbers out of the repository: a bigger
  destination than this one. This map documents the gap honestly and stops there.
- **Measuring code coverage.** No `cargo llvm-cov` or equivalent. Line coverage would not answer
  which calls are verified, and invites being gamed.
- **The inherited file-manager documentation** — `CONFIGURATION.md`, `LOGGING.md`, `RELEASE.md`,
  `MAINTENANCE.md` and the inherited half of `TESTING.md` describe upstream cosmic-files code. They
  get a one-line note saying they are inherited and unaudited; their claims are not checked.
