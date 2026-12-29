# docs/EVIDENCE.md: what each claim rests on, generated from the code

Status: done
Priority: high
Type: task
Blocked by: 02

## Problem

The laboratory reader who has to sign the method off has no document that answers "may I rely on
this call, and on what grounds". [02](02-verification-document.md) settled the shape of one down to
its section order, vocabularies and generator; this builds it. Read 02's answer first — every
decision below is recorded there with its reason.

Nothing here closes a gap in the suite. The document is written against the suite **as it stands**,
so rows read `forward only` and `no call check` where that is true;
[06](06-reverse-strand-call-tests.md), [07](07-clofazimine-and-pretomanid.md) and [08](08-golden-cases-for-three-amplicons.md) strike those
out afterwards.

## Done when

- [x] `tb-sequencing/src/evidence.rs` holds the curated notes, keyed off an exhaustive `match` on
      `Ab1Gene`, so a new assay is a compile error
- [x] A test on the `golden_calls` pattern generates the factual columns from `Ab1Gene`, `GeneSpec`,
      `amplicon_spans` and the parsed `Catalogue`, and fails when the committed `docs/EVIDENCE.md`
      does not match; `just evidence` (`UPDATE_EVIDENCE=1`) rewrites it
- [x] `docs/EVIDENCE.md` carries, in order: what it is and the real-read banner; the generated
      provenance header (catalogue version, `TBDB_COMMIT` and date, `ANALYSIS_VERSION`,
      `REF_FINGERPRINT`, the `references.lock` digest, and the ntm-db commit and GTDB release marked
      **curated**); how to read a row; identification claims; resistance claims opened by the
      drug → rows index; what limits every row
- [x] Rows are `Ab1Gene` × claim (~30), each with check, material, strand (`both`/`forward only`/`n/a`)
      and limit keys; five-column table per section plus one paragraph per row with the reference
      file and frame, the Fluent key(s), the material and the note
- [x] No row claims a call is verified; absences read "not checked"
- [x] `SEQUENCING_TESTING.md` §9's claim-level absences become row cells; its non-claim absences
      stay with one pointer line
- [x] `AB1_REPORT_CALLS.md` and `RESISTANCE.md` each gain one cross-reference line
- [x] `docs/README.md` gains a "Where to start" row and an entry under Science and data
- [x] `just check` and `just test` pass

## Comments

2026-12-29: built as 30 rows — 4 identification, 26 resistance — in `docs/EVIDENCE.md`, with five
tests in `tb-sequencing/src/evidence.rs`: the document itself, that every drug the catalogue grades
for a gene has a row (so a catalogue update cannot add an unreported drug), that each row's
reference path is the FASTA the code aligns to, that its Fluent keys exist, and that no note says
"verified". Beyond the ticket: `tb-sequencing/build.rs` now exposes `REFERENCES_LOCK_SHA256` for the
provenance header, and `JUSTFILE.md` and `MAINTENANCE.md` carry `just evidence` in their recipe
index, snapshot table and gene/catalogue checklists.

Two decisions the ticket left open. First, the `call` check is read **collectively over the shared
calling code**: a row reads `call` when the claim's own path from read to output was exercised, even
where a neighbouring row of the same code asserts the drug name — only where nothing in the suite
names the claim's drug (clofazimine, pretomanid) does the row drop to `frame`. §3 of the document
says so. Second, `96%` and `mixed` turned out to bite on every row; they are still curated per row
rather than generated, so a future row can honestly omit them.

`just check` fails on this machine before and after the change, in `gettext-sys`'s build script
under `--all-features` (unrelated to the sequencing crate); `cargo clippy -p cosmic-files
-p tb-sequencing -- -W clippy::pedantic` and `cargo clippy -p tb-sequencing --all-features
--all-targets` are clean for the new module, and `just test` passes (98 app, 466 analysis).

2026-12-29, after review: four things the two-axis review caught. §5's opening claimed only pncA and
the rpoB RRDR can be called susceptible, which is wrong for erm(41) C28 and a wild-type NTM rrl —
both rows of that same section; the sentence now scopes itself to the WHO-catalogue genes and names
the other two. The claim that a new assay is a *compile* error was overstated: the module is
`#[cfg(test)]`, so `cargo build` is unaffected and only the tests stop compiling — the module doc
and `MAINTENANCE.md` say that now. `no_row_claims_a_call_is_verified` only scanned the notes, i.e.
not the prose where the wrong sentence sat; it now also scans the whole built document for the
assertion-shaped phrasings ("is verified", "proves that", …), the bare words being unusable there
because *provenance* contains *proven* and the head has to be able to say there is no *verified*
column. And the three rows without a call check now open **Call not checked.** rather than "No call
check.", with §3 saying that no row carries `none` today and why the value exists.

`MAINTENANCE.md` is in the map's "Out of scope" — its *inherited* claims are not audited — but its
"Add a gene or assay" and catalogue-update steps are fork-specific procedure, and a maintainer who
adds an assay has to be told to run `just evidence`, so the three steps stay.
