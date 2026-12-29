# docs/EVIDENCE.md: what each claim rests on, generated from the code

Status: ready-for-agent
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

- [ ] `tb-sequencing/src/evidence.rs` holds the curated notes, keyed off an exhaustive `match` on
      `Ab1Gene`, so a new assay is a compile error
- [ ] A test on the `golden_calls` pattern generates the factual columns from `Ab1Gene`, `GeneSpec`,
      `amplicon_spans` and the parsed `Catalogue`, and fails when the committed `docs/EVIDENCE.md`
      does not match; `just evidence` (`UPDATE_EVIDENCE=1`) rewrites it
- [ ] `docs/EVIDENCE.md` carries, in order: what it is and the real-read banner; the generated
      provenance header (catalogue version, `TBDB_COMMIT` and date, `ANALYSIS_VERSION`,
      `REF_FINGERPRINT`, the `references.lock` digest, and the ntm-db commit and GTDB release marked
      **curated**); how to read a row; identification claims; resistance claims opened by the
      drug → rows index; what limits every row
- [ ] Rows are `Ab1Gene` × claim (~30), each with check, material, strand (`both`/`forward only`/`n/a`)
      and limit keys; five-column table per section plus one paragraph per row with the reference
      file and frame, the Fluent key(s), the material and the note
- [ ] No row claims a call is verified; absences read "not checked"
- [ ] `SEQUENCING_TESTING.md` §9's claim-level absences become row cells; its non-claim absences
      stay with one pointer line
- [ ] `AB1_REPORT_CALLS.md` and `RESISTANCE.md` each gain one cross-reference line
- [ ] `docs/README.md` gains a "Where to start" row and an entry under Science and data
- [ ] `just check` and `just test` pass
