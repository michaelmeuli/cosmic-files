# Remove end trimming from every alignment path

Status: ready-for-agent
Priority: high
Blocked by: 01

## Problem

`trim_alignment_ends_with` cuts an alignment's ends by their agreement with the reference, so the
boundary is a property of the (read, reference) pair. It therefore cuts hardest where a reference is
most wrong, and since identity is matches over the surviving span, the stretch in which a reference
disagrees is not discounted but erased, denominator and all. The safety net that returns the
untrimmed alignment whenever trimming would lower identity makes this monotone: trimming can only
raise a hit's identity, never lower it. A reference that is wrong over one contiguous stretch gets
the largest raise.

With ticket 01 in place the read's ends are already trimmed from quality alone, so nothing is left
for this rule to do but rank.

## Scope

Fourteen call sites. Eleven are gene modules (`erm41`, `hsp65`, `pnca`, `rpob`, `rrl`, `rrl_mtb`,
`rrs`, `rrs3end`, `rrs_mtb`) plus `catalogue_cds.rs` and `alignment_pdf/msa.rs`. Two need a note:

- **`catalogue_cds.rs`** is where trimming decides which WHO catalogue sites fall inside the
  alignment, across pncA, katG, inhA, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA. Removing it
  lets sites in the read's end regions be called that were previously excluded. Ticket 01's end run
  is what keeps this from loosening; the diff below is what proves it.
- **`alignment_pdf/msa.rs`** is not drawing only: `MsaRow` carries `identity: ga.identity`, which is
  the number in the comparison PDF's identity/difference matrix. It is trimmed by the same rule and
  must change with it, so the PDF shows what the report says.

Reference clipping is **not** affected and must stay: `MsaRow::from_alignment` clips each row to
`ref_start..pos` and `at()` returns `UNCOVERED` outside it, which comes from the semiglobal clip. A
row is still drawn only over the reference span it aligns to.

## Done when

- [ ] `trim_alignment_ends`, `trim_alignment_ends_with`, `TrimRule`, `TrimRule::STANDARD`,
      `TrimRule::STRICT_16S`, `ALIGN_TRIM_WINDOW` and `ALIGN_TRIM_MIN_IDENTITY` are deleted, with
      every call site and their inline tests.
- [ ] `GappedAlignment::query_start`'s doc comment no longer names the trim; the semiglobal clip is
      its only source. `gap_runs` and `indel_trace` still hold.
- [ ] The comparison PDF's identities equal the report's for the same read and reference.
- [ ] `GLOSSARY.md`: **scored span** deleted, since it is the same columns as the aligned span once
      trimming is read-only and its distinguishing clause ("two hits of one read can have different
      scored spans") is no longer true. **Aligned span** loses "before any end trimming", and the
      retired entry's `_Avoid_: span` line goes with it.
- [ ] `docs/SEQUENCING_INTERNALS.md`, `docs/SEQUENCING_CONSTANTS.md`, `docs/SHORT_REFERENCES.md` and
      the `rrs.rs` bullet in `CLAUDE.md` no longer describe alignment end trimming.
- [ ] `ANALYSIS_VERSION` bumped; `just golden-calls` regenerated and the diff reviewed.
- [ ] `just lab-id-test` and the resistance calls compared before and after.
- [ ] The regression case of lab-comparison/02 is identified as the laboratory identifies it, and a
      `golden_calls.txt` case pins it.

## Comments

2026-12-27: Split out of the grilling of lab-comparison/02. Doing this in a commit of its own, after
01, is deliberate: 2900019d bundled new references with the trimming change, which is why the
regression had no isolated before/after and took three rounds to find. While 01 is in and 02 is not,
the tree double-trims, which is stricter than either endpoint and so safe to sit on.
