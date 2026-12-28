# Remove end trimming from every alignment path

Status: in-progress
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

- [x] `trim_alignment_ends`, `trim_alignment_ends_with`, `TrimRule`, `TrimRule::STANDARD`,
      `TrimRule::STRICT_16S`, `ALIGN_TRIM_WINDOW` and `ALIGN_TRIM_MIN_IDENTITY` are deleted, with
      every call site and their inline tests. 13 files; 11 tests and the `make_ga` helper went with
      them, and the suite is 446 tests (was 456).
- [x] `GappedAlignment::query_start`'s doc comment no longer names the trim; the semiglobal clip is
      its only source. `gap_runs` and `indel_trace` still hold. `docs/RESISTANCE.md` said the same
      thing and was corrected with it.
- [x] The comparison PDF's identities equal the report's for the same read and reference — now
      structurally, both being an untrimmed `align_to_ref`/`align_scored` identity. One caveat
      stated rather than fixed: erm(41) draws with `Scoring::LONG_DELETIONS`, so its PDF identity
      can still differ from the report's by *scoring*, which is a deliberate drawing choice and
      not this ticket's subject.
- [x] `GLOSSARY.md`: **scored span** deleted, since it is the same columns as the aligned span once
      trimming is read-only and its distinguishing clause ("two hits of one read can have different
      scored spans") is no longer true. **Aligned span** loses "before any end trimming", and the
      retired entry's `_Avoid_: span` line goes with it.
- [x] `docs/SEQUENCING_INTERNALS.md`, `docs/SEQUENCING_CONSTANTS.md`, `docs/SHORT_REFERENCES.md` and
      the `rrs.rs` bullet in `CLAUDE.md` no longer describe alignment end trimming.
      `docs/SEQUENCING_TESTING.md` and `docs/RESISTANCE.md` needed the same.
- [x] `ANALYSIS_VERSION` bumped (94 → 95, and 94's own missing history line added with it);
      `just golden-calls` regenerated and the diff reviewed: **no existing case moved**, the one
      change being the case added below. The golden reads are exact cuts from the references, so
      the removed rule had nothing to trim on them.
- [ ] `just lab-id-test` and the resistance calls compared before and after.
- [x] The regression case of lab-comparison/02 is identified as the laboratory identifies it (since
      ticket 01: the mismatch left the list), and a `golden_calls.txt` case pins it.

## Comments

2026-12-27: Split out of the grilling of lab-comparison/02. Doing this in a commit of its own, after
01, is deliberate: 2900019d bundled new references with the trimming change, which is why the
regression had no isolated before/after and took three rounds to find. While 01 is in and 02 is not,
the tree double-trims, which is stricter than either endpoint and so safe to sit on.

2026-12-28: **Implemented.** `cargo test -p tb-sequencing` 446 passing, `cargo clippy
-p tb-sequencing --all-features` and `cargo check -p cosmic-files` with no errors. The before/after
run is going; its "before" is the complete version-94 cache of ticket 01's run, snapshotted before
this run could overwrite it, so all 10,305 records are comparable (ticket 01's own before was 34
short).

**The insertion peel was carrying a bug, and deleting it exposed one.** `trim_alignment_ends`'s
first pass peeled pure-insertion columns — where the read overhangs the reference — off both edges,
and that pass is identity-neutral by construction, since insertion columns are in neither `matches`
nor `ref_span`. But `AlignmentCounts::of` counted *every* non-matching column as a difference,
insertions included, while `aligned_bp` is `ref_span`, which excludes them. The reports print the
pair as a fraction (`99.8 % (1/641)`), so the numerator and denominator were over different column
sets and only the peel kept it from showing. `golden_calls` found it at once: four cases went from
0 and 1 differences to 31, 32, 2 and 3, with identity, species and every call unchanged.

Fixed in the counter rather than by keeping the peel: `differences` now counts only columns the
reference has a base in, which is the set `aligned_bp` counts and the set `identity` is computed
over. A deletion still counts; only the read's overhang no longer does. That restored the golden
snapshot to byte-identical, which is the evidence that the overhang was the whole of the diff.

**This changed behaviour the ticket did not name**, so it is called out rather than buried: the
existing test `alignment_counts_belong_to_the_identity_shown` deliberately built "a mismatch, a
deleted and an inserted base" and asserted three differences. Its own comment noted the insertion
carries no reference base. Three over a 199-base denominator never matched the 197 of 199 reference
positions that actually differ, so the assertion was changed to two, with
`alignment_counts_leave_out_the_read_s_overhang` added beside it to pin both halves. If the intended
meaning really is "differences between read and reference, insertions included", then the fix
belongs on the *denominator* instead and the reports' fraction needs rewording — say so and it can
be turned round.

**The golden case pins the ranking, not the original flip.** The case cut from NR_117228.1 calls
*M. intracellulare* subsp. *chimaera* at 100 % over 500 bases, NCBI and GTDB agreeing, where
*M. spongiae* NR_178462.1 had outranked it. A clean cut cannot reproduce the flip itself — that
needed the real read's own mismatches against chimaera to leave room for the trim to raise spongiae
above it — and the rule that did it no longer exists to calibrate a synthetic read against. What the
case does guard is the ranking among the NCBI 16S pool, and incidentally the position-403 subspecies
logic, which has to resolve T403 for the call to read "subsp. chimaera" at all.

2026-12-28: **Code review of 50c3bf38 found four things; three are fixed here and one is recorded in
ticket 03.**

**The insertion peel was load-bearing for the PDFs after all, and dropping it shifted every
chromatogram.** `Matrix::build` cannot draw an insertion at its window's first reference position
(`if pos > lo`), nor anything past the last, while `Placed::sequence()` includes insertions at both
ends — and `draw::draw_blocks` maps the *n*-th non-gap base of the drawn row to the *n*-th trace of
`Model::read`, which is that `sequence()`. With the peel gone a read overhanging the coordinate
reference's 5' end put its overhang in the read and not in the row, so every trace under the
alignment was off by the overhang: the peak drawn beneath a flagged resistance site belonged to
another base. Measured on a synthetic case, not argued: the row held 40 bases where the read had 44.
Fixed by dropping insertions at `start` and `end` in `Placed::from_alignment` — the drawing path
only, so `query_start` keeps the single source this ticket gave it — with
`a_read_overhanging_the_reference_start_does_not_shift_the_traces` pinning the invariant and saying
why it matters. This restores exactly the behaviour the peel gave; drawing the overhang instead
would be a change to the PDFs' display windows, which the epic puts out of scope.

**`cargo fmt --check -p tb-sequencing` failed**, which CI runs: the import blocks the deletions left
behind stayed wrapped across three lines where they now fit on one, in eight places. Formatted.

**The difference count's comment overclaimed.** Its column set matches `identity`, but its *scoring*
does not: with `iupac_alignment` on, a partly agreeing column (read `R` against reference `A`) is
half a match in `identity` and a whole difference in the count. `SeqIdHit` does not carry the
alignment's `iupac` flag, so this cannot be reconciled without widening the stored record. The
comment now says so rather than claiming the two agree.

**Three `MIN_H37RV_IDENTITY` gates (80 %) now read untrimmed identity**, and under them `call_rpob_rif`
and its rrl Mtb and rrs Mtb siblings return no calls at all, which a report cannot tell from a
wild-type read. That is one instance of a general fact — the removed rule never lowered an identity,
so every identity floor in the codebase is now stricter in effect than when it was chosen — and it is
written up in [ticket 03](03-respan-constants.md) with the others rather than retuned here, since a
threshold moved in the same commit as the trimming it answers cannot be measured against it.

447 tests passing, clippy, `cargo check -p cosmic-files` and `cargo fmt --check -p tb-sequencing`
clean.
