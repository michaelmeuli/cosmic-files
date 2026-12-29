# Make a missing golden case a test failure, the way a missing evidence note is

Status: ready-for-agent
Priority: low
Type: task

## Problem

Since [08](08-golden-cases-for-three-amplicons.md) every `Ab1Gene` variant has at least one case in
`tb-sequencing/src/testdata/golden_calls.txt`. Nothing holds it there. A new assay — and the fork
has added eight in a month — lands with a reference pool, a gene module and a row in
`docs/EVIDENCE.md`, because `evidence.rs` keys its curated notes off an exhaustive `match` on
`Ab1Gene` and the crate's tests stop compiling without one. The golden snapshot has no such
backstop: a new assay simply isn't in it, and the first reference or catalogue change to move one of
its calls goes through unnoticed.

This is the gap 08 closed by hand for the three amplicons it found. Closing it by construction is
one test.

## Done when

- [ ] `golden_calls.rs` asserts that every `Ab1Gene::ALL` variant appears in `cases()` — the
      `Ab1Gene` of a case, not its name, so a renamed case cannot satisfy it
- [ ] The failure names the missing assay and says what a case is (a read cut from a committed
      reference, wild type and mutant where the gene carries calls), so the author of a new assay
      is told what to add rather than which assertion broke
- [ ] `docs/SEQUENCING_TESTING.md` §5 and `docs/MAINTENANCE.md`'s "Add a gene or assay" name the
      step, as they already do for the evidence note
- [ ] `just test` passes

## Notes

Whether a *mutant* case should be required too is the open question: `Ab1Gene::is_mtbc_resistance_assay`
and the identification assays want different things, and hsp65, NTM rpoB, 16S and the 16S 3′ end
carry no calls at all. Requiring one case per variant is the floor; requiring a mutant wherever the
gene has a catalogue is the stricter rule, and `evidence.rs`'s `claims` already knows which genes
those are.

Found while writing [08](08-golden-cases-for-three-amplicons.md).
