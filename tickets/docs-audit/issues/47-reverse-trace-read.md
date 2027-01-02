# A reverse read that is reverse in fact, through the gap-trace check

Status: ready-for-agent
Priority: low
Type: task
Blocked by: 06

## Problem

[06](06-reverse-strand-call-tests.md) establishes that for a catalogue-CDS gene a reverse-strand call
test built as `reverse_complement(forward)` cannot fail on anything gene-specific, because the shared
engine re-complements it to the identical bytes. One path is the exception: the single-base-gap trace
check. A gap carries its catalogue grade only when the chromatogram supports it — the peak spacing
around it must fit a base the template lacks rather than one the basecaller missed or invented, and
the flanking calls must reach Phred 20. A byte-string reverse complement has no trace at all, so no
constructed read reaches that code reversed.

`batch.rs` does flip a synthetic AB1 whose traces are genuinely reversed, and that is the one place
in the suite where orientation is more than a branch — but it does so for pncA only. The other ten
catalogue genes route through the same check and no reverse trace has ever gone through it on their
frame.

The honest size of this: thin. What is gene-specific about the trace check is little — the spacing
logic is shared, and pncA exercises it reversed already. The ticket is here because it is the one
reverse-read check of these genes that would establish something a reader can rely on, not because
the risk is large. It is `low` for that reason, and closing [06](06-reverse-strand-call-tests.md)
alone already states the evidence honestly; this ticket improves one cell rather than correcting a
misleading one.

## Done when

- [ ] One catalogue-CDS gene other than pncA has a reverse synthetic-AB1 read through the scan's
      alignment path, reaching the single-base-gap trace check with its traces genuinely reversed,
      and asserting the same grade and verdict the forward read of the same gap gets
- [ ] That gene's `EVIDENCE.md` strand cell states what the read establishes, in the vocabulary
      [06](06-reverse-strand-call-tests.md) settled, and `docs/EVIDENCE.md` is regenerated with
      `just evidence`
- [ ] The new test uses a sample ID and path no other test uses, since the in-memory caches are
      shared across a run
- [ ] `just test` passes
