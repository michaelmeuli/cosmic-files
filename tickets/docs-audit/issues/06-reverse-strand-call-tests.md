# Reverse-strand call tests for the seven catalogue genes that lack them

Status: ready-for-agent
Priority: normal
Type: task

## Problem

[SEQUENCING_TESTING.md](../../../docs/SEQUENCING_TESTING.md) §5 prescribes both strands for every
new call, and seven of the eleven catalogue genes do not meet it: **inhA, katG, Rv0678, atpE, ethA,
ddn, embB**. pncA, gyrA, rpsL and tlyA each call `call_read(&reverse_complement(&forward))`; those
seven do not.

A reverse read is routine laboratory output. The orientation choice is one shared code path in
`catalogue_cds.rs`, which pncA's tests exercise, so the risk is confined to each gene's own frame
under a reverse alignment — small, but seven assertions is a small price for closing it, and
`docs/EVIDENCE.md` prints `forward only` for all seven until it is closed.

Found by [01](01-coverage-survey.md) §3.

## Done when

- [ ] Each of inhA, katG, Rv0678, atpE, ethA, ddn and embB has a call test on the reverse
      complement of a read its forward test already covers, asserting the same finding and verdict
- [ ] `docs/EVIDENCE.md`'s strand cells for those seven read `both` (regenerate with `just evidence`)
- [ ] `just test` passes
