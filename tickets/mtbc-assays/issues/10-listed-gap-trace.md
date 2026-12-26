# Check catalogue-listed single-base gaps against the chromatogram too

Status: in-progress
Priority: high

## Problem

`mtbc-assays/02` left one-base gaps alone when the catalogue lists them by name. A basecalling error
falls on a listed position as easily as on any other, so such a gap can still give a false resistant
call.

## Done when

- [ ] A listed one-base gap the trace does not support carries no grade, and its tag says why.
- [ ] A listed gap the trace supports keeps its catalogue grade.
- [ ] Tests cover both, `ANALYSIS_VERSION` is raised to 88, and `just test` passes.
- [ ] The work is committed.

## Comments

2026-12-26: ticket written from uncommitted work in `batch.rs` and `catalogue_cds.rs`. `just test` passed
with it in the working tree.
