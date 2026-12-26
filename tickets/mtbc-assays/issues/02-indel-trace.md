# Check single-base gaps against the chromatogram

Status: in-progress
Priority: high

## Problem

A missed or doubled basecall looks like a frameshift, and the catalogue grades loss of function as
resistance in several genes. A basecalling error can therefore produce a false resistant call.

## Done when

- [ ] The loss-of-function grade is withheld when the trace does not support a one-base gap.
- [ ] An indel the catalogue lists by name is called as before.
- [ ] Tests cover a real and an artefactual deletion and insertion.
- [ ] `ANALYSIS_VERSION` is raised, and `just test` passes.

## Comments

2026-12-26: ticket written from the work in progress. Committed the same day as 26e8f155, which raises
`ANALYSIS_VERSION` to 87. Still open: tick the list and set `done` once `just test` has passed.
