# Check single-base gaps against the chromatogram

Status: done
Priority: high

## Problem

A missed or doubled basecall looks like a frameshift, and the catalogue grades loss of function as
resistance in several genes. A basecalling error can therefore produce a false resistant call.

## Done when

- [x] The loss-of-function grade is withheld when the trace does not support a one-base gap.
- [x] An indel the catalogue lists by name is called as before.
- [x] Tests cover a real and an artefactual deletion and insertion.
- [x] `ANALYSIS_VERSION` is raised, and `just test` passes.

## Comments

2026-12-26: ticket written from the work in progress. Committed the same day as 26e8f155, which raises
`ANALYSIS_VERSION` to 87.

2026-12-26: closed. `just test` passes: 398 tests in tb-sequencing and 98 in the app, run in two parts. The
working tree already held the uncommitted follow-up `mtbc-assays/10`, so the run covers both together.
