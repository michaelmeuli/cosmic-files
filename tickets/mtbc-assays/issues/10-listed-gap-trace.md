# Check catalogue-listed single-base gaps against the chromatogram too

Status: done
Priority: high

## Problem

`mtbc-assays/02` left one-base gaps alone when the catalogue lists them by name. A basecalling error
falls on a listed position as easily as on any other, so such a gap can still give a false resistant
call.

## Done when

- [x] A listed one-base gap the trace does not support carries no grade, and its tag says why.
- [x] A listed gap the trace supports keeps its catalogue grade.
- [x] Tests cover both, `ANALYSIS_VERSION` is raised to 88, and `just test` passes.
- [x] The work is committed.

## Comments

2026-12-26: ticket written from uncommitted work in `batch.rs` and `catalogue_cds.rs`. `just test` passed
with it in the working tree.

2026-12-26: the main change is committed as c74deb3e. A review then found three gaps in the check, all
fixed under version 88 in the commit that closes this ticket. (1) In a run of one base only the
junction the aligner chose was judged, so a compression elsewhere in the run still gave a resistant
call; now the whole run is judged. (2) An insertion ignored the quality of its neighbours. (3) pncA
reads cut at a primer were traced at the wrong peaks. `just test` passes: 407 tests in tb-sequencing
and 98 in the app.
