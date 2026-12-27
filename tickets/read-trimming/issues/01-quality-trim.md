# Trim the read's ends by quality, not by a window mean

Status: in-progress
Priority: high

## Problem

`trim_to_min_quality` keeps the region between the first and last 15-base window whose **mean** Phred
is at least `min_q`. A mean is blind to a few unusable bases among good ones: twelve bases at Phred
40 and three at Phred 5 average 33 and pass, so three unusable bases survive at the read's end. That
is exactly the case `TrimRule::STRICT_16S` was added for ("5 of 6 mismatches in the last 6 bases"),
and because it was added at the alignment layer instead it became a ranking lever
([epic](../epic.md)).

Replacing the mean is the first of the epic's two steps. It is deliberately the step that makes
trimming *more* aggressive, so that while both rules are in the tree no catalogue site can be
under-trimmed.

## Decided

- **Mott's trailing-sum** (Phred/Staden), not a count of sub-threshold bases: it weighs how far below
  the bar each base is instead of counting them.
- **Error-probability threshold p = 0.01**, i.e. Phred 20, so the bar keeps the meaning the present
  `min_q = 20` call sites give it and the before/after run measures the algorithm, not a new bar.
- **End-trimming only.** Mott's maximum-scoring segment is global, so a bad patch mid-read can make
  it return one side alone. Accumulate inward from each end and never split: a read halved in the
  middle would lose its species call through the span floors without saying why, and a bad middle is
  already reported by `mixed_trace`.
- **Each boundary must then sit on 5 consecutive bases of at least Phred 20** — the read-only
  transcription of `TrimRule::end_run`, and what makes this replacement provably no looser than the
  alignment trim that ticket 02 removes.

## Done when

- [x] `trim_to_min_quality_range` implements Mott's trailing-sum at p = 0.01, inward from each end,
      plus the 5-base end run. The window mean is gone.
- [x] `trim_to_min_quality`'s doc comment describes the rule and says why a mean was not enough.
- [x] Unit tests cover: a tail of a few unusable bases among good ones (the `STRICT_16S` case), a bad
      patch mid-read that must **not** split the read, a clean read that is not trimmed, and a read
      with no region above the bar. Seven tests; the three beyond the list are the severity
      weighting, both ends trimmed, and the short-read fallback.
- [x] `ANALYSIS_VERSION` bumped (93 → 94); `golden_calls.txt` is unchanged, which is the correct
      outcome rather than a failed regeneration: `golden_calls.rs` cuts its reads from the reference
      FASTAs, so they carry no quality scores and never reach this function.
- [ ] `just lab-id-test` run before and after, and the ticket records what moved. If the other genes
      move, the criterion gets a per-gene parameter; if only 16S moves, one bar serves all genes.
- [ ] The resistance calls are diffed before and after, not only the species calls: the read's extent
      decides which WHO catalogue sites `catalogue_cds.rs` can call across 11 genes.

## Comments

2026-12-27: Split out of the grilling of lab-comparison/02. `ab1_blast_query` and the preview use the
same function, so what is sent to NCBI BLAST and shown as the read change with it; that is intended,
one read has one usable extent.

2026-12-27: Implemented in cfb15195. `cargo test -p tb-sequencing` 456 passing, `cargo clippy
-p tb-sequencing --all-features -W clippy::pedantic` with no new warnings, `cargo check
-p cosmic-files` with no errors. The two measurement boxes are open: the "before" run of
`just lab-id-test` is still going, and the "after" needs it first, since `ANALYSIS_VERSION` 94
invalidates the cache and forces a full rescan.

**The window of the trailing sum is a parameter this ticket did not fix**, and it is the knob that
decides how much read goes. It is set to 20 bases (`QUAL_TRIM_WINDOW`), the window of the alignment
rule being replaced, so the before/after measures the algorithm rather than a new window length at
the same time. Revisit it if the run shows too much or too little being trimmed.

**An existing test confirmed the diagnosis independently.** `mixed_trace::tests::
only_the_q20_window_is_examined` asserted the old boundary: on a synthetic read whose quality drops
at base 150, the 15-base mean put the Q20 window at **158**, eight bases inside the unusable
stretch, where the end run stops at **150** exactly. No reference is involved in that test, so it
shows the mean was letting bad end bases through on its own, before any alignment.

**A side effect to watch in the measurement, on a warning rather than a call.** The mixed-trace
window now ends where the read ends, so reads near `MIXED_TRACE_MIN_SITES` (5) can cross it in
either direction. `docs/RESISTANCE.md` §4 calibrates that threshold at 3.9 % of good 16S reads. If
that fraction has moved materially, recalibrating it is a decision of its own and belongs in a
ticket of this epic, not folded into this one.
