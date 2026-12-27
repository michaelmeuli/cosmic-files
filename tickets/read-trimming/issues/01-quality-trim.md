# Trim the read's ends by quality, not by a window mean

Status: ready-for-agent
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

- [ ] `trim_to_min_quality_range` implements Mott's trailing-sum at p = 0.01, inward from each end,
      plus the 5-base end run. The window mean is gone.
- [ ] `trim_to_min_quality`'s doc comment describes the rule and says why a mean was not enough.
- [ ] Unit tests cover: a tail of a few unusable bases among good ones (the `STRICT_16S` case), a bad
      patch mid-read that must **not** split the read, a clean read that is not trimmed, and a read
      with no region above the bar.
- [ ] `ANALYSIS_VERSION` bumped; `just golden-calls` regenerated and the diff reviewed.
- [ ] `just lab-id-test` run before and after, and the ticket records what moved. If the other genes
      move, the criterion gets a per-gene parameter; if only 16S moves, one bar serves all genes.
- [ ] The resistance calls are diffed before and after, not only the species calls: the read's extent
      decides which WHO catalogue sites `catalogue_cds.rs` can call across 11 genes.

## Comments

2026-12-27: Split out of the grilling of lab-comparison/02. `ab1_blast_query` and the preview use the
same function, so what is sent to NCBI BLAST and shown as the read change with it; that is intended,
one read has one usable extent.
