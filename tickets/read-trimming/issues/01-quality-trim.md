# Trim the read's ends by quality, not by a window mean

Status: done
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
- [x] `just lab-id-test` run before and after, and the ticket records what moved. If the other genes
      move, the criterion gets a per-gene parameter; if only 16S moves, one bar serves all genes.
      The other genes did move, but the premise is confounded while both trims are stacked, so the
      per-gene decision belongs after ticket 02 — see the measurement comment.
- [x] The resistance calls are diffed before and after, not only the species calls: the read's extent
      decides which WHO catalogue sites `catalogue_cds.rs` can call across 11 genes. 36 verdicts
      moved, none of them reversed; 29 resistant verdicts were lost to shortened coverage.

## Comments

2026-12-27: Split out of the grilling of lab-comparison/02. `ab1_blast_query` and the preview use the
same function, so what is sent to NCBI BLAST and shown as the read change with it; that is intended,
one read has one usable extent.

2026-12-27: Implemented in e37ecc30. `cargo test -p tb-sequencing` 456 passing, `cargo clippy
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

2026-12-28: **Measured, before and after, over 10,305 AB1 files** (sample detail in the private
notes). Both runs are full cold scans; `ANALYSIS_VERSION` 94 invalidated the cache, and the before
run's records were snapshotted from `cache.sqlite` before the after run overwrote them, so the diff
below is per read and per gene, not only per sample.

**What the criterion does well.** On reads that stay above the span floors, identification got
better: genus-only calls 193 -> 151, reads with no hit at 96 % 114 -> 81, named species 2,848 ->
2,855, and mean identity +0.23 points on the 3,519 reads whose species did not change. The
originating regression is gone: lab-comparison/02's sample no longer calls *M. spongiae*, and that
mismatch has left the list. Mixed-trace flags fell 589 -> 425 (5.73 % -> 4.14 % of reads), the
largest single block being 93 16S reads that stopped being flagged.

**What it costs, in the current interim state.** Sample concordance fell 86.9 % -> 86.3 %
(1,600 -> 1,588 of 1,841), and `app_no_call` rose 35 -> 49. The cost has two mechanisms, and
neither is the criterion being wrong:

1. **The span floors.** 59 reads fell under `MIN_SPECIES_SPAN_16S` (26 under 400, 33 under the
   culture 600) and 8 came back out, so reads under a floor went 66 -> 117. The floors were set
   "just below the routine Mbak14 read" under the old trimming; the mixed-trace examined window,
   which is the same Q20 extent, shrank by 76 bases on average (mean 526 -> 462). A routine read
   therefore now lands under a floor that was drawn around it. This is ticket 04, and the
   measurement is the evidence it asked for.
2. **Catalogue-site coverage.** 36 reads changed verdict: 29 lost a resistant verdict, 6 lost a
   susceptible one, 1 rrs Mtb gained a resistant one. **None reversed** — no read went from
   susceptible to resistant or back, which is the guard this ticket set. But only 2 of the 36 became
   poor reads; the other 34 stayed usable and lost the verdict because the trimmed read no longer
   reaches the site. pncA carries 16 of the 36, then katG 6, ethA 5, erm(41) 4, rrl 2.

Poor reads overall went 25.17 % -> 26.16 % (240 newly poor, 138 no longer poor); 190 of the 240 are
files of no known gene, so the gene reads affected are 50.

**Why the per-gene parameter is not decided here.** Box 5 asked whether genes other than 16S move.
They do — the verdict losses are all on catalogue genes, and 20 rrs Mtb and 13 hsp65 reads became
poor. But `trim_alignment_ends` still runs at every call site, so every number above is the *sum* of
the new read trim and the alignment trim this epic removes in ticket 02. Choosing a per-gene bar now
would tune against a state that ticket 02 is about to change, and would likely over-trim once the
second trim is gone. The honest reading of box 5's condition is therefore: the premise holds, the
decision waits. Re-measure after 02, and set the bar then.

**Order this implies for the epic.** 02 before 03 and 04, and 03/04 are no longer optional polish:
the 14 extra no-calls and the 51 reads newly under a floor are the measured cost of leaving the
floors at values derived under the old boundary.

2026-12-28: **Closed after grilling the measurement.** Four decisions, none of which change the code
this ticket landed:

- The commit **stays in the tree** and the epic presses on to ticket 02, rather than being reverted
  and relanded with 02 as one change. The interim regression is the ordering the epic chose on
  purpose, and measuring it twice would cost two more full scans to learn what 02's run says anyway.
- The 29 lost resistant verdicts are **accepted**, and the defect in them is their silence rather
  than their absence: [ticket 06](06-tail-sites.md).
- `QUAL_TRIM_WINDOW` **stays at 20**, for ticket 04 to absorb when it re-derives the floors. Moving
  the window and the floors in one step would leave neither measurable, which is the mistake 04's own
  comment warns against.
- The end run **stays symmetric** at 5 bases. The measurement shows it acting almost only at the 3'
  end — 3,438 reads lost 3' bases against 182 that lost 5' bases, and not one read moved at the 5'
  end alone — but that is because reads are clean at the 5' end, not because the rule is idle there.
  A 5' dye blob is real, and splitting the constant would add a knob the data does not ask for.

Two facts from the per-read diff are worth keeping, since the next run will want to compare against
them. The retained extent shrank on **every** gene, not only 16S (mean -24 bases, median -17 over
3,767 gene reads; inhA -62, embB -159, rrl -57 against 16S's -25), and the shrinkage is a 3'-end
phenomenon in practice (above). What was *not* measured is the absolute extent: the cache stores no
read length, so every figure here is the change from the old window mean, not how much of each read
is cut. Ticket 04 picks that up.

The term this epic turns on is now in `GLOSSARY.md` as **Usable extent**, before ticket 02 rewrites
the span entries around it.
