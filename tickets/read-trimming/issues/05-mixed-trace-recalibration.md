# Recalibrate the mixed-trace threshold against the new Q20 window

Status: ready-for-human
Priority: normal
Blocked by: 02

## Problem

`mixed_trace` counts second-channel peaks over the read's Q20 window minus its first `SKIP_START`
(20) and last `SKIP_END` (50) bases, and warns from `MIXED_TRACE_MIN_SITES` (5) positions on. The
window is the read extent `trim_to_min_quality_range` returns, so ticket 01 moved it and ticket 02
will move it again. The threshold was calibrated against the old extent and no longer describes what
it counts.

Measured over 10,305 AB1 files in ticket 01's before/after run, with only the read trim changed:

- flagged reads 589 -> 425, i.e. 5.73 % -> 4.14 % of reads, a 28 % relative fall;
- on the 414 reads flagged both times, the examined window lost 76 bases on average (mean 526 ->
  462, median 547 -> 422) and the site count fell by 16 on average;
- 186 reads crossed the threshold, 93 of them 16S reads that stopped being flagged, against 10 reads
  that started being flagged.

A shorter window lowers the count mechanically, so a fixed count of 5 is a stricter test of a short
read than of a long one. Whether 5 is still the right number, and whether it should be a count at
all rather than a rate over the examined window, is the question.

`docs/RESISTANCE.md` §4 states the calibration as "2,290 of 2,429 16S reads of mean quality >= 40
have at most two such positions and 94 (3.9 %) five or more". That sentence is now wrong about the
current code and has to be re-measured, not merely re-worded. It is a per-read, quality-stratified
figure over a different read set, so the 5.73 % -> 4.14 % above is its neighbour, not its successor.

## Done when

- [ ] The fraction is re-measured after ticket 02, stratified by mean read quality as §4 is, so the
      new figure is comparable with the sentence it replaces.
- [ ] It is decided whether `MIXED_TRACE_MIN_SITES` stays a count or becomes a rate over `examined`,
      with the reason stated. A count that no longer means the same thing on a short read as on a
      long one is the argument for a rate; the argument against is that the warning is read by people
      who know what five positions look like in a chromatogram.
- [ ] `docs/RESISTANCE.md` §4 carries the new measurement, and `docs/SEQUENCING_CONSTANTS.md` matches
      whatever the threshold became.
- [ ] If the threshold changes, `ANALYSIS_VERSION` is bumped: the flag is stored in the record.

## Comments

2026-12-28: Opened from ticket 01's measurement, which its own comment said would decide whether this
was needed. It is: the flagged fraction moved by 28 % relative on the read trim alone. Deliberately
blocked by 02 rather than done now, for the same reason as tickets 03 and 04 — the window moves
again when the alignment trim goes, and a threshold recalibrated against an interim extent would have
to be recalibrated twice.

The direction is worth keeping in mind when the number is set. The fall is not by itself a loss: a
warning on a read whose bad end was never trimmed off is a warning about the basecaller, not about a
mixed culture, and ticket 01's premise is that those ends were the mean's fault. The 10 reads that
*started* being flagged are the more interesting set, since nothing about them got noisier.

2026-12-29: Unblocked - ticket 02 is done and measured. Its run gives this ticket a useful negative:
the mixed-trace flags are **unchanged** at 305 read flags across 231 of 1,841 samples (12.5 %),
identical before and after. That is the expected result - `mixed_trace` reads the trace over the
Q20 window, not the alignment, so removing alignment trimming cannot move it - and it means the
recalibration this ticket is about rests on ticket 01's change to the Q20 window alone, with no
contribution from 02.
