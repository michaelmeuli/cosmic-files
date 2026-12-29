# Label every 16S read a span floor silenced

Status: ready-for-human
Priority: normal

## Problem

At `ANALYSIS_VERSION` 96 the two 16S span floors silence **113 reads**: 39 fall under
`MIN_SPECIES_SPAN_16S` (400) and 74 under `MIN_SPECIES_SPAN_16S_CULTURE` (600). Twenty-seven of the
48 `app_no_call` samples in the lab-comparison report trace to one of them. For each of those reads
the suppressed call is known — the hits are in the cache — but whether suppressing it was right is
not known for a single one.

That is the missing input for every floor decision in the epic. The floors cannot be measured against
laboratory concordance alone, because the laboratory is not ground truth here: the epic turned up a
sample whose silenced call was the correct one and whose laboratory result was a contamination
(private notes). So each silenced read needs a hand label — correct, wrong, or unknown — before any
candidate floor height can be scored.

## Done when

- [ ] Every one of the 113 reads is listed in the private notes with its gene, origin tag, aligned
      span, best identity, and the species call the floor suppressed.
- [ ] Each read carries a label: the suppressed call was **correct**, **wrong**, or **unknown**,
      with the evidence — the laboratory's own result for the sample, a repeat, or a culture that
      settled it.
- [ ] Where the laboratory's result and the suppressed call disagree, it is stated which of the two
      is believed and why, rather than defaulting to the laboratory.
- [ ] The counts are summarised in this ticket without sample identifiers: how many correct, wrong
      and unknown, split by which floor silenced them.

## Comments

2026-12-29: Split from the floor measurement so the labelling, which is laboratory work, does not
block on the analysis, which is not. Ticket 04 consumes the result. Both floors are covered rather
than only the 39 under 400: the 600 culture floor silences nearly twice as many reads and the same
question applies to it.

The read-level detail belongs in the private notes (`read-trimming-08.md`), not here; this ticket
carries only the counts. The baselines to read the reads out of are under
`D:\cosmic-myc\baselines\read-trimming\` (`cache.v96.sqlite`, `lab_comparison.v96.tsv`).
