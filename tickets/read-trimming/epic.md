# The trim boundary is a property of the read

## Goal

A read's usable extent is decided once, from the read's own quality, and is the same whatever
reference it is aligned to. No rule that trims an alignment by its agreement with a reference
survives, because such a rule cuts hardest where a reference is most wrong and identity is matches
over the trimmed span, so the cut columns leave the denominator with them and the wrong reference
wins.

## Why

`TrimRule::STRICT_16S` (commit eccf87bc, `ANALYSIS_VERSION` 82) was meant to trim the read's noisy
ends harder. Applied at the alignment layer it had no quality data to go on and could only infer a
bad read end from reference disagreement, which turned it into a ranking lever: it flipped a correct
16S species call into a wrong one against the laboratory's own identification
([lab-comparison/02](../lab-comparison/issues/02-short-16s-reference.md), sample in the private
notes). The compensation belonged in `trim_to_min_quality`, whose 15-base window *mean* of Phred 20
is what let a handful of unusable end bases through in the first place.

## Done when

- `trim_to_min_quality` decides the boundary from quality alone, strictly enough to cover the case
  `STRICT_16S` was written for.
- `trim_alignment_ends`, `trim_alignment_ends_with` and `TrimRule` are gone from every scoring and
  drawing path, so a hit's identity is computed over every column it aligns.
- The constants whose justification was the removed trimming step are re-derived from measurement.
- `just lab-id-test` and the resistance calls are compared before and after each step, and the
  regression case of lab-comparison/02 is identified as the laboratory identifies it.
- A catalogue site the trim leaves outside the usable extent is reported as not judged, rather than
  the gene's verdict quietly going missing.

## Out of scope

- `TIE_MISMATCHES` and the width of the tie window (decided: unchanged).
- Whether any single reference record is itself suspect
  ([lab-comparison/03](../lab-comparison/issues/03-spongiae-record.md)).
- The semiglobal clip and the alignment PDFs' display windows, which are not quality trimming: a row
  is still drawn only over the reference span it aligns to.
