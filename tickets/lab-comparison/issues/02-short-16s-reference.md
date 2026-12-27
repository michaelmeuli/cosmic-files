# A short 16S alignment can outscore longer ones

Status: ready-for-human
Priority: high

## Problem

One mismatch decides between two full-length 16S records: `NR_178462.1` (*M. spongiae*) wins at
99.50 % over 400 aligned bases against 99.37 % over 474 for the *M. intracellulare* subsp.
*chimaera* records. The sample is in the private notes (`lab-comparison-02.md`, folder:
`CLAUDE.local.md`).

The first version of this ticket proposed extending `prefer_long_reference`
([SHORT_REFERENCES.md](../../../docs/SHORT_REFERENCES.md) §7) to 16S. Reading the code shows that
three of its premises do not hold:

- **The reference is not short.** `NR_178462.1` is 1,398 bp in `res/sequences/myco_rrs.fasta`, above
  the 1,200 bp floor every NCBI 16S record passes (§2). What is short is the *alignment*: 400
  columns survive `trim_alignment_ends_with(TrimRule::STRICT_16S)` against 474 for the chimaera
  hits. Why the spongiae alignment loses those 74 columns is still to confirm.
- **`prefer_long_reference` cannot be extended to 16S, and would not fire.** It and `covering_hits`
  are the two arms of one `if needs_covering_hits(gene)` in `batch::species_hits_spanning`, and 16S
  takes the first arm. Running both would change nothing here: the rule only promotes a longer
  reference when the leading hit covers **less than 80 %** of its span, and 400 / 474 = 84.4 %.
- **The same 84.4 % is why `covering_hits` keeps the hit.** Its threshold is 474 × 0.80 = 379 bases.

So the only knob that reaches this case is `MIN_SPECIES_SPAN_SHARE`, which 16S shares with rrs Mtb.

## Decide

- **Accept the case.** Two mismatches in 400 bases against three in 474 is a genuine near-tie, and
  the laboratory's own identification settles it from the sample history, not from the read.
- **A per-gene share.** 16S would need more than 84.4 %, so this is a second constant, not a raise
  of the shared one: §5 argues for 80 % over the old 95 % precisely because the ~170 bp rrs Mtb
  reads need the slack.
- **Change the trimming instead.** If the 74 lost columns are a tail that `STRICT_16S` cuts off the
  spongiae alignment while the chimaera ones keep theirs, the identity is inflated by the rule, not
  by the reference, and `TrimRule` is the place to fix it.

Check before deciding: the spongiae hit spans exactly 400, the `MIN_SPECIES_SPAN_16S` floor. If the
read is a culture read (`LC…`), the floor is 600 (`MIN_SPECIES_SPAN_16S_CULTURE`) and the hit is
already out, which would close the ticket without a code change.

## Done when

- [ ] It is checked whether the read is a culture read (private notes).
- [ ] The 74 lost alignment columns have an explanation.
- [ ] One of the three options is chosen; if it moves a constant, `just lab-id-test` before and
      after says what else moved.
- [ ] [SHORT_REFERENCES.md](../../../docs/SHORT_REFERENCES.md) records the decision. §5 and §7 trace
      inflated identity to truncated *references*; a full-length reference whose alignment is
      trimmed back is only touched by "What is not covered".
- [ ] If a species call changes, a `golden_calls.txt` case pins it.

## Comments

2026-12-27: Rewritten. The title said "reference", the record is full length; the proposed fix would
have been a no-op on this case. The decision is now about `MIN_SPECIES_SPAN_SHARE` or `TrimRule`,
and `needs-triage` became `ready-for-human`, since all three options are a judgement call.
