# A short 16S alignment can outscore longer ones

Status: done
Priority: high

## Problem

One mismatch decides between two full-length 16S records: `NR_178462.1` (*M. spongiae*) wins at
99.50 % over 400 aligned bases against 99.37 % over 474 for the *M. intracellulare* subsp.
*chimaera* records. The sample is in the private notes (`lab-comparison-02.md`, folder:
`CLAUDE.local.md`; the read's numbers are in `lab-comparison-03.md`).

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

- [x] It is checked whether the read is a culture read (private notes).
- [x] The 74 lost alignment columns have an explanation.
- [x] One of the three options is chosen: **the third, change the trimming** — and further than
      this ticket proposed. See the decision below.
- [x] The work is carried by the [read-trimming](../../read-trimming/epic.md) epic, which this
      ticket is the regression case of. `SHORT_REFERENCES.md`, the before/after runs and the
      `golden_calls.txt` case are its
      [02](../../read-trimming/issues/02-remove-alignment-trimming.md) and
      [03](../../read-trimming/issues/03-respan-constants.md).

## Comments

2026-12-27: Rewritten. The title said "reference", the record is full length; the proposed fix would
have been a no-op on this case. The decision is now about `MIN_SPECIES_SPAN_SHARE` or `TrimRule`,
and `needs-triage` became `ready-for-human`, since all three options are a judgement call.

2026-12-27: The two checks are done, and they point at the trimming. The decision itself is
untouched and still a person's.

**The read is a direct-detection read, not a culture read**, so the shortcut does not fire. Its
marker is the direct tag, which `ab1_filename::ab1_origin` maps to `Ab1Origin::Direct`; the floor
is therefore `MIN_SPECIES_SPAN_16S` (400), not the 600 of `MIN_SPECIES_SPAN_16S_CULTURE`, and the
spongiae hit's scored span of exactly 400 clears it with nothing to spare. One base less and the
ticket would have closed itself.

**The 74 columns are at the read's 5′ end, and `STRICT_16S` is what removes them.** Measured
against the committed references (`just lab-id-hits`, plus a throwaway probe on `align_to_ref` and
`trim_alignment_ends_with`):

| | aligned span | untrimmed identity | scored span | identity |
|---|---|---|---|---|
| *M. spongiae* `NR_178462.1` | 477 | **96.01 %** | 400 | **99.50 %** |
| *M. intracellulare* subsp. *chimaera* `NR_117228.1` | 475 | **99.37 %** | 474 | **99.37 %** |

Both alignments start at read base 0 and end at the same column; the read is 473 Q20 bases. The
first 74 columns carry **15** mismatches and gaps against spongiae and **3** against chimaera. At
20 columns and 90 %, `STRICT_16S` therefore eats the spongiae end and keeps going until a clean
window (query_start 72), while the chimaera alignment passes untouched.

So the ranking is not decided by either record's length, nor by the aligner: **untrimmed, chimaera
wins by 3.4 points**. The trimming removes exactly the stretch in which spongiae is wrong, and
identity is matches over the *scored* span, so what is cut away leaves the denominator with it.
That is the third option's premise, now confirmed; the first option's "genuine near-tie" reading
does not survive the untrimmed numbers (two mismatches in 400 against one in 474 is the comparison
*after* the rule has already chosen what to count).

Worth weighing before deciding: trimming per reference is what makes two hits of one read
comparable on different scales, and the 5′ end of a 16S read is where trimming genuinely earns its
keep. A rule that trims but then scores over the original aligned span, or that trims both hits to
their common columns, would keep the protection and drop the distortion. Neither is what
`TrimRule` does today, and either changes every 16S call, so `just lab-id-test` before and after is
the measurement the third box asks for.

2026-12-27: **Decision — the third option, and the rule goes rather than moves.** Closed as diagnosed;
the work is the [read-trimming](../../read-trimming/epic.md) epic.

Grilling the case produced three findings this ticket had not reached:

- **The read's 5′ end is sound, so the lost columns are real differences, not noise.** The read
  disagrees with the *M. spongiae* record at 15 positions in the first 74 columns and with the
  chimaera records at 3. Were those bases noisy basecalls, every reference would show them. So
  `STRICT_16S` did not trim a bad read end; it trimmed the stretch in which one reference is wrong.
- **The boundary being reference-dependent is the defect, not its strictness.** A trim decided by
  agreement with the reference cuts hardest where a reference is most wrong, and identity is matches
  over the surviving span, so the cut columns leave the denominator with them. The safety net that
  refuses a trim lowering identity makes this monotone: trimming can only raise a hit, and raises a
  reference that is wrong over one contiguous stretch the most. `TrimRule::STANDARD` has the same
  defect in kind, weaker only because 15 columns at 70 % tolerates four errors.
- **`STRICT_16S` was compensating at the wrong layer.** `trim_to_min_quality` keeps the region
  between the first and last 15-base window whose *mean* Phred reaches 20, and a mean passes twelve
  good bases together with three unusable ones. That is the "5 of 6 mismatches in the last 6 bases"
  case `STRICT_16S` names, and at the alignment layer it had no quality data, so agreement with a
  reference was the only signal available to it.

So neither of the first two options is right: option 1's "genuine near-tie" does not survive the
untrimmed numbers, and `MIN_SPECIES_SPAN_SHARE` would be a knob compensating for a rule that should
not exist — its own justification is the removed trimming step
([read-trimming/03](../../read-trimming/issues/03-respan-constants.md)).

Two findings were separated out. `TIE_MISMATCHES` stays as it is, by decision, although the hit won
alone by 0.008 identity points (window 0.5 / 400 = 0.125 %, gap 0.133 %). The *M. spongiae* record
itself is [03](03-spongiae-record.md): it is the sole tied hit in both samples it appears in, in two
unrelated neighbourhoods, and only the first of them is this trimming defect.

2026-12-30: The second sample turned out to depend on trimming as well: read-trimming/01's quality
trim of the read (version 94), not this ticket's alignment-end trim. See
[03](03-spongiae-record.md), closed as `wontfix`.
