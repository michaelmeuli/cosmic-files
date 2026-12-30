# Check whether the M. spongiae 16S record is itself the common factor

Status: wontfix
Priority: high

## Problem

*M. spongiae* `NR_178462.1` is named in exactly two samples of the comparison set, and in **both** it
is the sole tied hit, in two unrelated neighbourhoods (samples and reads: see the private notes,
`lab-comparison-03.md`, folder: `CLAUDE.local.md`):

- In one, against the *M. avium* complex, it leads the four *M. intracellulare* subsp. *chimaera*
  records. That lead is the trimming defect of ticket 02 and the
  [read-trimming](../../read-trimming/epic.md) epic removes it: the read disagrees with spongiae at
  15 positions in the first 74 columns and with chimaera at 3, so trimming erases the stretch in
  which spongiae is wrong.
- In the other, against *M. asiaticum*, *M. vicinigordonae*, *M. paragordonae* and *M. alsense*, it
  leads by one mismatch over ~650 columns with the spans within 10 bases of each other. **There is no
  trimming asymmetry here**, so the epic will not touch this call. A sibling read of the same sample
  names the complex of the first case and a third names *M. gordonae* complex, so the sample is read
  as two isolates; that reading stands, but it does not explain why spongiae is the one that wins.

A single record that wins alone, narrowly, in two unrelated parts of the tree is the signature of a
mis-deposited or chimeric 16S record. *M. spongiae* was described in 2022 from one marine-sponge
isolate. If the record is the problem, the trimming work is a workaround for one bad reference in the
first sample and no fix at all for the second.

The GTDB genome `GCF_018278905.1` gives the **identical** identity to `NR_178462.1` in both samples,
so the two-source cross-check cannot see this: `sources_differ` can never fire on it.

## Done when

- [ ] `NR_178462.1` is aligned against the *M. intracellulare* and *M. asiaticum* type-strain 16S and
      it is stated whether it sits oddly between them (e.g. one half matching one group and the other
      half the other, which is what a chimeric amplicon looks like).
- [ ] It is checked against `GCF_018278905.1`'s own 16S, to see whether the genome corroborates the
      record or merely repeats it.
- [ ] One of: the record is sound and both calls stand on their merits; the record is excluded from
      the 16S pool with the reason recorded in `res/sequences/sequences.toml` or `ref_pool`; or the
      case is left open with what was found.
- [ ] If a species call changes, `just lab-id-test` before and after says what else moved and a
      `golden_calls.txt` case pins it.

## Comments

2026-12-27: Raised during the grilling of
[02](02-short-16s-reference.md). Kept out of the read-trimming epic on purpose: that epic's subject
is a rule, this one's is a reference record, and the second sample shows the two are independent.

## Answer

2026-12-30: **Not done; the premise is gone.** By version 96 *M. spongiae* `NR_178462.1` is not the
sole tied hit in either sample (figures in the private notes):

- In the first sample it is no longer among the hits at all; the read names *M. intracellulare*
  subsp. *chimaera* at 100 %.
- In the second, the ticket was wrong that the trimming work would not touch the call. The
  alignment-end trim of 02 did not, but the quality trim of
  [read-trimming/01](../../read-trimming/issues/01-quality-trim.md) (version 94) shortened the
  read, and spongiae's one-mismatch lead was in the removed tail. It now ties at the same identity
  over the same span with *M. intracellulare* subsp. *chimaera*, *M. marinum*, *M. ulcerans*,
  *M. haemophilum* and *M. vulneris*, and the read reports *Mycobacterium* sp.

So both sole ties came from the read's tail, not from the record. No call rests on spongiae, so the
chimera check was not run. If the record wins alone again, that is a new ticket.
