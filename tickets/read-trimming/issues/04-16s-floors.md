# Check the 16S identity and span floors against the new read extent

Status: ready-for-human
Priority: normal
Blocked by: 02

## Problem

Two changes of the epic push a 16S read's scored span in opposite directions and the net is unknown:
removing alignment trimming lengthens every hit's span, while Mott's trailing-sum with a 5-base end
run shortens the read itself. Three thresholds sit in that gap:

- `MIN_SPECIES_IDENTITY_16S` (99 %), the bar a 5'-part 16S read must clear to name a species rather
  than the genus. Reads that only cleared it because their disagreeing end was trimmed away will now
  fall below, which is correct, but reads whose true identity is above it must not fall below through
  a shorter read.
- `MIN_SPECIES_SPAN_16S` (400) and `MIN_SPECIES_SPAN_16S_CULTURE` (600). A culture read trimmed below
  600 loses its species call silently, and 400 is already a floor set just below one routine read.

These are not to be moved on the theory above. They are to be measured once ticket 02 has landed and
then moved, or deliberately kept.

## Done when

- [ ] The before/after run reports, per 16S read, the change in read length, in scored span and in
      best identity.
- [ ] It is stated how many reads crossed each of the three thresholds in each direction, and whether
      any crossing is a species call the laboratory contradicts.
- [ ] Each threshold is moved with a stated reason or deliberately kept, and
      `docs/SEQUENCING_CONSTANTS.md` matches.

## Comments

2026-12-27: Raised during the grilling of lab-comparison/02 and deliberately not folded into tickets
01 or 02: a threshold moved in the same commit as the trimming it responds to cannot be measured
against it.
