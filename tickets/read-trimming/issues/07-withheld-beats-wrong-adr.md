# Record the rule by which an identity or span floor is chosen

Status: ready-for-agent
Priority: normal

## Problem

Every identity and span floor in the analysis is a trade between two kinds of error, and the trade
has never been written down. `MIN_SEQ_ID_IDENTITY` (96 %), `MIN_SPECIES_IDENTITY_16S` (99 %),
`MIN_SPECIES_SPAN_16S` (400), `MIN_SPECIES_SPAN_16S_CULTURE` (600) and
`MIN_RRS3END_SPECIES_IDENTITY` (99 %) were each set against a read the laboratory happened to have,
and `docs/SEQUENCING_CONSTANTS.md` records the number without recording the criterion. So the next
person to move one has no rule to move it by, and tickets 03 and 04 each have to re-argue the same
question from scratch.

The rule the laboratory works to is that a withheld call costs a repeat, while a wrong species call
can send a patient down the wrong treatment: **losing a bad read is better than a false
identification.** That is not symmetric and it is not obvious from the code, where the floors read
as arbitrary magic numbers.

It also has a corollary that must be recorded with it, or the rule becomes an excuse for any floor
at all: a floor only earns its cost once it is shown to prevent wrong calls *at the height it sits*.
A floor that silences correct calls and prevents none is not caution, it is loss. The epic produced
a case of exactly that: a sample whose 16S alignment fell below 400 and whose suppressed call was
the correct one, against a laboratory result that was itself a contamination (private notes,
`read-trimming-06.md`). Concordance with the laboratory is therefore not the measure either — the
laboratory can be the wrong one.

## Done when

- [ ] `docs/adr/` holds an ADR stating the asymmetry, the corollary, and what a floor is therefore
      measured against: correct calls gained versus wrong calls gained at candidate heights, over a
      hand-labelled set rather than against laboratory concordance alone.
- [ ] It names which constants it governs and says explicitly that it does not govern the grading
      thresholds (`RESISTANT_RANK_BELOW`), which come from the WHO catalogue, not from us.
- [ ] `docs/SEQUENCING_CONSTANTS.md` points at it, so the numbers and the criterion are one click
      apart.
- [ ] Tickets 03 and 04 reference it instead of restating the trade-off.

## Comments

2026-12-29: Split out of the floor work deliberately. The rule governs ticket 04 as well as the
direct-detection floor folded into it, and 04 is unblocked and startable now without a criterion to
decide by. No code changes here and no `ANALYSIS_VERSION` bump: this ticket writes down a decision
that is already being applied, so that the next floor is argued against it rather than against
whichever read is at hand.
