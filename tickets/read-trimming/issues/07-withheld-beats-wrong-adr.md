# Record the rule by which an identity or span floor is chosen

Status: done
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

- [x] `docs/adr/` holds an ADR stating the asymmetry, the corollary, and what a floor is therefore
      measured against: correct calls gained versus wrong calls gained at candidate heights, over a
      hand-labelled set rather than against laboratory concordance alone.
- [x] It names which constants it governs and says explicitly that it does not govern the grading
      thresholds (`RESISTANT_RANK_BELOW`), which come from the WHO catalogue, not from us.
- [x] `docs/SEQUENCING_CONSTANTS.md` points at it, so the numbers and the criterion are one click
      apart.
- [x] Tickets 03 and 04 reference it instead of restating the trade-off.

## Comments

2026-12-29: Split out of the floor work deliberately. The rule governs ticket 04 as well as the
direct-detection floor folded into it, and 04 has an acceptance item that cannot be judged without
it. It is not listed as a blocker of 03 or 04 because it is this ticket's whole output - one
document - and holding either hostage to it would only stall the measurement; both name ADR 0002
directly instead, so the reference survives this ticket being closed. No code changes here and no `ANALYSIS_VERSION` bump: this ticket writes down a decision
that is already being applied, so that the next floor is argued against it rather than against
whichever read is at hand.

2026-12-29: Done. ADR [0002](../../../docs/adr/0002-withheld-identification-beats-a-wrong-one.md)
records the rule, the corollary and what a floor is measured against, and names the constants it
governs - the seven identification floors plus `MIN_H37RV_IDENTITY`, which withholds resistance
calls on the same logic. Two scope lines were settled while writing it: `MIN_SEQ_ID_IDENTITY`
does double duty as the reporting bar and the cache bar, and only the reporting side is a clinical
decision; and `TIE_MISMATCHES` is excluded as well as `RESISTANT_RANK_BELOW`, since it decides
whether two references are named *together*, not whether either is named at all - naming both is
itself the cautious answer.

`docs/SEQUENCING_CONSTANTS.md` points at it three times (section 1, and after the tables of
sections 3 and 7), and the doc comments of `MIN_SPECIES_SPAN_16S` and `MIN_SEQ_ID_IDENTITY`
carry the pointer the way `catalogue_cds.rs` carries ADR 0001's. Tickets 03 and 04 now name the
ADR rather than this ticket, so the reference survives the ticket's closure. No code behaviour
changed and no `ANALYSIS_VERSION` bump.
