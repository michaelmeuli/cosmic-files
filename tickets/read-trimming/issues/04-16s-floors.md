# Check the 16S identity and span floors against the new read extent

Status: ready-for-human
Priority: normal
Blocked by: 08

## Problem

Two changes of the epic push a 16S read's aligned span in opposite directions and the net is unknown:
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

- [ ] The before/after run reports, per 16S read, the change in read length, in aligned span and in
      best identity.
- [ ] It is stated how many reads crossed each of the three thresholds in each direction, and whether
      any crossing is a species call the laboratory contradicts.
- [ ] Each threshold is moved with a stated reason or deliberately kept, by the rule of ADR 0002,
      and `docs/SEQUENCING_CONSTANTS.md` matches.
- [ ] `MIN_SPECIES_SPAN_16S` is not closed as a single number: a floor is measured for
      `Ab1Origin::Direct` reads of their own, and `min_species_span_for` either gains a `Direct` arm
      or this ticket states why one number serves both origins.

## Comments

2026-12-27: Raised during the grilling of lab-comparison/02 and deliberately not folded into tickets
01 or 02: a threshold moved in the same commit as the trimming it responds to cannot be measured
against it.

2026-12-28: Ticket 01's before/after run already shows the floors biting, with only the read trim
changed and the alignment trim still in place: 26 reads fell under 400 and 33 under the culture 600,
8 came back out, and reads under a floor went 66 -> 117. Nine of the 14 extra `app_no_call` samples
are `app_less_specific -> app_no_call`, the shape a span floor makes. The Q20 extent the floors are
measured against lost 76 bases on average. None of that settles the new values — ticket 02 lengthens
every hit's span again — but it does settle that this ticket is required, not optional.

2026-12-28: **The absolute read extent has to be measured here**, not only the change in it. Ticket
01's diff was computed from the record cache, which stores no read length, so every figure it reports
is a delta against the old window mean. Re-deriving a span floor needs the distribution the floor cuts
across — what a routine Mbak14 read's usable extent actually is now — so the run this ticket drives
should record the extent itself, per gene, alongside the span and identity the boxes above ask for.
`QUAL_TRIM_WINDOW` (20) is also parked here by ticket 01, since the window and the floors cannot both
move in one step and still be measurable.

2026-12-29: Unblocked - ticket 02 is done and measured, and its run is the before/after this ticket
needs (`cache.v94.sqlite` / `lab_comparison.v94.tsv` vs `cache.v96.sqlite` /
`lab_comparison.v96.tsv`, under `D:\cosmic-myc\baselines\read-trimming\`). Of the 23 samples whose
identification changed, the moves at 16S were in
both directions: two gained a species where only the complex label had survived, five lost one to
`Mycobacterium sp.`, and `M. avium complex (MAC)` replaced `Mycobacterium sp.` on three. Net
concordance rose by 3 samples, so the floors are close but no longer sitting on the quantity they
were calibrated against.

2026-12-29: **The 400 floor is not one number.** `min_species_span_for` special-cases only
`(Rrs16S, Culture) => 600`; direct-detection reads fall through to the general 400 although their
product is the 566 bp IMM F / IMM R2 one, which aligns over only 450-500 bases, leaving them a
margin of some 50 where a culture read has 400 or more. That 400 was a stated choice for them, not
an oversight - the doc comment on `MIN_SPECIES_SPAN_16S_CULTURE` says direct reads keep it - but it
was reasoned from the product length, never measured against the calls it costs. Measuring it belongs here rather than in a ticket of its own
(decided 2026-12-29): this ticket already owns all three thresholds, and the same before/after run
answers both questions - over candidate heights of roughly 300-600, count correct calls gained
against wrong calls gained, separately per `Ab1Origin`, and pick by the rule of ADR 0002
(`docs/adr/0002-withheld-identification-beats-a-wrong-one.md`).

The labels that scoring needs come from ticket 08, which is why this ticket is now blocked by 08
rather than by the finished 02: at version 96 the floors silence 113 16S reads (39 under 400, 74
under the culture 600) and not one of them is yet labelled correct or wrong. Laboratory concordance
is no substitute - the epic found a silenced call that was right against a laboratory result that
was itself a contamination (private notes).

2027-01-02: **The five reads that crossed `MIN_SPECIES_IDENTITY_16S` are measured**, from the kept
baselines; they are named in the private notes (`read-trimming-04.md`). All five went `match` →
`app_less_specific`, each losing a species the laboratory also reported, and all five now sit
between **98.73 % and 98.99 %** — inside 0.3 points below the 99 % bar, from 99.09–99.89 % before.
None of them is a span case: they are identity alone.

That is this epic's most concentrated evidence on any floor — five correct calls lost, no wrong call
prevented among them — and it is why this ticket, not `03`, is where the 16S identity question was
argued. By ADR 0002's corollary a floor that silences correct calls and prevents none is loss, so
the question for 99 % is not whether it moves but how far: the five sit in a band 0.3 points wide,
so a single candidate height around 98.5 % would recover all five, and ticket 08's labels decide
what that costs in wrong calls. Two samples moved the other way in the same run (gaining a species
where only the complex label survived), and they belong in the same scoring.

`MIN_SEQ_ID_IDENTITY` (96 %) is **not** part of this: ticket 03 measured it and kept it.
