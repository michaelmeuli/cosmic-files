# A withheld identification beats a wrong one

Every identity and span floor in the analysis decides the same question — is this read good enough
to name a species from? — and every one of them was set against whichever read the laboratory
happened to have when it was written. The numbers are recorded in
[SEQUENCING_CONSTANTS.md](../SEQUENCING_CONSTANTS.md); the criterion was not, so each of them reads
in the code as a magic number and the next person to move one has nothing to move it by. We
therefore record the rule the laboratory works to: **a withheld call costs a repeat, a wrong call
can misdirect treatment, so where the two cannot both be avoided the analysis withholds.** The trade
is deliberately asymmetric. A read that names nothing is a nuisance the laboratory already knows how
to answer — it repeats the sequencing, or reads another gene of the same sample. A read that names
the wrong mycobacterium is believed, and a *M. tuberculosis* complex result and an *M. abscessus*
result lead to different drugs for different durations.

The rule has a corollary that has to be recorded with it, because without it the rule justifies any
floor at all: **a floor earns its cost only where it is shown to prevent wrong calls at the height
it sits.** A floor that silences correct calls and prevents no wrong ones is not caution, it is
loss, and raising a floor "to be safe" is a decision with a victim. The epic that prompted this
produced exactly that case: a 16S read whose alignment fell under `MIN_SPECIES_SPAN_16S` had been
naming the *M. abscessus* / *M. chelonae* complex at 100 %, the laboratory had reported *M.
tuberculosis*, and the laboratory's result was the contamination. The floor silenced the one correct
call in the sample (private notes, `read-trimming-06.md`).

So the floors are **not** measured against agreement with the laboratory. The laboratory is not
ground truth here — it is a second observer with its own contamination and transcription errors, and
optimising for concordance buys a wrong call for a right one at parity. A floor is measured instead
over candidate heights against a **hand-labelled** set of the reads it silences, each labelled
correct, wrong or unknown from the laboratory's own result *plus* whatever settled the sample
afterwards: a repeat, a culture, a second gene. The quantity to compare at each candidate height is
correct calls gained against wrong calls gained, with the asymmetry above deciding ties, and
"unknown" counted as neither rather than quietly as one of them.

## Which constants this governs

The floors that withhold an identification: `MIN_SEQ_ID_IDENTITY` (96),
`MIN_SPECIES_IDENTITY_16S` (99), `MIN_RRS3END_SPECIES_IDENTITY` (99), `MIN_SPECIES_SPAN` (100),
`MIN_SPECIES_SPAN_16S` (400), `MIN_SPECIES_SPAN_16S_CULTURE` (600) and `MIN_SPECIES_SPAN_SHARE`
(0.80) — and `MIN_H37RV_IDENTITY` (80), which withholds a resistance call rather than an
identification but trades the same two errors against each other, and so is decided the same way. The
resistance side already leans further than this rule asks: of the MTBC assays only pncA and the rpoB
RRDR can return a susceptible verdict at all, the rest being resistant-or-undetermined by design,
because their products read too little of their gene — or their drug has too many other mechanisms —
for a wild-type read to mean susceptible ([RESISTANCE.md](../RESISTANCE.md)).

`MIN_SEQ_ID_IDENTITY` does double duty: it is the reporting bar *and* the bar above which hits are
cached. Only the reporting side is governed here. What is worth storing is a question about disk,
and it must follow the reporting decision rather than constrain it.

It does **not** govern the grading thresholds. `RESISTANT_RANK_BELOW` (2) and the confidence ranks
around it are the WHO catalogue's statement about an allele, not our judgement about a read: the
catalogue decided what "Uncertain significance" means and we do not get to be more or less cautious
than it by moving the rank. Nor does it govern `TIE_MISMATCHES` (0.5), which is not a floor — it
decides whether two references are named *together*, not whether either is named at all, and naming
both is itself the cautious answer.

## Considered options

**Maximise agreement with the laboratory.** This was the implicit status quo: `just lab-id-test`
reports concordance, and a change that raised it looked like an improvement. It fails on two counts.
The laboratory can be the wrong one, as above, so the metric rewards reproducing its errors. And it
is two-sided, so it is indifferent between a floor that gains one correct call and loses one wrong
one and a floor that does the reverse — which is precisely the trade this decision is about.

**Report every call with its identity and span, and let the reader judge.** Attractive, because it
keeps information instead of discarding it, and it is what the "show alignments below 96 % identity"
button already does on request. It fails because the reports are read as results, not as evidence,
and more concretely because `sample_summary` combines each read's candidate taxa by **intersection**:
a wrong read does not sit politely beside a right one, it shares no taxon with it and makes the whole
sample `Discordant`, which yields no identification at all. One wrong read is therefore not one wrong
line in a report — it can cost the sample's identification outright.

**Treat the two errors as equal** and set each floor where total errors are fewest. Rejected on the
clinical ground: the errors have different costs to a patient, so the arithmetic that treats them as
interchangeable is answering a question nobody asked.

## Consequences

A floor can now only be moved from a labelled set, so moving one is gated on laboratory work
(`tickets/read-trimming/issues/08-label-silenced-reads.md`) rather than on an afternoon with the
cache. Floors will move rarely and with a paper trail. That is the intended cost: the previous
régime, where a floor could be set against one read, is what produced numbers nobody can now defend.

Because the cost is accepted rather than denied, it has to stay visible. A read silenced by a floor
must say which floor silenced it — `no_species_span` names the span it fell short of, `genus_call`
reports the genus rather than nothing — so that a silenced correct call shows up as a no-call to be
investigated and not as an absence. This is already the behaviour; the rule is what makes it
required.

The rule applies to a **read**, while the laboratory's question is about a **sample**. One silenced
read is not one lost identification: another gene of the same sample may still name it, and the
sample summary is where that is resolved. A floor's cost is therefore to be counted at both levels,
and the read-level count will always look worse than the sample-level one.

Lowering a floor is not the only answer to one that silences correct calls, and often not the best.
The same silence is removed by giving the read more usable extent (the trimming work of this epic) or
by adding the reference whose absence made the read score low (`SHORT_REFERENCES.md`), and both of
those remove the wrong calls as well. A floor is the blunt instrument of last resort, which is why
the corollary matters: before moving one, check whether the floor is the thing that is wrong.
