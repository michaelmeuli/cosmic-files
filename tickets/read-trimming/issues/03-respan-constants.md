# Re-derive MIN_SPECIES_SPAN_SHARE, whose reason covers only short reads

Status: ready-for-human
Priority: normal
Blocked by: 02

## Problem

`MIN_SPECIES_SPAN_SHARE` is 0.80. It was once justified partly by the end-trimming step ticket 02
removed ("a 15-column trimming step"); that clause has since been dropped from the doc comment and
from `docs/SHORT_REFERENCES.md` §5, and what remains is the indel argument: full-length references
of the right species shorten their alignments by a fixed number of bases (16S variable regions
differing by 10–15 bp), which is a large share of a short read (rrs Mtb, ~170 bp). With the
boundary now read-only, every hit of one read ends where the read does, so spans differ only by
genuine alignment extent and indels.

That reason holds for short reads only, while the same share applies to every gene of
`needs_covering_hits`, including 16S, rpoB and hsp65 reads three times as long. On a 474-column 16S
read, 20 % is 95 bases of shortfall that `covering_hits` still admits, far more than 10–15 bp of
indels explain. The wording was repaired; the number was not re-derived.

Leaving 0.80 standing under a justification that covers only part of its use is how the next
ticket gets misdirected the way lab-comparison/02 was, whose own title said "reference" for two
revisions while the record was full length.

## Done when

- [ ] The before/after run of ticket 02 reports the distribution of `ref_span` ratios against
      `longest_close_hit` among hits of at least `MIN_SEQ_ID_IDENTITY`, per gene.
- [ ] `MIN_SPECIES_SPAN_SHARE` is set from that distribution, or deliberately left at 0.80, and its
      doc comment states the reason that now holds. If the genes need different shares, it becomes
      per-gene.
- [ ] `just lab-id-test` before and after says what moved.
- [ ] `docs/SHORT_REFERENCES.md` §5 ("80 %, not more") records the new derivation, replacing the
      short-read indel argument it gives now; §7 (`prefer_long_reference`) follows if rpoB/hsp65
      get a share of their own.

## Comments

2026-12-27: Needs a person because the number is a judgement about how much shortfall a species call
may rest on, not something the data settles on its own. `prefer_long_reference` uses the same
constant for rpoB and hsp65, where partial records are normal, so a single new value may not serve
both arms of `needs_covering_hits`.

2026-12-28: Ticket 01's run gives the first half of the input, before 02: on the 3,519 reads whose
species did not change, mean best identity rose 0.23 points, and 2,938 of them had an identity that
moved at all, by as much as -6.7 and +12.2. So spans and identities are both moving well beyond
rounding, and the share a call may rest on cannot be re-derived from the old numbers.

2026-12-28: **`MIN_REPORT_MEAN_QUALITY` belongs to this ticket's class** and is added to it here
rather than getting one of its own. It gates a read on the mean quality *of the trimmed read*, so a
trim that cuts bad ends raises the very number the gate reads: 125 reads left `LowQuality` in ticket
01's run and only 72 stayed, while `TooShort` grew. Decided: it keeps reading the trimmed read — the
mean of what will actually be analysed is the useful quantity — but the constant's justification is
now as stale as `MIN_SPECIES_SPAN_SHARE`'s, and whether 20 still separates anything has to be
re-measured here, not assumed.

2026-12-28: **Every identity floor now reads a lower number, and that is one fact, not several.**
`trim_alignment_ends` never returned an alignment of lower identity than its input — the safety net
guaranteed it — so removing it (ticket 02) can only lower a hit's identity, never raise it. Every
threshold compared against an identity is therefore stricter in effect than when it was chosen,
without anybody having chosen that:

- `MIN_H37RV_IDENTITY` (80 %), three copies of it, in `rpob.rs`, `rrl_mtb.rs` and `rrs_mtb.rs`.
  It gates whether a read is the gene at all; under it `call_rpob_rif` and its two siblings return
  no calls, which a report cannot tell apart from a wild-type read. An NTM rpoB read aligning to
  H37Rv in the low 80s with a noisy tail the old rule cut is the case to look for.
- `MIN_SEQ_ID_IDENTITY` (96 %), the reportability and caching bar.
- `MIN_SPECIES_IDENTITY_16S` (99 %) and `MIN_RRS3END_SPECIES_IDENTITY` (99 %).
- `TIE_MISMATCHES` and `LONG_REFERENCE_MARGIN`, which compare identities to each other rather than
  to a bar, and so move only if the two hits lose different amounts — which is the asymmetry this
  epic removed, so these two should now be *more* stable, not less.

None of them is to be moved on that reasoning alone. The before/after run of ticket 02 measures the
shift directly: it has every hit's identity on both sides for 10,305 reads, so what crossed each bar
and in which direction is countable rather than arguable. Raised by code review of 69b77960.

2026-12-29: Unblocked - ticket 02 is done and measured. The baseline this ticket needs now exists:
`D:\cosmic-myc\baselines\read-trimming\` holds `cache.v94.sqlite` + `lab_comparison.v94.tsv`
(version 94, before 02) and `cache.v96.sqlite` + `lab_comparison.v96.tsv` (after), with a README
and the analysis scripts. What 02's run showed for this
ticket: `app_level` moved species -4 and genus +6 over the 1,841 compared samples, so six reads now
fall below a species floor that untrimmed identity has made stricter. Those six are the first
reads to look at; they are named in the private notes (`read-trimming-06.md`).

The clearest single case is older than 02 and comes from ticket 01, found while reconciling the
mismatch checklist: one hsp65 read named its species at 96.85 % over 381 reference bases, agreeing
with the laboratory, and the shorter read scores 95.99 % - just under `MIN_SEQ_ID_IDENTITY` (96 %).
With that read silent, only a 16S read naming a different complex is left, and a sample that was
concordant became a `mismatch`. The floor did not move; what it measures did. Both directions are
in the lab-set record now - that sample is the regression, and a direct-detection 16S read whose
alignment fell from 419 to 369 bases (below `MIN_SPECIES_SPAN_16S`, 400) stopped naming anything at
all, while a third sample was *fixed* when trimming stopped a 400-base reference outscoring the
full-length records. Details in the private notes (`LAB_MISMATCHES.md`).

2026-12-29: The criterion by which `MIN_SEQ_ID_IDENTITY` is kept or moved here is ADR 0002's, not
this ticket's to re-argue: a withheld call beats a wrong one, but a floor earns its cost only where
it is shown to prevent wrong calls at the height it sits. The hsp65 case above is the awkward one
for that rule - the floor silenced a read that agreed with the laboratory - so it is evidence the
floor is too high for hsp65, not evidence that caution worked.
