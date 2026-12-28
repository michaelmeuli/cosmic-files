# Re-derive MIN_SPECIES_SPAN_SHARE, whose reason was deleted

Status: ready-for-human
Priority: normal
Blocked by: 02

## Problem

`MIN_SPECIES_SPAN_SHARE` is 0.80, and its doc comment justifies that number by the trimming step
ticket 02 removes: "full-length references of the right species stay in although end trimming and
indels shorten their alignments by a fixed number of bases (a 15-column trimming step), which is a
large share of a short read (rrs Mtb, ~170 bp)". Once the boundary is read-only, every hit of one
read is trimmed identically, so spans differ only by genuine alignment extent and indels. The slack
that absorbed a trimming step is still there with nothing to absorb: on a 474-column 16S read, 20 %
is 95 bases of unexplained shortfall that `covering_hits` still admits.

Leaving 0.80 standing under a justification that has been deleted is how the next ticket gets
misdirected the way lab-comparison/02 was, whose own title said "reference" for two revisions while
the record was full length.

## Done when

- [ ] The before/after run of ticket 02 reports the distribution of `ref_span` ratios against
      `longest_close_hit` among hits of at least `MIN_SEQ_ID_IDENTITY`, per gene.
- [ ] `MIN_SPECIES_SPAN_SHARE` is set from that distribution, or deliberately left at 0.80, and its
      doc comment states the reason that now holds. If the genes need different shares, it becomes
      per-gene.
- [ ] `just lab-id-test` before and after says what moved.
- [ ] `docs/SHORT_REFERENCES.md` records the new derivation; its sections 5 and 7 argue the present
      value from truncated references and the old trimming step.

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
