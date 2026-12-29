# Judge a pncA read on the graded sites, not on all 191 listed ones

Status: ready-for-agent
Priority: normal

## Problem

`is_susceptible_pnca` only says "susceptible" when the read covered **every** catalogue site the
gene lists. On the lab set that costs 55 reads a verdict they could give.

Measured at `ANALYSIS_VERSION` 96 (`read-trimming/06`): of 237 usable pncA reads, **72 sit at
exactly `sites_read = (189, 191)`** and 55 of those report no verdict at all. They are all reads
whose alignment covers reference 0..596 of pncA's 611-base called region (`c.-50..c.561`), two
listed sites short:

- `c.546`, codon 183 — the catalogue's only allele there is `p.Val183Leu`, **"Uncertain
  significance"**;
- `c.560` — `c.560G>A`, **"Not assoc w R - Interim"**.

Neither allele is graded below `RESISTANT_RANK_BELOW` (2), so neither can ever make a read
resistant. A read two such sites short is therefore withheld from a susceptible verdict by sites
that could not have changed it. The reads are not poor, carry no findings, and reach every graded
site in the product.

`read-trimming/06`'s cut-site warning is correctly silent on them: it names only graded sites, which
is what makes it quiet on good reads. The mismatch is between the two scopes — the warning asks
about graded sites, the verdict about listed ones — so a read can fall in the gap and say nothing at
all. After 06 this is the largest remaining source of silent catalogue-gene reads: 157 of 456 have
no verdict, no warning and no poor-read reason, and this class is the biggest single block of them.

## Scope

pncA only. The other ten genes are resistant-or-undetermined (`catalogue_cds::is_susceptible`
returns `Some(false)` or `None`), so they have no susceptible verdict to withhold and nothing to
relax.

## The question to settle first

Whether "susceptible" should mean *every listed site is wild type* or *every site that could make it
resistant is wild type*. Both are defensible:

- **Graded sites only** (the change): the verdict then means what the report says it means — no
  resistance-associated allele was found — and 55 reads gain it. An "Uncertain significance" allele
  cannot support a resistance call today, so missing it changes nothing a reader could act on.
- **All listed sites** (today): a site graded "Uncertain significance" in WHO catalogue v2 can be
  regraded in v3, and a susceptible verdict from a read that never covered it would then have been
  issued on a site that now matters. The catalogue is pinned (`tbdb.toml`), so a regrade arrives
  with a deliberate `just tbdb-pin`, not silently.

Recommend graded sites only, with the uncovered listed sites named. The honest form of today's
behaviour is not withholding the verdict — it is giving it and saying which non-graded sites the
read did not reach, which is the shape `read-trimming/06` already built for the graded ones.

## Done when

- [ ] The question above is settled and recorded here.
- [ ] If relaxed: `is_susceptible_pnca` judges the graded sites, and a read missing only ungraded
      ones gets its verdict. The 55 reads are re-counted to confirm they become susceptible rather
      than resistant (none of them carries a finding today, so none should).
- [ ] Whatever is decided, a pncA read with no verdict says why — either through the existing
      cut-site warning or through a statement naming the ungraded sites it missed. No pncA read ends
      up silent with nothing to repeat.
- [ ] `ANALYSIS_VERSION` bumped if the verdicts change, and `golden_calls` regenerated.
- [ ] `docs/RESISTANCE.md` says which sites a susceptible pncA verdict rests on.

## Comments

2026-12-29: Opened from `read-trimming/06`'s lab-set measurement, which found the class while
checking why 11 of the 22 eligible reads that lost a resistant verdict in `read-trimming/01` carry no
cut-site warning. Seven of those 11 are in this class. The per-read list is in the private notes
(`read-trimming-06.md`).

Note that `(189, 191)` is not a property of ticket 01's trimming: it is where the pncA-Ber forward
read ends relative to the catalogue's last two listed sites, so these reads were two sites short
before the epic as well. Ticket 01 is what turned some of them from resistant into silent, which is
how the class came to light.
