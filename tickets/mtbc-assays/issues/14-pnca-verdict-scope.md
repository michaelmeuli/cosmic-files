# Judge a pncA read on the graded sites, not on all 191 listed ones

Status: done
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

## Decision

**Graded sites only**, with the uncovered listed sites named. Settled 2026-12-29 as recommended
above; the reasoning is the "graded sites only" bullet of the question, and the regrade risk is
answered by the pin: `tbprofiler/tbdb.toml` fixes the catalogue, so a WHO v3 regrade of codon 183 or
`c.560` arrives with a deliberate `just tbdb-pin`, which changes `REF_FINGERPRINT` and re-analyses
every cached read. A verdict issued today on a site that was ungraded today is therefore never left
standing on a grade it never saw.

The second half is what makes it honest, and it is what the ticket asked for: the verdict is given
*and* the listed sites the read missed are named
(`PncaSusceptibilityCalls::ungraded_sites_missed`, shown in the pncA pane under the site count as
"Not reached; no resistance-associated allele is listed there: p.Val183?, c.560G>?", under a
susceptible verdict only — the one verdict that passed them over). In the pane a reader sees the
verdict, the coverage (189 of 191) and which two sites it left out; the CSV and PDF carry neither
the count nor the sites, which is `mtbc-assays/15`.

### What the relaxed verdict does not exclude

"Graded" is a property of a site's listed **alleles**. The catalogue also grades pncA's
loss-of-function *classes* — `frameshift_variant`, `stop_gained`, `start_lost` — at "Assoc w R"
wherever they fall, with no row at the position, so a frameshift or premature stop confined to the
stretch the read never reached is outside a susceptible verdict. It is outside the cut-site warning
too, which can only name substitution sites, so this is the shape of blind spot the epic already
accepts rather than a new one — but the ticket's "neither can ever make a read resistant" is a
claim about alleles, and the texts now say so.

Consulting `Catalogue::lof` in the graded test was considered and rejected: all three classes are
graded "Assoc w R", so every position of the CDS would count as graded and there would be nothing
to relax — the 49 reads would go back to silence. For this class the unread stretch is the 15 bases
`c.547..c.561`, the last five of 187 codons, and a frameshift reaching back into the read would
have been called. Naming the sites is what points a reader at that stretch.

## Measured after the change

`just pnca-verdict-count` (new; `batch::report_pnca_verdicts_on_the_lab_set`, pncA files only, so
it runs without a full `just lab-id-test`) at `ANALYSIS_VERSION` 98 on the same set:

```
pncA reads: 253 (16 poor, 237 usable)
  susceptible 146, resistant 47
  no verdict: 28 cut short, 16 with a finding, 0 without a site, 0 silent
  sites_read == (189, 191): 72, of them susceptible 49
```

- **0 silent.** No usable pncA read is left with no verdict, no cut-site warning and no finding —
  the gap between the two scopes is closed. The count is the one thing the measurement asserts.
- **49 of the 72** reads at `(189, 191)` are now susceptible. The other 23 are short of a *graded*
  site as well, or carry an unresolved base or an indel, and keep their warning or finding: `(189,
  191)` says how many sites were covered, not which, so the class is not exactly "two ungraded
  sites short".
- **None became resistant, and none can.** The resistant branch reads `min_resistant_rank`, which
  only covered calls contribute to; relaxing an *uncovered* site can turn `None` into `Some(true)`
  and nothing else. The re-count confirms what the code shape already guarantees.

## Done when

- [x] The question above is settled and recorded here.
- [x] If relaxed: `is_susceptible_pnca` judges the graded sites, and a read missing only ungraded
      ones gets its verdict. The 55 reads are re-counted to confirm they become susceptible rather
      than resistant (none of them carries a finding today, so none should).
- [x] Whatever is decided, a pncA read with no verdict says why — either through the existing
      cut-site warning or through a statement naming the ungraded sites it missed. No pncA read ends
      up silent with nothing to repeat.
- [x] `ANALYSIS_VERSION` bumped if the verdicts change, and `golden_calls` regenerated.
- [x] `docs/RESISTANCE.md` says which sites a susceptible pncA verdict rests on.

## Comments

2026-12-29: Opened from `read-trimming/06`'s lab-set measurement, which found the class while
checking why 11 of the 22 eligible reads that lost a resistant verdict in `read-trimming/01` carry no
cut-site warning. Seven of those 11 are in this class. The per-read list is in the private notes
(`read-trimming-06.md`).

Note that `(189, 191)` is not a property of ticket 01's trimming: it is where the pncA-Ber forward
read ends relative to the catalogue's last two listed sites, so these reads were two sites short
before the epic as well. Ticket 01 is what turned some of them from resistant into silent, which is
how the class came to light.
