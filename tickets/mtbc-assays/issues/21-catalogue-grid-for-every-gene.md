# Every catalogue gene's alignment PDF lists its graded sites, not only pncA's

Status: ready-for-agent
Priority: normal
Blocked by: 19

## Problem

The alignment PDF of a pncA read has a page of its own listing every catalogue site with an allele
graded "Assoc w R" or "Assoc w R - Interim" and what the read showed there: `wt`, `R`, a variant, or
`?` where the read did not reach (`model::pnca_catalogue`, `draw::draw_catalogue_grid`). The other
ten catalogue genes have no such page. This was never decided. Only pncA's calls used to hold every
site, wild type included, until a pncA call became a difference like every other gene's. Since then
the grid is folded from
`catalogue_cds::site_readings`, which every gene has, and only two things in the builder still
name pncA: the `gene == Ab1Gene::PncA` gate in `model::build` and `pnca_offset()`, the offset of
the pncA reference in its amplicon.

Once `mtbc-assays/19` lets every gene say susceptible, the page matters more. It is where a reader
sees which sites a susceptible verdict rests on, and `ADR-0003` asks for what was read to be stated
rather than asserted. Today a susceptible rpsL or gyrA read would get a verdict and no list of the
sites behind it.

The pages stay short. The grid lists **graded** sites only, not every listed row. From
`docs/EVIDENCE.md`: katG 31 codons, ethA 1 position and 72 codons, Rv0678 at most 39 codons,
tlyA 12, embB 6, inhA 6, gyrA 5, atpE 4, ddn 4 and rpsL 2, against pncA's 111.

## Scope of the grid (proposed, confirm before starting)

A gene whose graded sites lie partly outside every PCR product (katG reads codons 291–523 of 740,
and inhA, ethA and embB are split across products or lie outside them) would fill its grid with `?`
for sites no read of the assay can reach. Proposed rule: the grid lists the graded sites **inside
the read's own product** (`catalogue_cds::amplicon_spans`, the rule `cut_graded_sites` already
uses), and one line below the grid counts the graded sites outside it. pncA is unchanged by this:
its product holds all of its graded sites.

## Done when

- [ ] `model::build` builds the grid for every `CdsGene`, from a gene-agnostic builder
      (`cds_catalogue(gene, hits)` or similar) that takes the reference offset from the gene's
      `Coordinates`, not from `pnca_offset()`. `pnca_catalogue` is gone.
- [ ] The grid lists the graded sites inside the read's own product, and a line below it names
      how many graded sites lie outside it. The line is left out where there are none.
- [ ] A test per gene: a wild-type read of the gene's amplicon, cut from its H37Rv reference, gives a
      grid of exactly the gene's graded sites inside that product, every one `wt`. The existing
      `pnca_wild_type_read_lists_every_resistance_graded_site` keeps passing unchanged.
- [ ] A test that a planted graded mutation shows as `R` in its gene's grid, for at least one gene
      other than pncA.
- [ ] The grid's Fluent texts (`alnpdf-catalogue-title`, `alnpdf-catalogue-source`) read correctly
      for every gene, in every language, and the new line has its own entry.
- [ ] `CLAUDE.md` (the `alignment_pdf/` entry), `docs/REPORTS.md` §3 and `docs/RESISTANCE.md` say
      that every catalogue gene's PDF has the grid.
- [ ] One alignment PDF per gene from the lab set is opened and looked at, the grid page included.

## Comments

2027-01-01: Opened from candidate 5 of the architecture review of the catalogue site readings
(2026-12-29), whose candidates 1–4 landed as `site_readings`, the pncA call as a difference, one
`cds_calls` list per hit and `catalogue_cds::Verdict`. That review's worry, a katG grid of about a
thousand sites, counted listed rows. The grid lists graded ones, 31 for katG. The scope rule above
is the open decision.
