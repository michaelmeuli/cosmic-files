# A read of a split gene can still say nothing

Status: ready-for-agent
Priority: normal
Blocked by: 19

## Problem

`mtbc-assays/14` closed the gap between the verdict's scope and the cut-site warning's **for pncA**:
no pncA read is left with no verdict, no cut-site warning and no finding, and the lab-set
measurement asserts that count. `mtbc-assays/19` gave all eleven catalogue genes the same verdict
rule, and measuring the rule over the lab set showed the gap is still open for four of them.

Of the 456 catalogue-gene reads of the lab set at `ANALYSIS_VERSION` 107, **35 are silent** — no
verdict, no cut-site warning, no finding:

| Gene | silent | usable |
|---|---|---|
| inhA | 32 | 61 |
| embB | 2 | 5 |
| ethA | 1 | 17 |
| every other gene | 0 | — |

The cause is structural, not a regression. `catalogue_cds::cut_graded_sites` names only the graded
sites **inside the read's own PCR product** (`batch::cut_catalogue_sites`, `amplicon_spans`), which
is right for a gene read by one product: a site outside every product is one no read of that gene
could ever resolve, so naming it in a warning would say "this assay does not read the whole gene"
once per read. But the four genes whose graded sites one product never holds are exactly the ones
where that reasoning bites:

- **inhA** is sequenced with two non-overlapping pairs, and one of its six graded sites lies outside
  both products. No inhA read can resolve it, so the verdict is always withheld and the warning can
  never say which site is missing — hence 32 of 61.
- **ethA** and **embB** are each read by two products that split their graded sites, so a read of
  one product leaves the other's sites unresolved. Those sites are inside the *gene*'s products but
  not inside *this read's*, so they are left out too.
- **katG** shows 0 silent only because its reads also fall short of graded sites *inside* the core
  product, which the warning does name.

A silent read is the worst outcome of the three: the laboratory sees a gene column with no verdict,
no finding and no reason, and cannot tell a clean read of a partial amplicon from a failed one.

## What to decide

The honest statement for these reads is not a cut-site warning — the read did not stop short, the
assay does not reach — but something like *"this product does not read every graded inhA site"*,
said once per read, from the product rather than from the read's ends. Options:

1. A second note, beside `READ STOPPED SHORT`, naming the graded sites of the gene that lie outside
   the read's own product (the complement of what `cut_graded_sites` names). It would fire on every
   inhA read, which is honest but repetitive.
2. Fold it into the pane's existing "n of m catalogue sites read" line, which already says the
   arithmetic but not that the remainder is unreachable.
3. Say it once per gene rather than per read: a standing sentence in the pane and the PDF for the
   four genes, which is where `docs/RESISTANCE.md` says it today.

Option 3 is the cheapest and says the true thing — the limit is the assay's, not the read's — but it
does not reach the CSV, where a silent row stays silent. Decide before implementing; this ticket is
the measurement and the question, not a chosen answer.

## Done when

- [ ] A usable read of a catalogue gene never reports nothing at all: it has a verdict, a finding, or
      a statement of why the gene cannot be judged from this product.
- [ ] `batch::report_catalogue_verdicts_on_the_lab_set` asserts `silent == 0` for **every** gene, not
      only pncA, and the lab-set counts are recorded here.
- [ ] `docs/RESISTANCE.md` and `docs/AB1_REPORT_CALLS.md` say what the new statement is and which
      genes carry it.
- [ ] The decision is recorded — in this ticket if it is local, as an ADR if it changes what a report
      asserts.

## Comments

2027-01-02: Opened from the lab-set measurement in `mtbc-assays/19`, which is where the counts above
come from. `mtbc-assays/14` is the precedent: it closed the same gap for pncA by relaxing the
verdict, which cannot work here — no relaxation reaches a site the product does not contain.
