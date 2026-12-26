# A non-Met start codon is not a loss of function

The WHO catalogue grades `start_lost` as "Assoc w R" for pncA, katG, Rv0678 and ethA, and writes its
own start-loss rows as `p.Met1?`, which reads as though codon 1 must be ATG. In mycobacteria it need
not: of the 3,906 RefSeq H37Rv coding sequences `GTG` begins 1,319 (33.8 %) and `TTG` 176 (4.5 %),
and two of the genes analysed here — katG and Rv0678 — begin with `GTG` in H37Rv. We therefore
define start loss as a codon 1 that is none of `ATG`, `GTG` and `TTG`, tested on the read's
nucleotides rather than its translated amino acid, and regardless of which of the three the
reference itself uses. A read showing one of the other two at codon 1 is reported with its own tag
but carries no grade and counts as wild type for the verdict, so an otherwise wild-type pncA read
can still be called susceptible.

## Considered options

Testing the amino acid instead would need no new data on the call — `CdsCallKind::Codon` carries
only `query_aa` — but Val also comes from GTA/GTC/GTT and Leu from CTT/CTC/CTA, so the rule would
spare genuine start losses. Carrying the query codon's three bases on the call is the price of
getting the right answer.

Following tb-profiler's grading literally, by treating every non-Met codon 1 as `p.Met1?`, was the
behaviour before this decision. It produced a false "Assoc w R" bedaquiline and clofazimine call for
any Rv0678 read whose codon 1 reads `ATG`, the gene's product covering codon 1.

## Consequences

Three codons are a floor, not the whole truth. Five of the 3,906 H37Rv coding sequences begin with
something else — `ATT` (*mazE1*), `ATA` (Rv0742), `ATC` (*infC* and *vapB23*) and `CTG` (Rv2224d) —
and `AUA`, `AUC` and `CUG` are known to initiate translation at the same low efficiency as the `AUU`
of *infC*, whose unusual start is what lets IF-3 autoregulate its own gene
([`sacerdot-1996-abnormal-start-codons`](../PAPERS.md)). A read of one of these genes showing such a
codon at position 1 would be called a start loss here. None of the seven genes analysed uses one, so
the rule is right for them; it is the catalogue's "Not assoc w R" rows that carry the exception
where it matters, pncA `c.1A>C` (CTG) and `c.3G>A` (ATA) among them.

A mixed basecall at codon 1 is a start loss only when none of the codons it can encode is a start
codon — deliberately stricter than the rule for `stop_gained`, where a mixed call counts if any
allele is the loss of function, because a surviving start codon means a protein is still made.

Implementing the rule exposed two further decisions, both taken the same way — the catalogue's own
statement about a named base wins:

- Every one of the seven catalogue rows inside codon 1 of these genes is graded "Not assoc w R -
  Interim", pncA `c.3G>A` among them, which makes `ATA` and so starts nothing, while the same
  catalogue grades `start_lost` "Assoc w R". `CdsSnpCall::grade` otherwise takes whichever grade is
  stronger, which would call such a read resistant against an explicit row saying it is not. A grade
  of "Not assoc w R" or "Not assoc w R - Interim" therefore beats a loss-of-function class, and also
  spares the derived amino-acid change the doubt of an uncatalogued missense, so the read keeps a
  susceptible verdict. "Uncertain significance" does not: that is doubt, not a statement.
- Codon 1 is compared base by base rather than by amino acid when deciding whether a read differs
  from the reference at all, since for a `GTG`-starting gene a synonymous `GTG`→`GTA` loses the
  start while keeping Val, and the amino-acid filter dropped the call before it could be graded.

The change moves cached calls, so it needs an `ANALYSIS_VERSION` bump.
