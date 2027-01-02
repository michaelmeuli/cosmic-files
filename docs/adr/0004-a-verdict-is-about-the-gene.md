# A verdict is a statement about the gene, not a prediction about the drug

Two verdict rules used to live side by side. pncA said *susceptible* when every graded catalogue
site of the gene was read as wild type; the other ten catalogue genes said *resistant* or nothing,
never susceptible. The split was right for what the verdict was worded as — a prediction about the
**drug** ("Predicted pyrazinamide susceptible") — because pyrazinamide resistance rests essentially
only on pncA, so for pncA alone "every graded pncA site is wild type" and "predicted susceptible"
were the same sentence. For capreomycin from a tlyA read they are not: *rrs* went unexamined.

We therefore change what the verdict asserts instead of which genes may assert it: **a verdict is a
statement about the gene the read covers.** Susceptible means *every site the pinned WHO catalogue
grades as able to confer resistance was read as wild type in this gene*, and says nothing about the
genes the assay did not read. It is given per read and never per sample. All eleven catalogue genes
then answer by the one rule (`catalogue_cds::graded_sites_verdict`), and the wording on every
surface names the gene and the drugs only as what the grades were looked for.

Which genes can in fact answer susceptible is not a decision at all but a **measurement**, and it
follows from the pinned catalogue and the protocol's PCR products rather than from the code: the rule
withholds on any unresolved graded site, so a gene whose graded sites no single product holds can
never be read wild type at all of them. At the pin in `tbprofiler/tbdb.toml` that is seven genes —
pncA, Rv0678, atpE, ddn, gyrA, rpsL and tlyA — while inhA, katG, ethA and embB still cannot answer,
their graded sites lying across more than one product or outside every product. A WHO regrade can
move a gene between those lists, so the test
`one_product_holds_every_graded_site_of_seven_genes` pins the present set: the change then arrives
as a failure naming the gene, through a deliberate `just tbdb-pin`, and not as a changed report.

## Considered options

**Keeping the drug prediction and the two rules.** The wording would have stayed, at the cost of the
verdict meaning a different thing for pncA than for its ten siblings, with the difference visible
nowhere in a report. The asymmetry was also growing: every gene added since has been
resistant-or-nothing, so the rule that covered one gene was becoming the exception to the rule that
covered ten, and the one gene was the one whose verdict readers actually see.

**Widening the drug prediction to every gene.** Rejected: it would print "Predicted capreomycin
susceptible" from a tlyA read while *rrs*, the other capreomycin gene, went unread. That is the wrong
call that [ADR-0002](0002-withheld-identification-beats-a-wrong-one.md) weighs against a withheld
one, and no grading of the wording — "partially", "by tlyA" — survives a reader collapsing it back.

**A verdict per sample, combining the genes of a drug.** This is what a drug prediction would have to
become: capreomycin from tlyA *and* rrs, isoniazid from inhA *and* katG. Nothing in the sample
summary combines resistance across reads, and a sample's reads arrive over days, so a per-sample
verdict would be a new surface that changes under its own feet. `ab1_sample_summary` is deliberately
left without verdicts; the per-read statement is what the laboratory gets.

## Consequences

Six drugs gain a susceptible verdict from a single gene where they had none: bedaquiline (Rv0678,
atpE), delamanid and pretomanid (ddn), the fluoroquinolones (gyrA), streptomycin (rpsL) and
capreomycin (tlyA). None of them is a statement about the drug, and the reports have to keep saying
so — which is why the susceptible verdict carries its sentence on every surface rather than only in
the documentation: the pane heads it with the gene and the graded drugs, the alignment PDF writes it
in place of the bare word "susceptible", and the report PDF and the phone text put the note beside
the `S`, whose column heading names no gene.

`docs/AB1_REPORT_CALLS.md` loses its "never `S`" rule, which was a consequence of the old wording and
not of the assays.

It also follows that a reader can no longer take two susceptible verdicts of one sample as a
susceptible sample: each covers its own gene, and nothing in this app combines them. That is the
honest state of the method, and stating it per read is how it stays visible.

The verdict's scope is the **catalogue's**, so the pin is load-bearing in a way it was not before: a
regrade now changes which genes are able to answer at all, not only which alleles are findings. It
arrives through `just tbdb-pin` and a re-analysis, with `ANALYSIS_VERSION` bumped, never silently.

The change moves cached verdicts, so it needs an `ANALYSIS_VERSION` bump. The decision was taken in
`tickets/mtbc-assays/16` and carried out in `tickets/mtbc-assays/19`. The laboratory handbook's own
wording for these assays (32.43600 ff.) is the open question: whoever signs the method off against
it may want the replacement sentences phrased as the handbook phrases them, and the texts are
`call-cds-wild-type` and `call-cds-wild-type-note` in `tb-sequencing/i18n/`.
