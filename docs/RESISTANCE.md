# Resistance calls and verdicts

_Read against the code: not yet._

How each gene module turns an alignment into resistance calls, and how the calls become one
verdict per read. The thresholds and sequences mentioned here are listed in
[SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md).

A verdict has three values: **susceptible** (`Some(true)`), **resistant** (`Some(false)`) and
**none** (`None`, undetermined). "None" is not "susceptible": several genes never give a
susceptible verdict.

A verdict is a statement about **the gene the read covers**, not a prediction about the drug
([ADR 0004](adr/0004-a-verdict-is-about-the-gene.md)). Susceptible means: every site the pinned WHO
catalogue grades as able to confer resistance was read as wild type in that gene. It says nothing
about the genes the assay did not read, which is why every surface that prints a susceptible verdict
prints that sentence with it, naming the gene and the drugs its grades are for. All eleven catalogue
genes answer by the one rule; which of them can in fact answer susceptible follows from the pinned
catalogue and the PCR products, not from the code
([below](#which-genes-can-answer-susceptible)).

This page says how a verdict is reached. What it rests on — the catalogue version behind it, what
has been checked for that gene and drug, what that check ran on, and where the honest answer is
"not checked" — is [EVIDENCE.md](EVIDENCE.md), one row per assay and claim.

## 1. Two kinds of call

- **Anchor calls** find a fixed left and right flanking sequence (`*_ANCHOR_L` / `*_ANCHOR_R` in
  [lib.rs](../tb-sequencing/src/lib.rs)) in the read and read the base or bases between them. If
  the read as given has no match, its reverse complement is tried. One mismatch in a flank means
  no call.
- **Catalogue calls** read every catalogued position through the alignment (`base_at_ref_pos`).
  A position outside the aligned region, or on a gap, gives no call.

The rrl, rrs and 16S 3′-end catalogue calls are made only on the ntm-db full-gene references
(`RefOrigin::NtmDb`, the `res/sequences/ntmdb_*.fasta` feed), whose coordinates the catalogue
uses. The Mtb modules (rrs Mtb,
rrl Mtb, rpoB, pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA) align the read to an H37Rv reference <!-- complete: CdsGene -->
and use its
numbering.

## 2. Per gene

| Gene | Module | Catalogue | What is called | Possible verdicts |
|---|---|---|---|---|
| erm(41) | [erm41.rs](../tb-sequencing/src/erm41.rs) | ntm-db *M. abscessus* `variants.csv` | Position 28 (anchor) and loss-of-function SNPs | susceptible, resistant (inducible), none |
| rrl, NTM | [rrl.rs](../tb-sequencing/src/rrl.rs) | ntm-db `variants.csv` (*abscessus*, *avium*, *intracellulare*) | *E. coli* 2058/2059 (anchor) and catalogue SNPs | susceptible, resistant, none |
| rrl, Mtb | [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs) | WHO catalogue and protocol 32.43604 | Linezolid positions on H37Rv rrl | resistant, none |
| rrs (16S 5′) | [rrs.rs](../tb-sequencing/src/rrs.rs) | ntm-db `variants.csv` | Aminoglycoside SNPs, e.g. `n.1401A>G` | resistant, none |
| 16S 3′ end | [rrs3end.rs](../tb-sequencing/src/rrs3end.rs) | ntm-db `variants.csv` | Same SNPs; plus position 1248 (anchor), which is a species marker | resistant, none |
| rrs, Mtb | [rrs_mtb.rs](../tb-sequencing/src/rrs_mtb.rs) | WHO catalogue | H37Rv rrs 1401, 1402, 1403, 1483, 1484 | resistant, none |
| pncA | [pnca.rs](../tb-sequencing/src/pnca.rs) | WHO catalogue (`tbprofiler/mutations.csv`) | Every listed site, plus indels (the verdict rests on the graded ones) | susceptible, resistant, none |
| inhA (and the fabG1 promoter) | [inha.rs](../tb-sequencing/src/inha.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| katG | [katg.rs](../tb-sequencing/src/katg.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| Rv0678 (mmpR5) | [rv0678.rs](../tb-sequencing/src/rv0678.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| atpE | [atpe.rs](../tb-sequencing/src/atpe.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| ethA | [etha.rs](../tb-sequencing/src/etha.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| ddn (Rv3547) | [ddn.rs](../tb-sequencing/src/ddn.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| embB | [embb.rs](../tb-sequencing/src/embb.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| gyrA | [gyra.rs](../tb-sequencing/src/gyra.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| rpsL | [rpsl.rs](../tb-sequencing/src/rpsl.rs) | WHO catalogue | Listed sites the read covers, plus indels | resistant, none |
| tlyA | [tlya.rs](../tb-sequencing/src/tlya.rs) | WHO catalogue | Listed sites the read covers, plus indels and the loss-of-function class | resistant, none |
| rpoB, Mtb regions | [rpob.rs](../tb-sequencing/src/rpob.rs) | WHO catalogue | RRDR codons 426–452, V170F, I491F, RRDR indels | susceptible, resistant, none |
| hsp65, rpoB NTM | — | — | nothing | none |

"WHO catalogue" is `tbprofiler/mutations.csv`, an unchanged copy of TBProfiler's
[tbdb](https://github.com/jodyphelan/tbdb) `mutations.csv` at commit `0a909094` (2025-08-05), the
tbdb of the cluster's TB-Profiler 6.6.6, pinned in `tbprofiler/tbdb.toml`
([TBPROFILER.md](TBPROFILER.md)). It holds the WHO catalogue v2 rows (`source` =
`WHO catalogue v2`) and tbdb's own literature rows (`source` = `tbdb`); rows without a
`confidence` are ignored. To update it, follow
[MAINTENANCE.md](MAINTENANCE.md#update-the-who-catalogue-tbdb-mutationscsv).

### erm(41): inducible macrolide resistance

1. The primers are trimmed (`ERM41_FWD_START` / `_END`).
2. **Position 28** is read between its anchors: C, G or A = susceptible; **T28 = inducible
   resistance**. A mixed basecall that includes T (e.g. `Y` = C/T) is `MixedT28`: no verdict,
   but a [mixed-read warning](#4-mixed-read-warnings). Any other base there (such as `N`) is
   `Undetermined` and gives no verdict.
3. **Loss-of-function SNPs** from ntm-db (`p.<Wt><pos><Alt>` rows, stops written `*` or `Ter`)
   are called on the read's alignment to the *M. abscessus* reference, whichever subspecies it
   matches best, since the catalogue uses that reference's coordinates. A call needs the read's
   whole codon to translate to the catalogued amino acid. Any such call overrides position 28
   and gives **susceptible**. Sites inside a primer can't be tested; the preview shows them as
   `in primer, not testable`. Currently that is p.Arg7\* (C19T, in the forward primer at 1–20).
   The reports list neither these nor sites the read doesn't cover.
   Other catalogue rows (frameshifts, `c.` rows) are skipped with a warning in the log.
4. *M. abscessus* subsp. *massiliense* (top hit with the description `DESC_MASSILIENSE`) is always
   **susceptible**, because its erm(41) is non-functional.

### rrl (NTM): macrolides

- Position 2058/2059 (read between the anchors): A/A = wild type (susceptible); a non-A base
  at either position = resistant. A mixed basecall that includes a non-A base (IUPAC code such
  as `R` = A/G, a heteroresistant population) also counts as resistant; it is shown as
  `Mutation 2058/2059 (mixed basecall)` unless the other position is mutated without A. An `N`
  gives `Undetermined`.
- A base called A at 2058/2059 can hide a second peak in the trace. That is read from the AB1
  channels and gives a [mixed-read warning](#4-mixed-read-warnings), not another verdict.
- Catalogue SNPs: any resistance allele gives **resistant**, even when 2058/2059 is wild type or
  not called. This includes a mixed basecall containing one, tagged e.g.
  `A2270R (mixed A/G; …)`. Sites the read doesn't cover are left out of the tags.
- When the anchors give no call (for example one sequencing error inside an anchor), the
  alignment decides: wild-type bases at the catalogue's *E. coli* 2058 and 2059 sites give
  **susceptible**.
- A wild-type 2058/2059 together with a resistance SNP at another catalogue site (not 2058/2059)
  makes the read **resistant** just the same: the SNP overrides the anchor call.

### rrl (Mtb): linezolid

WHO-catalogue alleles, `n.2269_2270insT`, and the single and double mutations named in protocol
32.43604 are called on the top hit (`rrl_mtb_snp_calls`). Each resistance call names its source.
Wild type gives **no verdict**, by decision. No macrolide call is made. rplC (protocol 32.43617)
is not assessed.

- Every WHO rrl linezolid resistance allele is graded "Assoc w R - Interim"; calls name the
  source as `WHO interim`.
- A mixed basecall that includes a resistance allele (e.g. `K` = G/T at 2814) also gives
  **resistant**, tagged `G2814K (mixed G/T; …)`. For a double mutation, each half may be mixed.
- A listed site counts as read only with an A/C/G/T base or such a mixed call. Not covered, a
  deletion (tagged `del`), an `N` or another ambiguous base gives "… not read; resistance not
  assessed", naming the sites.
- Other catalogued linezolid alleles the read carries (all "Uncertain significance") are added
  as calls without an *E. coli* name, and the pane lists them, together with a single half of a
  double mutation or an uncatalogued base at a site, as "other variants" instead of saying no
  mutation was found.
- Catalogue rows whose wild-type base doesn't match H37Rv, or that aren't A/C/G/T
  substitutions, are skipped with a warning in the log.

### rrs and the 16S 3′ end: aminoglycosides

Catalogue SNPs only. A resistance allele gives **resistant**; otherwise there is no verdict.
Both modules use the same catalogue, reference check and calls (`rrs3end.rs` calls
`rrs::rrs_snp_calls_for`), so the rules below apply to both. Positions the read doesn't cover are
left out of the pane and the report; with none covered (as for 5′ Mbak reads), the pane says
resistance is not assessed.

- A mixed basecall that includes a resistance allele (IUPAC code such as `R` = A/G) also gives
  **resistant**, tagged e.g. `A1375R (mixed A/G; …)`. A gap in the read at a catalogue site is
  tagged `del` (not a catalogued allele) instead of being left out as not covered.
- SNPs are called only on full-gene references (accession `acc:start-stop`) that carry every
  catalogue wild-type base at its position. A same-species extract in another coordinate frame
  gets no SNP calls, and a warning is logged.
- The *E. coli* name in a tag is the catalogue's site plus the row's own alt base. ntm-db's
  *M. intracellulare* rows `n.1388T>C` and `n.1388T>G` say `T1406A`; they are shown as `T1406C`
  and `T1406G`, and the mismatch is logged at startup.

Position **1248** on the 3′ end separates *M. marinum* (A) from *M. ulcerans* (G). It is a
species marker, not a resistance call. The pane names one of the two only if the sample's 16S
read points to that pair. The base is read between both anchors (no mismatch, either
orientation). The chromatogram window allows up to two anchor mismatches
([PREVIEWS.md](PREVIEWS.md#5-chromatogram-views)), so it can show a trace where the call found
no anchors. Anchors found with an `N` or a mixed
basecall between them give `Position 1248 undetermined`; anchors not found give no 1248 call
(an empty CSV cell).

In the CSV and PDF reports, the species of a 3′-end read is decided per reference source:

1. If the sample has a 16S read, one of its top tied hits must be *M. marinum* or *M. ulcerans*.
2. If it has none, a *marinum* or *ulcerans* hit of the 3′-end read must be above 99 %
   identity (`MIN_RRS3END_SPECIES_IDENTITY`).
3. If so, position 1248 gives the name: A is *M. marinum*, G is *M. ulcerans*.
4. Otherwise, or without an A or G at 1248, the report says `not diagnostic (top: M. …)`,
   naming the 3′-end read's top hit.

A 16S read counts as missing if it has no hit of that source at 96 % or more, or if the scan
skipped it as too old (unless the other scan directory holds it).

### rrs (Mtb): aminoglycosides and capreomycin

The bases at H37Rv 1401, 1402, 1403, 1483 and 1484 are read on the top hit
(`rrs_mtb_snp_calls`). A WHO-associated mutation gives **resistant**; wild type gives **no
verdict**, by decision.

- A mixed basecall that includes a resistance allele (e.g. `R` = A/G at 1401) also gives
  **resistant**, tagged `A1401R (mixed A/G; …)`.
- A site with a resistance allele (1401, 1402, 1484) counts as read only with an A/C/G/T base or
  such a mixed call. Not covered, a deletion (tagged `del`), an `N` or another ambiguous base
  gives "… not read; resistance not assessed".
- Drugs graded "Assoc w R - Interim" for the allele are marked `(interim)`, e.g. amikacin and
  kanamycin for C1402T.
- Other catalogued rrs alleles the read carries (mostly "Uncertain significance", e.g. 1404T>C,
  1409A>G, 1482A>G, 1489C>T) are added as calls without an *E. coli* name, and the pane lists
  them ("other variants") instead of saying no mutation was found.
- Catalogue rows whose wild-type base doesn't match H37Rv, or that aren't A/C/G/T
  substitutions, are skipped with a warning in the log.

### pncA: pyrazinamide

The WHO catalogue is parsed into nucleotide maps (`c.-N` promoter, `c.N`) and codon maps
(`p.Xxx123Yyy`). Every listed site is called, plus every insertion or deletion inside the
alignment. An indel is named in HGVS notation (frameshift: first changed codon; in frame: from
the translated sequence; promoter: 3′-most position) and looked up among the catalogue's
specific indel rows. The generic `frameshift_variant` and ablation rows are not applied.

- **Resistant** if any site carries a catalogued allele with confidence rank < 2 ("Assoc w R" or
  "Assoc w R - Interim"). A listed indel counts like a listed substitution (a single-base indel only
  where the trace supports it, below). A mixed basecall counts when one of the alleles it
  includes is such an allele: a mixed base at a listed
  nucleotide (tagged e.g. `R (mixed A/G; pyrazinamide, Assoc w R)`), or a codon whose possible
  translations include a listed amino acid (shown e.g. `p.His57Asp/His`, tagged `(mixed; …)`).
- **Susceptible** only if every **graded** site is covered and wild type or carries a variant WHO
  grades "Not assoc w R" or "Not assoc w R - Interim" (shown with its grade), and the read has no
  indel and no amino-acid or promoter change at an unlisted position (synonymous changes don't
  count). A graded site is one with an allele at confidence rank < 2, i.e. one whose reading
  could have made the read resistant; the other listed sites are read where the read reaches
  them, and their alleles are shown, but a read that stops short of them keeps its verdict (next
  point).
- Otherwise **none**: a *graded* site is uncovered, a covered site is unresolved, a variant is not
  in the catalogue, the read has an unlisted indel, or the evidence is uncertain. Unlisted changes
  are shown as untested; a premature stop, a frameshift, an `N` base or a codon with an unresolved
  base as "check read", including at a listed site.
- Catalogue rows whose wild type doesn't match H37Rv, or whose position lies outside the
  reference (promoter flank + CDS), are skipped with a warning in the log.

#### Which sites a susceptible pncA verdict rests on

Of the catalogue's 191 pncA substitution sites, only the **graded** ones — those with an allele at
confidence rank < 2 — can produce a resistant verdict, so only those are required for a susceptible
one (`catalogue_cds::graded_sites_verdict`, `SiteReading::graded`; since `ANALYSIS_VERSION` 99 the verdict folds the
read's site readings, which say which sites it resolved, with its calls, which are its differences). A read that covers every graded
site and is wild type at it is susceptible even where it stopped short of a site whose strongest
allele is "Uncertain significance" or "Not assoc w R": reading that site could not have changed the
answer, so withholding the verdict for it says less than it seems to.

Since `ANALYSIS_VERSION` 107 this is the rule of **every** catalogue gene, pncA's
`GeneSpec` property `Verdict` having been the last place where the split between a drug prediction
and a gene statement lived (`tickets/mtbc-assays/19`, ADR-0004). What a susceptible pncA verdict
says is therefore what one says for any of them: every graded pncA site was read as wild type.

This is what the verdict already means in the report — *no resistance-associated allele was found* —
and the two scopes have to agree for a read to say anything at all. The cut-site warning
([§4](#read-stopped-short-of-a-catalogue-site-the-catalogue-genes)) names only graded sites, which is
what keeps it quiet on good reads; before `ANALYSIS_VERSION` 98 the verdict asked about all 191, so
a read short of only ungraded sites fell between the two and carried neither verdict nor warning. On
the laboratory set that was the largest class of silent pncA reads: 72 of 237 usable reads sat at
exactly `sites_read = (189, 191)` — the pncA-Ber forward read ends at reference 596 of the 611-base
called region (`c.-50..c.561`), in front of codon 183 (`p.Val183Leu`, "Uncertain significance") and
`c.560` (`c.560G>A`, "Not assoc w R - Interim") — and 55 of them reported nothing. Since the change
no usable pncA read of that set is silent: of 237, 146 are susceptible, 47 resistant, 28 carry the
cut-site warning and 16 a finding (`just catalogue-verdict-count`, `tickets/mtbc-assays/14`).

The ungraded sites a read missed are **not reported**: none of them could change susceptible into
resistant, and the sites a read *could* have been judged on are already the cut-site warning's. From
`ANALYSIS_VERSION` 98 to 102 they were listed under a susceptible verdict in the pane, and from 99
in the CSV and the report PDF too; that list was dropped as a column readers learned to skip
(`tickets/mtbc-assays/18`). The pncA pane still shows how many listed sites were read. The
catalogue is pinned
(`tbprofiler/tbdb.toml`), so a WHO regrade that turns one of those sites into a graded one arrives
with a deliberate `just tbdb-pin` and re-analysis, not silently.

**What a susceptible pncA verdict does not exclude.** "Graded" is a property of the site's listed
**alleles**. The catalogue also grades pncA's loss-of-function *classes* — `frameshift_variant`,
`stop_gained` and `start_lost` — at "Assoc w R" wherever they fall
([Loss of function](#loss-of-function)), and a class needs no row at the position. So a frameshift
or premature stop confined to the stretch the read never reached lies outside the verdict, exactly
as it lies outside the cut-site warning, which can only name substitution sites. Consulting the
classes in the graded test would mark every position of the CDS graded and leave nothing to relax;
naming the unread sites is what points a reader at that stretch instead. For the class of reads
above the stretch is the 15 bases `c.547..c.561` — the last five of 187 codons — and a frameshift
reaching back into the read would have been called.

The same relaxation applies to the ten other catalogue genes, which answer by the same rule
([below](#inha-katg-rv0678-atpe-etha-ddn-embb-gyra-rpsl-and-tlya-the-other-catalogue-genes)).

#### Which genes can answer susceptible

The rule withholds on any unresolved graded site, so it limits itself: a gene whose graded sites no
single PCR product holds can never be read wild type at all of them, however good the read. Which
genes can therefore answer susceptible is a **measurement** over the pinned catalogue and the
protocol's products, not a decision in the code, and the test
`one_product_holds_every_graded_site_of_seven_genes` pins the present set so that a WHO regrade
arrives as a failure naming the gene rather than as a changed report.

| Can answer susceptible | Graded sites | Cannot | Why not |
|---|---|---|---|
| pncA | 111 | inhA | 1 of 6 graded sites outside every product |
| Rv0678 | 23 | katG | 19 of 31 outside the product (codons 291–523 of 740) |
| atpE | 4 | ethA | 73 split over the two products |
| ddn | 4 | embB | 6 split over the two products |
| gyrA | 5 | | |
| rpsL | 2 | | |
| tlyA | 12 | | |

So six drugs gain a susceptible verdict from a single gene: bedaquiline (Rv0678, atpE), delamanid
and pretomanid (ddn), the fluoroquinolones (gyrA), streptomycin (rpsL) and capreomycin (tlyA). None
of those verdicts is a statement about the drug — streptomycin resistance also arises in *rrs*, in
*gid* and through efflux — which is what the wording on each surface says.

### inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA: the other catalogue genes

These ten genes share pncA's catalogue engine
([catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs)): the WHO catalogue is parsed into the same
nucleotide (`c.-N` promoter, `c.N`) and codon (`p.Xxx123Yyy`) maps, over a reference that is the CDS
with its promoter flank (inhA 1,000 bp, which reaches the fabG1 promoter site `c.-777` and the whole
`inhAprom-for/-rev` product, plus 200 bp downstream so the `inhA-for/-rev` product fits; katG 600 bp,
which reaches `c.-531`; Rv0678, atpE, ethA and ddn 200 bp, which holds atpE's `c.-43`, ethA's
`c.-50` and ddn's `c.-32`, and the upstream end of the Rv0678-F4/-R1 product; ethA and ddn also have
a downstream flank, for the stretch their products reach past the stop codon; embB none at all, since
the catalogue lists no promoter site for it and both its products lie inside the gene; gyrA 400 bp,
the widest, since its product begins at `c.-308`, inside *gyrB*, so the flank has to hold the
forward primer as well as the catalogue sites down to `c.-34`; rpsL 300 bp, the only one set by the
catalogue rather than by the product, since its promoter rows reach `c.-233` while its product only
starts at `c.-46`, plus 200 bp downstream, the 504 bp product running past the 375 bp gene's stop
codon; tlyA 300 bp each way, set by the alternative primer pairs rather than by the routine one:
`tlyA_1fmod_1r` begins at `c.-237` and `tlyA_2fmod_2rmod` runs to `c.1008`, past the 807 bp gene's
stop codon). Indels are named and
looked up the same way. Isoniazid is read in inhA and katG, ethionamide in ethA (and inhA),
bedaquiline in Rv0678 (with clofazimine) and atpE, delamanid and pretomanid in ddn, ethambutol in
embB, levofloxacin and moxifloxacin in gyrA, streptomycin in rpsL, and capreomycin in tlyA.

None of them reads all of its drug's resistance, which is why no verdict of theirs is a statement
about the drug: inhA is sequenced with two non-overlapping primer pairs, katG only over
codons 291–523, embB over codons 160–532 of 1,098 and gyrA over codons 1–262 of 838, while the
products of Rv0678, atpE, rpsL, tlyA and ddn do cover their genes — but bedaquiline resistance also
arises in *pepQ*, *mmpL5* and the
respective other gene, delamanid and pretomanid resistance in the rest of the F420 pathway
(*fbiA*, *fbiB*, *fbiC*, *fgd1*), ethionamide resistance in the fabG1 promoter and inhA,
ethambutol resistance in *embA*, *embC* and *ubiA*, fluoroquinolone resistance in *gyrB*, and
streptomycin resistance in *rrs*, in *gid* and through efflux, and capreomycin resistance in
*rrs*:

- **Resistant** exactly as for pncA: a catalogued allele at rank < 2, a listed indel (a single-base
  indel only where the trace supports it), or a mixed basecall one of whose alleles is such an
  allele.
- **Susceptible** exactly as for pncA, since `ANALYSIS_VERSION` 107: every graded site of the gene
  read as wild type, which for Rv0678, atpE, ddn, gyrA, rpsL and tlyA one product can deliver and
  for inhA, katG, ethA and embB it cannot
  ([above](#which-genes-can-answer-susceptible)). Those four therefore still get **no** verdict from
  a wild-type read, only "no catalogued resistance mutation found" plus the number of catalogue
  sites read — not as a rule of their own, but because a single read of them always leaves a graded
  site unresolved. rrs Mtb and rrl Mtb, which are not catalogue genes, keep their own
  resistant-or-nothing rule.
- Only changes are reported: wild-type sites produce no call at all, which also keeps the disk
  cache small. Unlisted changes are shown as untested, unresolved codons as "check read", as for
  pncA.

inhA's two products are the one gene `inhA` in every report: one set of CSV columns, one pane, one
catalogue frame. The alignment PDF picks whichever of `inhAprom_for_rev` and `inhA_for_rev` holds the
read, and likewise for Rv0678's three products, for ethA's two, which tile the gene
(`ethA_f1_r1` spans `c.-73 .. c.766`, `ethA_f2_r2` `c.690 .. c.1523`), for embB's two
(`embB_1f_1r` spans `c.477 .. c.1154`, `embB_2f_2r` `c.1074 .. c.1596`) and for tlyA's five, the
routine `tlyA_F3_R3` (`c.-81 .. c.900`, the whole 807 bp gene) and the four alternative pairs, which
read it in two overlapping halves: `tlyA_1f_1r` spans `c.-97 .. c.488` and `tlyA_1fmod_1r`
`c.-237 .. c.488`, `tlyA_2f_2r` spans `c.295 .. c.917` and `tlyA_2fmod_2rmod` `c.196 .. c.1008`.

The catalogue carries Rv0678's WHO rows under the gene name `Rv0678` (<!-- count: rows Rv0678 -->461 rows) and <!-- count: rows mmpR5 -->nine literature
rows under `mmpR5`; the latter are graded "Uncertain significance" or not at all, so only the
`Rv0678` rows are read.

#### Loss of function

For the genes whose resistance mechanism is the loss of the enzyme, the WHO catalogue grades the
whole class instead of naming positions, in rows whose mutation column is `frameshift_variant`,
`stop_gained` or `start_lost`: "Assoc w R" for pncA, katG, Rv0678, ethA and tlyA, "Assoc w R -
Interim" for ddn. ethA activates ethionamide, Ddn activates both nitroimidazoles and TlyA methylates
the ribosome capreomycin binds, so for those three the class carries more of the catalogue’s
resistance evidence than the individual rows do — of ethA’s
<!-- count: variants ethA -->1,055 rows, <!-- count: confidence ethA Uncertain significance -->618 are graded "Uncertain significance" and only <!-- count: confidence ethA Assoc w R -->9 "Assoc w R"; of tlyA’s <!-- count: graded tlyA -->71 graded
rows, <!-- count: graded-lof-named tlyA -->63 are a frameshift or a premature stop at a named codon and only <!-- count: graded-missense tlyA -->two are missense. embB and gyrA are essential and
the catalogue grades no class for either, so a frameshift or a premature stop in an embB or gyrA
read is a finding without a verdict.

rpsL is the third case, between the two: the catalogue does list all three classes for it, but
grades each "Uncertain significance", which is rank 2 and so does not reach
`RESISTANT_RANK_BELOW`. A frameshift or a premature stop in an rpsL read therefore carries the
class's grade in its call tag and is reported — unlike embB and gyrA, where no class exists to
report — but still gets no resistant verdict, like them and unlike pncA or katG. The class is
read into `Catalogue::lof` whatever its grade, so the grade alone decides this, not the parsing.

[catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs) (`LofKind`, `Catalogue::lof`,
`CdsSnpCall::lof`) applies them to every one of these genes:

- A frameshift (an indel in the coding sequence whose length is not a multiple of 3) that no
  catalogue row names, a codon the read turns into a stop, or a changed start codon carries the
  gene’s grade for that class, so the read is resistant. The call tag names it, e.g.
  `p.Gly153* (ethionamide, Assoc w R, loss of function: premature stop)`.
- A mixed call counts when one of the amino acids it can encode is the loss of function, as a mixed
  basecall counts at a catalogued site; the read then carries the "mixed resistance" flag.
- An indel the catalogue names is judged by its own row, whatever the class is graded. Elsewhere
  `CdsSnpCall::grade` takes whichever of the two grades is stronger, so a site listed only as
  "Uncertain significance" that is also a premature stop is still resistant.
- A row graded "Not assoc w R" or "Not assoc w R - Interim" is the exception: it beats the class
  (`NOT_ASSOCIATED_RANK_FROM`, `CdsSnpCall::bases_not_associated`). The catalogue there states
  that this very change is not resistance, rather than being unsure of it, and a row naming the
  base is more specific than a class covering the gene. It also spares the derived amino-acid
  change the doubt of an uncatalogued missense, so an otherwise wild-type pncA read keeps its
  susceptible verdict. All seven rows inside codon 1 of these genes are graded that way.
- The catalogue’s two further classes, `feature_ablation` and `transcript_ablation` (the gene or
  its transcript gone), are **not** applied: a deleted template amplifies no product, so no read
  can show them. ethA’s deep-upstream rows (down to `c.-2501`) are such kilobase deletions, from
  the literature and ungraded.
- An in-frame indel, an unlisted missense change and a premature stop in a gene whose class the
  catalogue does not grade are reported without a grade, and so without a verdict, as before.

##### A non-Met start codon is not a loss of function

`ATG` begins 2,406 of the 3,906 RefSeq H37Rv coding sequences (61.6 %), `GTG` 1,319 (33.8 %) and
`TTG` 176 (4.5 %), and katG and Rv0678 themselves begin with `GTG`. A read showing one of the three
at codon 1 therefore still starts a protein, whatever the reference's own start codon is
(`START_CODONS`, `CdsSnpCall::start_codon_lost`,
ADR [0001](adr/0001-start-codons-and-loss-of-function.md)):

- The test is on the read's **nucleotides**, not on the amino acid: Val also comes from GTA, GTC and
  GTT and Leu from CTT, CTC and CTA, none of which start anything, so an amino-acid rule would spare
  a genuine start loss. The codon call carries its bases (`CdsCallKind::Codon::query_bases`).
- Codon 1 is also compared base by base when deciding whether a read differs from the reference at
  all (`codon_is_wildtype`), since a synonymous change can lose the start: Rv0678 `GTG`→`GTA` keeps
  Val and starts nothing.
- A mixed basecall is a start loss only when **none** of the codons it can encode is a start codon —
  deliberately stricter than `stop_gained`, where any allele that is the loss of function carries
  it, because a surviving start codon means a protein is still made.
- An **alternative start codon** (`CdsSnpCall::alternative_start`) is reported, since the read does
  differ from the reference, but carries no grade and counts as wild type for the verdict: the one
  call that is shown yet does not cost pncA its susceptible verdict. Its tag names the codon, e.g.
  `Met (alternative start codon ATG)`. The nucleotide calls inside codon 1 are dropped with it
  (`drop_alternative_start_nucleotides`), so the codon is stated once.
- The catalogue's own `p.Met1?` rows are read as the `start_lost` class (`MET1_UNKNOWN`), not as
  codon entries: `Met` is not the start of every one of these genes, so such a row could never match
  a `GTG`-starting reference. Its `p.Ter…ext*?` stop-loss rows stay excluded, as before.
- Without the bases — an unresolved base, a codon the read doesn't cover, or a call cached before
  `query_bases` existed — no grade is given. Like the trace check, this one only ever withholds one.
- **Three codons are a floor, not the whole truth.** Five H37Rv genes begin with something else —
  `ATT` (*mazE1*), `ATA` (Rv0742), `ATC` (*infC* and *vapB23*) and `CTG` (Rv2224d) — and `AUA`, `AUC`
  and `CUG` do initiate translation, at the same low efficiency as the `AUU` of *infC*
  ([`sacerdot-1996-abnormal-start-codons`](PAPERS.md)). None of the seven genes read here uses one,
  so the rule is right for them, and where it would matter the catalogue's own "Not assoc w R" rows
  carry the exception: pncA `c.1A>C` makes `CTG` and `c.3G>A` makes `ATA`, both graded that way.

##### A single-base indel must be supported by the trace

A one-base alignment gap is also the shape of a dropped or duplicated basecall — a homopolymer
compression, a dye blob, two peaks the caller merged — and in an otherwise clean read nothing in
the basecalls tells that apart from a genuine single-base indel. Since such a gap is a resistant
verdict on its own — by the class grade, or by the catalogue row it matches — it is checked
against the chromatogram ([indel_trace.rs](../tb-sequencing/src/indel_trace.rs), `GapTrace`):

- The yardstick is the **local base period**: the median spacing of the peak scan positions
  (`PLOC`) over `SPACING_WINDOW` (10) calls on each side, the gap itself left out. Mobility
  changes along a read, so a median over the whole read would be the wrong measure.
- A **deletion** is supported while the two calls flanking it stand less than
  `DELETION_MAX_SPACING` (1.5) local periods apart. A base the template really lacks leaves the
  neighbours one period apart; a base the caller *missed* leaves a stretch two periods wide, with
  room for a peak nobody called.
- An **insertion** is supported while its peak stands at least `INSERTION_MIN_SPACING` (0.5) local
  periods from both neighbours. Closer than that it is a spike or a neighbour's shoulder, not a
  base of its own.
- In a **run of one base** (`CCCC`) the aligner places the gap at one end, but the base the caller
  missed or invented may be any of the run. The whole run and the calls beside it are judged
  there: a deletion is unsupported if any spacing among them reaches `DELETION_MAX_SPACING`, or if
  the run as a whole is that much wider than its calls less one period (a missed base spread over
  the run); an insertion if any of its peaks stands too close to the next.
- Either way every call judged — the two beside a deletion, or the inserted call and its
  neighbours, or the run and the calls beside it — must reach `MIN_FLANK_QUALITY` (Phred 20). A
  gap in a stretch the caller was unsure of is no evidence about the template.
- An unsupported gap carries **no grade at all** — neither the class's nor that of the catalogue
  row it matches, since an artefact falls on a catalogued position as readily as anywhere else.
  The call is reported without a grade, tagged `frameshift not supported by the trace (check
  read)`, or `catalogue <row> not supported by the trace (check read)` where a row names the gap.
  The check only ever withholds a grade; it never adds one.
- Not checked, and so unchanged: an indel of more than one base (not a shape the caller produces
  by itself), and a read with no trace or no `PLOC` — a synthetic read, or a cell of
  [golden_calls.txt](../tb-sequencing/src/testdata/golden_calls.txt), where the grade stands.

[`batch::check_gap_traces`](../tb-sequencing/src/batch.rs) runs it, since `align_ab1` is the only
place holding both the hits and the file. It maps a column back to its peak through
`GappedAlignment::query_start` (the query bases the semiglobal clip left
outside the alignment, carried onto `SeqIdHit::query_start`), the Q20 trim offset, and
`is_reverse` — the trace runs the other way from the alignment in a reverse-complemented read.
pncA aligns only the part of the read between its primers, so its hits count `query_start` from
the uncut read.
`gap_runs` is the one walk over the gap columns that both the calling and the check use, so a call
and its trace verdict can never be about different gaps.

### rpoB (Mtb regions): rifampicin

The read is aligned to the H37Rv rpoB CDS (Rv0667). The read must be at least 80 % identical to
it (`MIN_H37RV_IDENTITY`), or no call is made.

- **Resistant** if a catalogued alt at rank < 2 is seen (e.g. S450L, V170F, I491F), if any
  missense change hits an RRDR codon (catalogue rule `missense_variant_p.426_452`), or if there
  is an in-frame indel in the RRDR (c.1276–1356).
- **Susceptible** only if all 27 RRDR codons are covered and wild type (synonymous changes
  allowed) and nothing unclear was seen.
- Otherwise **none**: the RRDR isn't fully covered (e.g. a Tb176 5′-region read), a frameshift or
  stop codon (probable read error), or an uncatalogued change outside the RRDR.
- A codon with a mixed basecall stands for every amino acid it can encode, shown e.g.
  `p.Ser450Leu/Ser` and tagged `(mixed; …)`. It is resistant when one of them is (a catalogued
  alt, or any missense in the RRDR); a mix that encodes wild type either way is wild type. A
  codon with an `N` is shown as "unresolved codon (check read)" and counts as not read.
- Indels are called when they touch the RRDR: a deletion overlapping c.1276–1356, or an
  insertion between c.1275 and c.1357. That includes the catalogued p.Phe425_Gly426del, which
  starts in codon 425. An in-frame indel is matched by HGVS name against the catalogue's specific
  indel rows (also as a delins of the whole read) and takes that row's grade, e.g.
  `p.Phe433dup` "Assoc w R"; otherwise the in-frame RRDR rule applies ("Interim").
- When there is no verdict, the pane says why: the RRDR codons not read (named), a stop codon or
  frameshift (check the read), or a change the catalogue doesn't grade as resistance.
- Catalogue rows whose wild-type amino acid doesn't match H37Rv are skipped with a warning;
  missing RRDR rule rows are logged.

### Species check for the Mtb calls

The Mtb modules call any read that aligns well enough to H37Rv, including NTM reads. Their
`species_validated` flag is `false` when the best species hit isn't in the *M. tuberculosis*
complex (for rpoB: isn't *M. tuberculosis*). The calls are still made, but flagged in the
preview, in the CSV (`*_species_validated`) and in the "Calls" column.

### Confidence ranks

`confidence_rank` ([tb_data.rs](../tb-sequencing/src/tb_data.rs)) turns a WHO label into a number;
lower is stronger. pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA and rpoB treat rank < 2 as <!-- complete: CdsGene -->
resistance.

| Rank | Label |
|---|---|
| 0 | `Assoc w R` |
| 1 | `Assoc w R - Interim` |
| 2 | `Uncertain significance` |
| 3 | `Not assoc w R - Interim` |
| 4 | `Not assoc w R` |
| 5 | any other text |

## 3. The combined verdict

`susceptibility_from_hits` ([batch.rs](../tb-sequencing/src/batch.rs)) computes all per-gene calls
from the hits and then takes **the first gene whose verdict is not none**, in this order:

<!-- complete: CdsGene -->
```mermaid
flowchart LR
    E["erm(41)"] --> RL["rrl"] --> RS["rrs"] --> R3["16S 3′ end"] --> RSM["rrs Mtb"] --> RLM["rrl Mtb"] --> P["pncA"] --> IN["inhA"] --> KG["katG"] --> RV["Rv0678"] --> AT["atpE"] --> EA["ethA"] --> DD["ddn"] --> EB["embB"] --> GA["gyrA"] --> RL2["rpsL"] --> TY["tlyA"] --> RB["rpoB"]
```

Each file holds one amplicon, so usually only one gene contributes. The result is
`SampleSusceptibilityRecord::is_susceptible` and the CSV's `overall_susceptible`.

The scan and the preview (`item::ab1_susceptibility`) both call this function, so a pane's
verdict sentence and the report agree, including these overrides:

| Gene | Override | Result |
|---|---|---|
| erm(41) | *M. abscessus* subsp. *massiliense* | susceptible, even with T28 |
| erm(41) | a loss-of-function SNP | susceptible, even with T28 |
| rrl | a catalogued resistance SNP | resistant, even when 2058/2059 is wild type or not called |

One difference can remain: **the preview may work from fewer hits.** The scan computes its calls
before the identity filter, while a preview pane recomputes them from the cached hits
(identity ≥ 96 %). When the hit that carries the catalogue calls is below 96 %, the pane can
differ from the report. **Show alignments below 96% identity** recomputes the pane from the
unfiltered hits.

## 4. Mixed-read warnings

A warning marks a verdict that rests on, or may be hiding, a mixed population. It **never
changes a verdict**. `SusceptibilityCalls::warnings` collects one text per gene.

| Case | Genes | Condition |
|---|---|---|
| Mixed resistance | rrl, rrs, 16S 3′ end, rrs Mtb, rrl Mtb, pncA, rpoB, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA | The gene is resistant and **all** its resistance evidence is a mixed call that includes a non-resistance allele (wild type or not graded as resistance) <!-- complete: CdsGene --> |
| Hidden second peak | rrl (NTM) only | The gene is susceptible, a base at *E. coli* 2058/2059 is called A, and another channel has a local peak at least 0.25 times the stronger of the two signals (`RRL_SECONDARY_PEAK_RATIO`) |
| Mixed position 28 | erm(41) | Position 28 is a mixed basecall including T and the gene has no verdict |

No mixed-resistance warning is given when any resistance evidence is unambiguous: a single
resistance base, a mix of resistance alleles only (e.g. C/T at 2058), a listed indel, the rrl
insertion, or a protocol double mutation with two single bases.

Limits of the hidden-peak check:

- Only rrl 2058/2059 is checked. Other genes and sites can report `S` over a second peak without
  a warning.
- It needs one of the two flanks in the basecalls (`find_rrl_ntm_display_window`). A susceptible
  verdict taken from the alignment alone is not checked.
- Only true local maxima within 3 scans of the called peak count, so shoulders do not.
- The ratio was set on only six local reads (hidden peak 0.60, clean sites up to 0.02, one
  resistant read 0.25). The absence of a warning does not prove a pure population.

Warnings appear in the preview pane in front of the verdict (in the destructive theme colour), in
the PDF (`(!)` in "Susceptible", the text first in "Calls", both red) and in the CSV column
`warning`. A susceptible file with a warning stays listed when susceptible files are hidden.

### Mixed trace (whole read, every gene)

The checks above look at single sites. A read of two organisms is otherwise called as the
stronger one, with a somewhat lower identity and no other sign, since the basecaller often writes
one base for a mixed position. `mixed_trace`
([mixed_trace.rs](../tb-sequencing/src/mixed_trace.rs)) therefore counts, for every read that is
not poor, the positions of its Q20 window (without its first 20 and last 50 bases, where every
read gets noisier) at which another channel has a true local peak within 3 scans of at least 0.25
times the stronger signal, or the basecall is a two- or three-base IUPAC code. From 5 positions
on (`MIXED_TRACE_MIN_SITES`) the record carries a `MixedTrace`:

- a `MIXED TRACE` warning, first among the warnings (PDF `(!)`, CSV `warning`, new-files texts);
- the count in the CSV column `mixed_trace_sites`;
- a flag in the sample summary (section 6 of [REPORTS.md](REPORTS.md#6-sample-summary));
- a warning under the heading of the preview pane, computed from the file when the pane reads it.

It is a warning only: species, calls and verdicts stand, and the sample summary keeps the call.
Calibration on 8,226 local reads: 2,290 of 2,429 16S reads of mean quality ≥ 40 have at most two
such positions and 94 (3.9 %) five or more; reads of lower quality are mostly flagged, where a
noisy run and a mixture look alike. The 16S reads of one sample, for which the laboratory names
*M. tuberculosis* and *M. intracellulare*, have 90 (RMP LC13, mean quality 46.5) and 350 (INH
LC12); its LC4 read has none. A minority below about a quarter of the signal, or two organisms
that differ at fewer than 5 positions of the read (e.g. two *M. avium* complex species in 16S),
are not detected.

### Read stopped short of a catalogue site (the catalogue genes)

A read whose gene comes out without a verdict has two very different reasons for it: it covered
the catalogue's sites and found them wild type, or it never reached them. Only the second is
something the laboratory can act on, by repeating the read, so `cut_catalogue_sites`
([batch.rs](../tb-sequencing/src/batch.rs)) names the graded sites the read ended in front of
(`cut_graded_sites` in [catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs)). It fires only
when all three hold:

- the read's own gene has **no verdict** (`cds_verdict`) — a gene that was judged has nothing
  left for a longer read to decide;
- a catalogue site is **outside the stretch the read covers**;
- and that site is **inside the PCR product the read comes from**. The products are located in
  each gene's own reference once (`amplicon_spans`, from the embedded `REF_AMPLICON_*` bundles,
  so no new input and no `REF_FINGERPRINT` change); of the products the read overlaps, one
  holding it whole is preferred, then the shortest. Sites outside every product were never in a
  read of this gene — katG's product reads codons 291–523 of 740 — and a repeat would not
  recover them.

Only sites the catalogue grades below `RESISTANT_RANK_BELOW` count, since reading a site graded
more weakly could not have produced a verdict either; a codon counts only with all three of its
bases inside the product. The condition needs no allele from the cut region: the catalogue says
which positions are graded whatever the read holds there. pncA's verdict asks the same question
of the same sites ([§2](#which-sites-a-susceptible-pnca-verdict-rests-on)), so no read of it falls
between the two scopes and says nothing at all.

That agreement is pncA's, and not yet every gene's. The warning names graded sites inside the read's
**own** product, so a graded site that lies in the other product of a two-product gene, or outside
every product of the gene, is neither judged nor named: such a read has no verdict, no warning and
no finding. On the laboratory set at `ANALYSIS_VERSION` 107 that is 35 of 456 catalogue-gene reads —
32 inhA, 2 embB, 1 ethA, 0 pncA — inhA's sixth graded site lying outside both its products, and
ethA's and embB's being split over their two. Closing it is `tickets/mtbc-assays/22`; until then the
lab-set measurement asserts silence only for pncA.

The gene is read off the **file name**, not the calls: `susceptibility_from_hits` computes every
gene's calls from the same hit, so only the read's own gene has an alignment in the frame its
catalogue is numbered in. Asking the others would name sites of genes the read never covered —
an hsp65 read would collect them from seven catalogue genes at once.

The sites stay **uncalled**. They are not read from the untrimmed basecalls even where the trace
looks clean: `mixed_trace` already refuses to examine the last 50 bases of the usable extent
because every read gets noisier there, and a bedaquiline or pyrazinamide call is the last place
to contradict that. What the record carries is therefore two things:

- a `READ STOPPED SHORT` **warning** with the number of sites, after the `NotMtbc` and
  `MixedTrace` warnings (PDF `(!)`, CSV `warning`, preview under the gene's heading, a flag in
  the sample summary) — what reaches whoever reads a result;
- a **note** naming the sites in HGVS with `?` for the allele (CSV column `cut_sites`, and in
  the alignment PDF next to `Model::outside_note`, the note that lists the region the verdict
  does not judge) — what says which sites to look at.

Why it exists: ticket 01 of the `read-trimming` epic shortened the usable extent and 36 reads
lost a verdict as a result, 29 of them resistant. Losing them is the change working — the
evidence sat a median of 21 bases from the old 3′ end, in the stretch the new trim exists to
distrust — but only 2 of the 36 became poor reads. The other 34 stayed usable and simply
reported nothing.

## 5. Where the evidence is shown

`SusceptibilityCalls` keeps the full evidence for each gene, not only the verdict. Its `Display`
output is the "Calls" column of the PDF; the CSV has one column per gene and field (see
[SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md#5-what-the-csv-shows)).

Changing any rule here changes cached results, so raise `ANALYSIS_VERSION` (see
[MAINTENANCE.md](MAINTENANCE.md)).
