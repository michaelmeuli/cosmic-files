<!-- Written by `just evidence` from tb-sequencing/src/evidence.rs; edit that module, never this
     file. Its two halves are marked where they sit: the provenance header, the five-column tables
     and each row's frame, products and graded-site counts are read from the code; every row's note
     and the prose around it are curated in the module, where a stale sentence is reviewed as code.
     Not a generated document in the sense of GLOSSARY.md, which admits no hand-written fact. -->

# What each call rests on

## 1. What this document is

This page is for the person who has to **sign this method off** against the accredited handbook,
and it answers one question: *may I rely on this call, and on what grounds?* It carries the
claim, its provenance and its evidence, and nothing else — [RESISTANCE.md](RESISTANCE.md)
explains how a verdict is reached, [AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md) what a cell of the
report means, and this page links to them instead of repeating them.

> **No resistance call of this analysis has ever been checked against a real read whose result
> was known from another method.** Every resistance row below rests on sequences cut from the
> embedded references with the mutation planted by hand. Identification is different: it is
> compared with the laboratory's own `KEIM` over thousands of real reads, and the contrast
> between the two halves of this page is its most useful fact.

There is no *verified* column, and no verdict on the evidence at all: in a diagnostic laboratory
*validation* names something done to a written protocol against known material, and this suite is
not that. Each row states what was checked and what that check ran on, from two closed
vocabularies, and says **not checked** in plain words where that is the answer. The reasoning is
[ADR 0003](adr/0003-evidence-is-stated-not-asserted.md); the terms are defined in
[GLOSSARY.md](../GLOSSARY.md).

## 2. Provenance

| What | Value |
|---|---|
| Mutation catalogue | WHO catalogue of mutations in the *M. tuberculosis* complex, 2nd edition (2023), plus tbdb's own literature rows |
| tbdb commit | `0a909094` (2025-08-05), vendored as `tbprofiler/mutations.csv` |
| `ANALYSIS_VERSION` | 107 |
| `REF_FINGERPRINT` | `4dbddb591b6e30e1` |
| `references.lock` | `1f2644b951ebcc779d69310036d87ef685a273035db5703ea9cb30cae28f50c0` (SHA-256 of the file this build computes) |
| ntm-db commit | `d8fe5884` (branch `species-4`) — **curated** |
| GTDB release | `r232` — **curated** |

The first five values are read from the build: the catalogue is the one the cluster's TB-Profiler
runs (`just tbdb-check`), `REF_FINGERPRINT` keys the analysis cache, and `references.lock` pins
every embedded reference file byte for byte. The last two are not: the ntm-db commit is set by the
app's own build script, invisible from the analysis crate, and the GTDB release appears in neither
`references.lock` nor `res/sequences/references/MANIFEST.txt`. That gap is itself a finding —
`MANIFEST.txt` is deliberately outside `REF_FINGERPRINT`, so the reference bundle's own provenance
file is the one artefact no test pins.

## 3. How to read a row

**Check** — what was checked, from a closed set. A row carries several, or `none`.

| | |
|---|---|
| `frame` | The reference carries the catalogue's wild-type base or residue at the position the code computes. |
| `call` | A sequence carrying a graded allele produced the expected finding, verdict **and drug name**. |
| `naming` | A sequence of a known reference produced the expected species name. |
| `none` | Nothing of this claim's own path from read to output is checked. |

Two assays name no drug anywhere in their output — erm(41) reports the base at position 28 and a
boolean, rrl Mtb a position and a protocol number — so for them the finding and the verdict are the
whole of a `call`. Where a claim's drug *is* part of the output and **no test in the suite names
it**, the row reads `frame` instead and its paragraph opens **Call not checked.** No row
carries `none` today: every claim on this page has at least its coordinate frame checked, and the
value is here so that a claim with nothing checked at all has a cell to sit in rather than an
empty one.

**Ran on** — what the check ran on, from a closed set: `constructed read` (cut from an embedded
reference, mutation planted by hand), `constructed trace` (chromatogram channels built in memory),
`synthetic AB1` (a file this project wrote — seven exist in the whole suite), `hand-built result`
(a hit or call made directly, the alignment skipped), `real read` (instrument output).

**Strand** — which strands a read carrying this claim's own allele has been run on: `both`,
`forward only`, or `n/a` where no such read exists — which, like `none` above, no row carries
today. A reverse read is routine laboratory output, so `forward only` is a fact the signer-off
has to see; `SEQUENCING_TESTING.md` §5 prescribes both strands for every new call.

**Limits** — the keys of [section 6](#6-what-limits-every-row) that bite on this row. `trace`,
`cut-sites` and `no-species` are read off the code; `96%` and `mixed` are curated.

**Report text** — the Fluent key(s) the report line of this claim is built from. The reports are
issued in German, this page is in English, and the key is the join between them.

## 4. Identification claims

Identification comes first because it is the only part of this
analysis with real-read evidence. `just lab-id-test` runs the laboratory's own folder of routine
reads through the whole pipeline and compares each sample's identification with the `KEIM` of the
strain-collection export. It is a *comparison*, not a check: it reports disagreements rather than
failing on them, and it is ignored by default because it needs data that is not in this repository.
Nothing of the kind exists for resistance.

**Every identification claim.**

| Assay | Claim | Check | Strand | Limits |
|---|---|---|---|---|
| [hsp65](#hsp65--species) | species | naming | both | 96% · mixed |
| [rpoB](#rpob--species) | species | naming | both | 96% · mixed |
| [16S](#16s--species) | species | naming | both | 96% · mixed |
| [16S 3'-End](#16s-3-end--species) | species | naming | both | 96% · mixed |

### hsp65 — species

**Reference** `res/sequences/myco_hsp65.fasta`, `res/sequences/ntmdb_hsp65.fasta`, `res/sequences/references/hsp65_TB11_TB12.fasta`, `res/sequences/references/hsp65_TB11_TB12w.fasta`. **Frame** no numbering: hsp65 carries no calls, so no position is ever named. The alignment PDFs draw it in H37Rv groEL2 coordinates (`res/sequences/hsp65/hsp65_h37rv.fasta`), which is not in the species pool.

**Ran on** constructed read · real read. **Report text** `call-no-species-match`, `call-no-species-span`.

`ncbi_kansasii_identified_as_kansasii` and `gastri_amplicon_identified_as_gastri` name a species from a reference read on both strands; `primers_are_trimmed_for_both_pairs_and_strands` covers the TB-11/TB-12(w) trimming and `identity_ties_prefer_the_longer_reference` the short-reference rule. Real reads reach this row only through the sample summary, where hsp65 is a refining gene: `just lab-id-test` compares each *sample's* identification with the laboratory's `KEIM` and reports rather than fails, and it is ignored by default.

### rpoB — species

**Reference** `res/sequences/myco_rpob.fasta`, `res/sequences/ntmdb_rpob.fasta`, `res/sequences/references/rpoB_2573f_3337r.fasta`. **Frame** no numbering: an NTM rpoB read carries no calls. ntm-db's rifampicin rows for this gene are deliberately not loaded.

**Ran on** constructed read · real read. **Report text** `call-no-species-match`, `call-no-species-span`.

The pool is checked rather than the naming: `ntm_pool_has_abscessus_subspecies_type_strains`, `ntm_pool_abscessus_chelonae_are_the_panel` and `ntm_pool_has_tsukamurella_type_strains` assert which references a read can match, and `species_rpob_is_top_hit` in `batch.rs` names hand-built ties: the *M. avium* complex (`mac_rpob_call`), any other complex (`group_rpob_call`), and the three ties that rule leaves to the best hit — one species, one reaching outside the group, and one outside Mycobacteriaceae. The subspecies naming of *M. abscessus* (`abscessus_subspecies_desc`) is the one place where a species label is written by the gene module instead of the shared rule, and the same test pins that a tie among the four NTM panel records, written as four species, keeps it. Real reads reach this row the same way as hsp65's, through `just lab-id-test`.

### 16S — species

**Reference** `res/sequences/myco_rrs.fasta`, `res/sequences/ntmdb_rrs.fasta`, `res/sequences/references/16S_Mbak283f_Mbak264r.fasta`, `res/sequences/references/16S_Mbak283f_Mbak259r.fasta`, `res/sequences/references/16S_IMMF_IMMR2.fasta`. **Frame** *E. coli* numbering for the position labels, the hit's own reference for the alignment; position 403 is read between exact anchors, not through the alignment.

**Ran on** constructed read · real read. **Report text** `call-no-species-match`, `call-no-species-span`, `summary-flag-sources-differ`.

This is the only claim of the analysis with real-read evidence at scale. `just lab-id-test` runs the whole pipeline over the laboratory's own folder (10,305 files, 3,891 with a gene) and compares each sample's identification with its `KEIM`; 2,323 16S reads of that set carry a species call, 2,022 of them culture reads. It is a comparison, not a check: it writes a TSV and fails only when nothing could be compared, and it is ignored by default because it needs local data. On constructed reads, `batch.rs` covers the group labels, the ties, *M. avium*, the genus-only call and the span floors, and `rrs.rs` covers position 403 in both orientations.

### 16S 3'-End — species

**Reference** `res/sequences/myco_rrs.fasta`, `res/sequences/ntmdb_rrs.fasta`, `res/sequences/references/16S_Bact1098s_Bact1525a.fasta`. **Frame** the hit's own reference; position 1248, the *M. marinum* / *M. ulcerans* marker, is read between exact anchors in either orientation.

**Ran on** constructed read · real read. **Report text** `call-no-species-match`, `call-position-undetermined`.

`position_1248_in_both_orientations`, `unclear_base_is_undetermined_and_missing_anchor_is_none` and `a_stray_left_anchor_does_not_hide_the_site` cover the marker base. What the row does *not* cover: the species the report finally prints comes from `resolve_rrs3end_species`, which needs the sample's 16S read or a marinum/ulcerans hit above 99 %, and no test runs that resolution on a constructed read. Real reads reach this row through `just lab-id-test`.

## 5. Resistance claims

Every row here rests on material this project made: a sequence cut
from a reference, a trace built in memory, a file it wrote itself. Several of these assays are
**resistant or undetermined only** — a wild-type read gets no susceptible verdict. For the
WHO-catalogue genes that is never a rule of the assay but a consequence of its reach: all eleven
answer by the one rule, *every graded catalogue site of the gene read as wild type*, which is a
statement about the gene and not a prediction about the drug
([ADR 0004](adr/0004-a-verdict-is-about-the-gene.md)). pncA, Rv0678, atpE, ddn, gyrA, rpsL and tlyA
can reach it, while inhA, katG, ethA and embB cannot, one product of theirs never resolving all
their graded sites. Outside the catalogue genes, rpoB can be called susceptible from a read that
spans the whole RRDR, so of its three Mtb regions the RRDR and the Xpert product, and erm(41) and
NTM rrl can, their wild-type base at one position being the whole claim; rrs Mtb and rrl Mtb cannot
at all ([RESISTANCE.md §2](RESISTANCE.md#2-per-gene) lists each assay's possible verdicts).

**Which assay answers for a drug.**

| Drug | Assays |
|---|---|
| amikacin | [16S](#16s--amikacin), [16S 3'-End](#16s-3-end--amikacin), [rrs Mtb](#rrs-mtb--amikacin) |
| bedaquiline | [Rv0678](#rv0678--bedaquiline), [atpE](#atpe--bedaquiline) |
| capreomycin | [rrs Mtb](#rrs-mtb--capreomycin), [tlyA](#tlya--capreomycin) |
| clofazimine | [Rv0678](#rv0678--clofazimine) |
| delamanid | [ddn](#ddn--delamanid) |
| ethambutol | [embB](#embb--ethambutol) |
| ethionamide | [inhA](#inha--ethionamide), [ethA](#etha--ethionamide) |
| isoniazid | [inhA](#inha--isoniazid), [katG](#katg--isoniazid) |
| kanamycin | [rrs Mtb](#rrs-mtb--kanamycin) |
| levofloxacin | [gyrA](#gyra--levofloxacin) |
| linezolid | [rrl Mtb](#rrl-mtb--linezolid) |
| macrolides | [erm(41)](#erm41--macrolides), [rrl](#rrl--macrolides) |
| moxifloxacin | [gyrA](#gyra--moxifloxacin) |
| pretomanid | [ddn](#ddn--pretomanid) |
| pyrazinamide | [pncA](#pnca--pyrazinamide) |
| rifampicin | [rpoB RRDR](#rpob-rrdr--rifampicin), [rpoB 5'](#rpob-5--rifampicin), [rpoB Xpert](#rpob-xpert--rifampicin) |
| streptomycin | [rpsL](#rpsl--streptomycin) |

**Every resistance claim.**

| Assay | Claim | Check | Strand | Limits |
|---|---|---|---|---|
| [erm(41)](#erm41--macrolides) | macrolides | frame · call | both | 96% · mixed |
| [rpoB RRDR](#rpob-rrdr--rifampicin) | rifampicin | frame · call | both | 96% · no-species · mixed |
| [rpoB 5'](#rpob-5--rifampicin) | rifampicin | frame · call | forward only | 96% · no-species · mixed |
| [rpoB Xpert](#rpob-xpert--rifampicin) | rifampicin | frame · call | forward only | 96% · no-species · mixed |
| [16S](#16s--amikacin) | amikacin | frame · call | both | 96% · mixed |
| [16S 3'-End](#16s-3-end--amikacin) | amikacin | frame · call | both | 96% · mixed |
| [rrs Mtb](#rrs-mtb--amikacin) | amikacin | frame · call | both | 96% · no-species · mixed |
| [rrs Mtb](#rrs-mtb--capreomycin) | capreomycin | frame · call | both | 96% · no-species · mixed |
| [rrs Mtb](#rrs-mtb--kanamycin) | kanamycin | frame · call | both | 96% · no-species · mixed |
| [rrl](#rrl--macrolides) | macrolides | frame · call | both | 96% · no-species · mixed |
| [rrl Mtb](#rrl-mtb--linezolid) | linezolid | frame · call | both | 96% · no-species · mixed |
| [pncA](#pnca--pyrazinamide) | pyrazinamide | frame · call | both | trace · 96% · no-species · mixed · cut-sites |
| [inhA](#inha--isoniazid) | isoniazid | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [inhA](#inha--ethionamide) | ethionamide | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [katG](#katg--isoniazid) | isoniazid | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [Rv0678](#rv0678--bedaquiline) | bedaquiline | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [Rv0678](#rv0678--clofazimine) | clofazimine | frame | forward only | trace · 96% · no-species · mixed · cut-sites |
| [atpE](#atpe--bedaquiline) | bedaquiline | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [ethA](#etha--ethionamide) | ethionamide | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [ddn](#ddn--delamanid) | delamanid | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [ddn](#ddn--pretomanid) | pretomanid | frame | forward only | trace · 96% · no-species · mixed · cut-sites |
| [embB](#embb--ethambutol) | ethambutol | frame · call | forward only | trace · 96% · no-species · mixed · cut-sites |
| [gyrA](#gyra--levofloxacin) | levofloxacin | frame · call | both | trace · 96% · no-species · mixed · cut-sites |
| [gyrA](#gyra--moxifloxacin) | moxifloxacin | frame · call | both | trace · 96% · no-species · mixed · cut-sites |
| [rpsL](#rpsl--streptomycin) | streptomycin | frame · call | both | trace · 96% · no-species · mixed · cut-sites |
| [tlyA](#tlya--capreomycin) | capreomycin | frame · call | both | trace · 96% · no-species · mixed · cut-sites |

### erm(41) — macrolides

**Reference** `res/sequences/erm41/erm41_abscessus_ATCC_19977.fasta`. **Frame** *M. abscessus* subsp. *abscessus* ATCC 19977 erm(41), numbered from base 1 of the gene, which is also the frame of ntm-db's loss-of-function rows; the subsp. *bolletii* and *massiliense* references sit beside it.

**Ran on** constructed read. **Report text** `call-erm41-position-mixed-t`, `call-lof`, `call-in-primer`, `alnpdf-erm41-t28`, `alnpdf-erm41-massiliense`.

`catalogue_sites` checks the ntm-db rows against the reference, `lof_call_needs_the_whole_codon` and `primer_site_is_not_read` the loss-of-function calls, and `mixed_position_28_warns_without_a_verdict` and `ambiguous_position_28_is_undetermined` position 28, both strands included. The call names no drug at all: it reports the base at position 28 and a susceptibility boolean, and the macrolides are carried by the pane heading, so there is no drug name for a test to assert. That subsp. *massiliense* is always susceptible rests on the top hit's description and is not checked on a constructed read.

### rpoB RRDR — rifampicin

**Reference** `res/sequences/rpob/rpob_h37rv.fasta`. **Frame** the H37Rv rpoB CDS, numbered from the start codon: the RRDR is codons 426–452, and V170F and I491F lie outside it. The region picks the reference pool a read is identified against, not the frame.

**Ran on** constructed read. **Report text** `call-rif-resistant`, `call-rif-susceptible`, `call-rif-rrdr-not-covered`, `call-rif-codons-not-read`, `call-rrdr-rule`.

`h37rv_reference_matches_catalogue_wildtype` and `catalogue_sites` check the frame; `s450l_is_resistant`, `rrdr_indels`, `uncatalogued_rrdr_missense_is_resistant_by_rule_synonymous_is_not`, `wildtype_rrdr_read_is_susceptible_on_both_strands` and `mixed_codon_with_a_resistance_allele_is_resistant` the calls, on both strands. Like pncA, and like the Xpert product which spans the same RRDR, this claim can be called **susceptible**, and only on a read covering the whole RRDR (`partial_rrdr_or_5prime_read_gives_no_susceptible_verdict`). A read of this region is also in the golden snapshot, wild type and mutant.

### rpoB 5' — rifampicin

**Reference** `res/sequences/rpob/rpob_h37rv.fasta`. **Frame** the H37Rv rpoB CDS, as for the RRDR region; the 5' product reads codon 170, whose V170F the catalogue grades, and no part of the RRDR.

**Ran on** constructed read. **Report text** `call-rif-resistant`, `call-rif-rrdr-not-covered`.

The frame is the RRDR region's, checked there. The call is checked only inside `partial_rrdr_or_5prime_read_gives_no_susceptible_verdict`, which plants V170F in a codon 120–220 read: the finding and the resistant verdict are asserted, and the drug name by the RRDR row's tests on the same calling code. The golden snapshot adds the one thing that test cannot show: the Tb176-f/Tb176-r product itself, wild type and V170F, routed through this region's own reference pool, with the drug in the committed cell. A 5' read can never be susceptible — it reaches no RRDR codon — and the snapshot's wild-type case carries no verdict at all.

### rpoB Xpert — rifampicin

**Reference** `res/sequences/rpob/rpob_h37rv.fasta`. **Frame** the H37Rv rpoB CDS, as for the RRDR region; the Xpert product (research protocol NZM 21) spans the RRDR.

**Ran on** constructed read. **Report text** `call-rif-resistant`, `call-rif-susceptible`.

The frame is the RRDR region's, checked there, and the calling code is the same. This region's own path from read to call is the golden snapshot's: the rpoB-F1/-R product, wild type and S450L, through its own reference pool, with the finding, the verdict and the drug in the committed cells. `mtb_xpert_read_identifies_tuberculosis` runs a reverse-complemented read of the pool's own M. tuberculosis reference and checks the hit, but no read carrying the allele has been run on the reverse strand (docs-audit/06). The product spans the whole RRDR, so unlike a 5' read it can be susceptible.

### 16S — amikacin

**Reference** `res/sequences/ntmdb_rrs.fasta`. **Frame** the matched ntm-db full-length 16S of the species, whose absolute positions are the ones `variants.csv` names; the short GTDB amplicons carry no calls.

**Ran on** constructed read. **Report text** `call-mixed-bases`, `call-untested`, `call-warning-mixed`.

`embedded_catalogues_load_and_fit_a_reference` is the frame check and `mixed_basecall_is_resistant_on_both_strands` the call, which names amikacin. Only the *M. abscessus*, *M. avium* and *M. intracellulare* files of ntm-db are loaded, so a read of any other species gets a species call and no resistance call at all.

### 16S 3'-End — amikacin

**Reference** `res/sequences/ntmdb_rrs.fasta`. **Frame** the same ntm-db full-length 16S as the 5' part, and the same catalogue rows: a 3'-end read is called by `rrs::rrs_snp_calls_for`.

**Ran on** constructed read. **Report text** `call-mixed-bases`, `call-untested`.

`resistance_snps_are_called_on_the_3_end` runs a catalogued alt and a mixed basecall through the 3'-end path on both strands and checks the finding and the resistant verdict; the drug name is asserted by `rrs.rs` for the same calling code on a 5'-part read, and the frame by the same module's catalogue check. What is unique to this row — that the 3'-end slice of the reference reaches the catalogue's positions — is the part its own test covers.

### rrs Mtb — amikacin

**Reference** `res/sequences/rrs/rrs_h37rv.fasta`. **Frame** H37Rv rrs, nucleotide numbering from base 1 of the gene; only 1401, 1402, 1403, 1483 and 1484 are called.

**Ran on** constructed read. **Report text** `call-predicted-resistance`, `call-not-read`, `call-interim`.

`h37rv_wild_type_matches_the_catalogue` is the frame check; `a1401g_read_is_resistant`, `reverse_strand_mutant_is_resistant` and `interim_drugs_are_marked` the call, the last naming all three drugs. The catalogue's streptomycin rows (n.514, n.517, n.878) lie outside the 212 bp product, so this assay can never report that drug.

### rrs Mtb — capreomycin

**Reference** `res/sequences/rrs/rrs_h37rv.fasta`. **Frame** as for amikacin: the same five H37Rv positions.

**Ran on** constructed read. **Report text** `call-predicted-resistance`, `call-interim`.

The same rows and the same tests as amikacin; `interim_drugs_are_marked` asserts this drug's name. Capreomycin resistance also arises in *tlyA*, which is a separate assay and a separate row.

### rrs Mtb — kanamycin

**Reference** `res/sequences/rrs/rrs_h37rv.fasta`. **Frame** as for amikacin: the same five H37Rv positions.

**Ran on** constructed read. **Report text** `call-predicted-resistance`, `call-interim`.

The same rows and the same tests as amikacin; `interim_drugs_are_marked` asserts this drug's name.

### rrl — macrolides

**Reference** `res/sequences/ntmdb_rrl.fasta`. **Frame** the matched ntm-db full-length 23S; the report labels positions in *E. coli* numbering (2058/2059), which `res/tb_ecoli_mapping.csv` and the anchors define.

**Ran on** constructed read. **Report text** `call-rrl-position-wt`, `call-rrl-position-mutation`, `call-rrl-position-mixed`, `call-warning-hidden-peak`.

`position_2058_2059_calls` reads the two bases between their anchors on both strands, `alignment_decides_when_anchors_fail` the fallback, `mixed_basecall_is_resistant` the mixed call and `hidden_second_peak_on_both_strands` the second-peak warning. `catalogue_alt_typo_is_relabelled` covers a known typo in ntm-db's own rows. The verdict names the drug class, not a single agent.

### rrl Mtb — linezolid

**Reference** `res/sequences/rrl/rrl_h37rv.fasta`. **Frame** H37Rv rrl, nucleotide numbering from base 1 of the gene; the WHO rows selected by `linezolid_rows` plus the protocol's single and double mutations.

**Ran on** constructed read. **Report text** `call-lzd-resistant`, `call-protocol`, `call-double-mutation`.

`h37rv_wild_types_and_catalogue_alleles` is the frame check; `who_and_protocol_mutations_are_resistant`, `protocol_pairs_need_both_halves`, `catalogued_insertion_is_resistant` and `mixed_basecall_with_a_resistance_allele_is_resistant` the calls, all on both strands. Like erm(41), the call string names no drug: `linezolid` is the selector that picks the catalogue rows, and the finding reads `G2814T (WHO interim, protocol 32.43604)`, so the drug is carried by the pane heading. A wild-type read deliberately gets no susceptible verdict.

### pncA — pyrazinamide

**Reference** `res/sequences/pnca/pnca_h37rv.fasta`. **Frame** 50 bp before `c.1` + 561 bp CDS, 611 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.-50`–`c.561`.

**Graded for pyrazinamide** 3 nucleotide positions, 108 codons, 103 named indels and 3 loss-of-function classes.

**Ran on** constructed read · constructed trace · synthetic AB1 · hand-built result. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-cds-no-resistance`, `call-cut-sites-note`.

The widest-covered claim in the analysis, and the one the shared catalogue engine was built from: 31 tests in `pnca.rs`, of which 14 are calls. `test_parse_pnca_resistance_snps` and `catalogue_rows_that_do_not_fit_h37rv_are_skipped` check the frame, `listed_indels_are_resistant`, `a_lost_start_codon_is_resistant` and `mixed_basecall_at_a_resistance_codon_is_resistant` (both strands) the calls, and `test_graded_sites_verdict` the combination from hand-built readings and calls. pncA is the only gene whose single-base gaps are checked against a chromatogram shape: `indel_trace.rs` judges peak spacing on 15 traces built in memory, and `batch.rs` writes synthetic AB1 files with peak positions and runs the gap-trace check end to end in both orientations. Its **susceptible** verdict is the one every catalogue gene now answers by, and the tests that bound it bound theirs: `wildtype_read_is_susceptible` and `an_uncovered_site_withholds_the_verdict_only_when_it_is_graded`.

### inhA — isoniazid

**Reference** `res/sequences/inha/inha_h37rv.fasta`. **Frame** 1,000 bp before `c.1` + 810 bp CDS + 200 bp after the stop codon, 2,010 bp in all; `c.1` is the first base of the start codon. Two PCR products: `c.-877`–`c.-427`, `c.-84`–`c.960`.

**Graded for isoniazid** 5 nucleotide positions and 1 codon.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-inha-no-sites`.

`the_reference_frame_matches_the_catalogue` is the frame check and `promoter_c_minus_777_t_is_resistant` the call, which names both drugs. No test runs an inhA read on the reverse strand, although `SEQUENCING_TESTING.md` §5 prescribes it for every new call (docs-audit/06). The two primer pairs are one gene with one frame: the promoter product and the gene product share these calls, and `a_read_of_the_promoter_amplicon_reads_only_its_own_sites` is what keeps them apart. Both products are in the golden snapshot, wild type and mutant: `c.-777C>T` for the promoter, `p.Ser94Ala` for the gene.

### inhA — ethionamide

**Reference** `res/sequences/inha/inha_h37rv.fasta`. **Frame** 1,000 bp before `c.1` + 810 bp CDS + 200 bp after the stop codon, 2,010 bp in all; `c.1` is the first base of the start codon. Two PCR products: `c.-877`–`c.-427`, `c.-84`–`c.960`.

**Graded for ethionamide** 5 nucleotide positions and 1 codon.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-inha-no-sites`.

The same rows and the same test as isoniazid: the catalogue lists the fabG1 promoter sites for both drugs, and `promoter_c_minus_777_t_is_resistant` asserts this drug's name too, as does the golden snapshot's case for the gene product — `p.Ser94Ala`, the one codon graded for this drug. Ethionamide resistance also arises in *ethA*, a separate assay and row.

### katG — isoniazid

**Reference** `res/sequences/katg/katg_h37rv.fasta`. **Frame** 600 bp before `c.1` + 2,223 bp CDS, 2,823 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.872`–`c.1568`.

**Graded for isoniazid** 31 codons, 98 named indels and 3 loss-of-function classes.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-katg-no-sites`.

`the_reference_frame_matches_the_catalogue` is the frame check, `ser315thr_is_resistant` the call on the commonest isoniazid mutation, and `an_unlisted_premature_stop_is_a_loss_of_function` the class grade the catalogue gives this gene. The core product reads codons 291–523 of 740, so `a_core_read_covers_part_of_the_catalogue_only` holds the verdict to resistant or undetermined. Forward strand only (docs-audit/06).

### Rv0678 — bedaquiline

**Reference** `res/sequences/rv0678/rv0678_h37rv.fasta`. **Frame** 200 bp before `c.1` + 498 bp CDS, 698 bp in all; `c.1` is the first base of the start codon. Three PCR products: `c.-64`–`c.496`, `c.4`–`c.488`, `c.32`–`c.488`.

**Graded for bedaquiline** 23 codons, 49 named indels and 3 loss-of-function classes.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-rv0678-no-sites`.

`the_reference_frame_matches_the_catalogue` is the frame check and `a_catalogued_resistance_codon_is_resistant` the call, which names bedaquiline. Five further tests cover the start codon, which this gene shares with katG and tlyA (`GTG`), and `a_read_covers_nearly_every_catalogue_site` the product's reach. Forward strand only (docs-audit/06).

### Rv0678 — clofazimine

**Reference** `res/sequences/rv0678/rv0678_h37rv.fasta`. **Frame** 200 bp before `c.1` + 498 bp CDS, 698 bp in all; `c.1` is the first base of the start codon. Three PCR products: `c.-64`–`c.496`, `c.4`–`c.488`, `c.32`–`c.488`.

**Graded for clofazimine** 16 codons, 35 named indels and 3 loss-of-function classes.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`.

**Call not checked.** The catalogue lists most Rv0678 rows for bedaquiline and clofazimine together, so the read of `a_catalogued_resistance_codon_is_resistant` does produce a clofazimine finding and a resistant verdict — but the assertion reads only the bedaquiline half of the string, and the word *clofazimine* appears nowhere in the test suite. What is checked is the frame these rows are placed in, nothing of the output a reader would see for this drug (docs-audit/07).

### atpE — bedaquiline

**Reference** `res/sequences/atpe/atpe_h37rv.fasta`. **Frame** 200 bp before `c.1` + 246 bp CDS, 446 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.3`–`c.246`.

**Graded for bedaquiline** 4 codons.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-atpe-no-sites`.

`the_reference_frame_matches_the_catalogue` is the frame check and `asp28gly_is_resistant` the call, which names bedaquiline. The product covers the whole 81-codon gene and all four graded sites, so a wild-type read is susceptible *for atpE* (`a_wild_type_product_read_is_susceptible_for_the_gene`) and for nothing else: bedaquiline resistance also arises in *Rv0678*, *pepQ* and *mmpL5*, which this assay does not read. Forward strand only (docs-audit/06).

### ethA — ethionamide

**Reference** `res/sequences/etha/etha_h37rv.fasta`. **Frame** 200 bp before `c.1` + 1,470 bp CDS + 150 bp after the stop codon, 1,820 bp in all; `c.1` is the first base of the start codon. Two PCR products: `c.-73`–`c.766`, `c.690`–`c.1523`.

**Graded for ethionamide** 1 nucleotide position, 72 codons, 203 named indels and 3 loss-of-function classes.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-etha-no-sites`.

`the_reference_frame_matches_the_catalogue` is the frame check, `a_catalogued_resistance_codon_is_resistant` the call naming ethionamide, and `an_unlisted_frameshift_is_a_loss_of_function` and `an_unlisted_premature_stop_is_a_loss_of_function` the class grade: ethA's mechanism *is* loss of function, graded "Assoc w R" for the whole gene, so an unlisted frameshift is resistant on its own. Forward strand only (docs-audit/06).

### ddn — delamanid

**Reference** `res/sequences/ddn/ddn_h37rv.fasta`. **Frame** 200 bp before `c.1` + 456 bp CDS + 300 bp after the stop codon, 956 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.-196`–`c.650`.

**Graded for delamanid** 4 codons, 9 named indels and 3 loss-of-function classes.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-ddn-no-sites`.

`the_reference_frame_matches_the_catalogue` is the frame check, `a_catalogued_resistance_codon_is_resistant` the call naming delamanid, and `a_read_covers_every_catalogue_site` the product's reach over the whole gene. Forward strand only (docs-audit/06).

### ddn — pretomanid

**Reference** `res/sequences/ddn/ddn_h37rv.fasta`. **Frame** 200 bp before `c.1` + 456 bp CDS + 300 bp after the stop codon, 956 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.-196`–`c.650`.

**Graded for pretomanid** 3 loss-of-function classes.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`.

**Call not checked.** Pretomanid reaches this gene's output only through the loss-of-function classes, which the catalogue grades "Assoc w R - Interim" for delamanid and pretomanid together. The two loss-of-function tests do produce that string and assert the delamanid half of it; the word *pretomanid* appears nowhere in the test suite (docs-audit/07).

### embB — ethambutol

**Reference** `res/sequences/embb/embb_h37rv.fasta`. **Frame** the 3,297 bp CDS alone; `c.1` is the first base of the start codon. Two PCR products: `c.477`–`c.1154`, `c.1074`–`c.1596`.

**Graded for ethambutol** 6 codons.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-embb-no-sites`.

The only catalogue gene whose graded rows are all walked and asserted placed (`every_resistance_row_placed`, 13 rows), beside `the_reference_frame_matches_the_catalogue` and `the_amplicons_hold_the_graded_codons`; `a_catalogued_resistance_codon_is_resistant` names the drug. The catalogue grades no loss-of-function class for this essential gene, so `an_unlisted_frameshift_gets_no_verdict`: such a read is a finding without a verdict. Forward strand only (docs-audit/06).

### gyrA — levofloxacin

**Reference** `res/sequences/gyra/gyra_h37rv.fasta`. **Frame** 400 bp before `c.1` + 2,517 bp CDS, 2,917 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.-308`–`c.787`.

**Graded for levofloxacin** 5 codons.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-gyra-no-sites`.

`the_reference_frame_matches_the_catalogue` and `every_resistance_row_placed` check the frame over every graded row, `a_catalogued_resistance_codon_is_resistant` names both drugs, and `a_resistance_codon_is_called_on_the_reverse_strand_too` runs the same allele on the other strand. All graded rows are missense in the QRDR (codons 88–94), which `the_product_holds_the_whole_qrdr` pins inside the product.

### gyrA — moxifloxacin

**Reference** `res/sequences/gyra/gyra_h37rv.fasta`. **Frame** 400 bp before `c.1` + 2,517 bp CDS, 2,917 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.-308`–`c.787`.

**Graded for moxifloxacin** 5 codons.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-gyra-no-sites`.

The same rows and the same tests as levofloxacin: the catalogue lists every graded gyrA row for both fluoroquinolones, and `a_catalogued_resistance_codon_is_resistant` asserts this drug's name too. Fluoroquinolone resistance also arises in *gyrB*, which this analysis does not read at all.

### rpsL — streptomycin

**Reference** `res/sequences/rpsl/rpsl_h37rv.fasta`. **Frame** 300 bp before `c.1` + 375 bp CDS + 200 bp after the stop codon, 875 bp in all; `c.1` is the first base of the start codon. One PCR product, `c.-46`–`c.458`.

**Graded for streptomycin** 2 codons.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-rpsl-no-sites`, `call-uncertain`.

`the_reference_frame_matches_the_catalogue` and `every_resistance_row_placed` check the frame, `a_catalogued_resistance_codon_is_resistant` (p.Lys43Arg) names the drug, and `a_resistance_codon_is_called_on_the_reverse_strand_too` runs it on the other strand. rpsL is the one gene whose loss-of-function classes the catalogue lists and grades too weakly to carry a verdict ("Uncertain significance"), which `the_loss_of_function_classes_are_listed_but_not_at_a_resistance_grade` and `a_frameshift_is_reported_without_a_verdict` pin. Streptomycin resistance also arises in *rrs* (a separate row), in *gid* and through efflux.

### tlyA — capreomycin

**Reference** `res/sequences/tlya/tlya_h37rv.fasta`. **Frame** 300 bp before `c.1` + 807 bp CDS + 300 bp after the stop codon, 1,407 bp in all; `c.1` is the first base of the start codon. Five PCR products: `c.-237`–`c.488`, `c.-97`–`c.488`, `c.-81`–`c.900`, `c.196`–`c.1008`, `c.295`–`c.917`.

**Graded for capreomycin** 12 codons, 53 named indels and 3 loss-of-function classes.

**Ran on** constructed read. **Report text** `call-cds-resistant`, `call-cds-wild-type`, `call-tlya-no-sites`, `call-lof`.

`the_reference_frame_matches_the_catalogue` and `every_substitution_row_is_placed` check the frame, `the_graded_missense_is_resistant` (p.Asn236Lys) names the drug, and `the_graded_missense_is_called_on_the_reverse_strand_too` runs it on the other strand. Nearly every graded row of this gene is a frameshift or a premature stop — `the_graded_rows_are_almost_all_loss_of_function` counts them — and all three classes are graded "Assoc w R", so `an_unlisted_premature_stop_is_resistant`. Capreomycin resistance also arises in *rrs*, a separate row.

## 6. What limits every row

These bite on the claims whose `limits` cell names them. None of them is a defect: each is a
decision, written down where the decision was made.

**`96%`** — no call is made from a reference hit below 96 % identity
(`MIN_SEQ_ID_IDENTITY`). The reports, the preview and the caches all use that floor, and a read
below it is shown without calls rather than called badly. Identification carries further floors of
its own: a 16S species call needs 99 % and an alignment of 400 reference bases, 600 for a culture
read, else the read names the genus only. See
[SHORT_REFERENCES.md](SHORT_REFERENCES.md) and
[SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md).

**`mixed`** — the whole-read mixed-trace check (`mixed_trace.rs`) warns from five positions on
where a second channel carries a true local peak of at least a quarter of the called one. It is a
**warning only**: the calls stand. Its thresholds are calibrated against the laboratory's own
reads, not against a dilution series of known mixtures; what counts as a mixture is therefore a
judgement the reader still has to make from the chromatogram.
[RESISTANCE.md §4](RESISTANCE.md#4-mixed-read-warnings) has the calibration.

**`trace`** — a one-base gap carries a grade only where the chromatogram supports it: the peak
spacing around it must fit a base the template lacks rather than one the basecaller missed, and the
calls around it must reach Phred 20 (`indel_trace.rs`). Otherwise the read is reported as a finding
without a verdict. Longer indels and reads without a trace are not checked at all.

**`cut-sites`** — a read that ends in front of a graded catalogue site of its own PCR product
leaves that site uncalled, and says so: `READ STOPPED SHORT` in the report, the sites named in the
CSV. The untrimmed basecalls are never consulted, so the honest answer is *not read*, not a guess.

**`no-species`** — the *M. tuberculosis* complex resistance assays name **no species at all**.
They are run on material already known to be the complex, from the LightCycler probe, the MPT64
antigen test or GenoType MTBC, none of which this app sees. Their reference hits are a
contamination check only: when no complex hit reaches 96 %, the read carries a
`NOT THE M. TUBERCULOSIS COMPLEX` warning and the calls still stand. If the organism was
misidentified upstream, nothing in this analysis will say so. The NTM 23S assay (MCLR) names no
species either: it is an extended resistance test on an isolate already identified. Its hits are
shown but checked against nothing, since its pool holds the NTM and no one organism is expected.
