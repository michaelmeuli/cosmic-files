# Sequencing constants

<!-- read against the code: 2026-12-29 -->

The thresholds, sequences, names and other fixed values used by `tb-sequencing/src/`, and what
changes when you edit them.

For the constants that change the susceptibility report, see
[SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md#7-adjusting-the-report-constants).
For how the module works, see [SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md). For the
reference databases, see [REFERENCES.md](REFERENCES.md); for the calls,
[RESISTANCE.md](RESISTANCE.md). All pages: [README.md](README.md).

Identity values are percentages (0–100) unless stated otherwise. Constants defined only in
tests are not listed. Values written inline in the code, without a name, are marked *(literal)*.

Every numeric row here is checked against the file its "Defined in" column links
(`tb-sequencing/src/docs_check.rs`; [README.md](README.md#how-these-pages-are-checked)). Two things
the rows have to keep to, both of which the check would otherwise read wrongly: where a row names
several files, **the values must be in the same order as the links** (as `CDS_LEN` is), and a cell
must hold no `|`, which would shift the columns after it.

## 1. Before you change a value

Cached results are not recomputed just because the code changed. Bump `ANALYSIS_VERSION`
([batch.rs](../tb-sequencing/src/batch.rs)) whenever an edit changes hits, species
or calls: quality or alignment thresholds, anchors, primers, reference files, species groups,
tie handling or verdict rules. A disk-cached record with another version is re-analysed. Add a
line for the new version to the history in the constant's doc comment. More checklists are in
[MAINTENANCE.md](MAINTENANCE.md).

The identity and span floors below — the values that decide whether a read names a species at all —
are not free to be set by judgement. ADR
[0002](adr/0002-withheld-identification-beats-a-wrong-one.md) records the rule they are chosen by (a
withheld call beats a wrong one, but a floor earns its cost only where it prevents wrong calls at the
height it sits) and what moving one has to be measured against. Read it before changing
`MIN_SEQ_ID_IDENTITY`, `MIN_SPECIES_IDENTITY_16S`, `MIN_RRS3END_SPECIES_IDENTITY`,
`MIN_SPECIES_SPAN*` or `MIN_H37RV_IDENTITY`. It deliberately does **not** govern
`RESISTANT_RANK_BELOW` and the confidence ranks, which are the WHO catalogue's statement rather than
ours.

## 2. Read trimming and alignment

| Name | Value | Defined in | Meaning |
|---|---|---|---|
| *(literal)* minimum quality | Phred 20 | [batch.rs](../tb-sequencing/src/batch.rs), [item/sequencing.rs](../src/item/sequencing.rs) | `min_q` passed to `trim_to_min_quality`: the bar, from which Mott's threshold error probability follows as 0.01. Written three times (`align_ab1` and `poor_read_reason` in `batch.rs`, and the preview): change them together. If no region passes, the analysis uses the untrimmed read. |
| `QUAL_TRIM_WINDOW` | 20 bases | `trim_to_min_quality_range` in [lib.rs](../tb-sequencing/src/lib.rs) | Mott trailing-sum window: the stretch a candidate boundary must pay for, scored as the bar's error probability less each base's own, so a base far below the bar costs far more than one just under it. 20 because that was the window of the alignment rule it replaced, which keeps the two comparable in the before/after measurement. Truncated at the read's ends, so a shorter read is judged on what it has. |
| `QUAL_TRIM_END_RUN` | 5 bases | `trim_to_min_quality_range` in [lib.rs](../tb-sequencing/src/lib.rs) | Bases at or above the bar that each boundary must sit on, so a tail of scattered bad basecalls cannot keep a boundary behind a lone good base. The read-only transcription of the end rule the removed alignment trim had. A read shorter than this is bounded by its outermost bases at the bar. |
| *(literal)* match / mismatch | +1 / −1 | `align_to_ref` in [lib.rs](../tb-sequencing/src/lib.rs) | Alignment score, case-insensitive. |
| *(literal)* gap open / extend | −5 / −1 | `align_to_ref` | Gap penalties of the semiglobal alignment. |

## 3. Identity thresholds and hit limits

| Name | Value | Defined in | Meaning |
|---|---|---|---|
| `MIN_SEQ_ID_IDENTITY` | 96 | [lib.rs](../tb-sequencing/src/lib.rs) | One threshold for two purposes that must agree. **Reporting:** a read is in the CSV and PDF reports and gets preview calls only if its best hit (NCBI or GTDB) reaches it. **Caching:** only hits reaching it are stored in any AB1 cache (`retain_cacheable`); lower hits are re-aligned on request and never cached. Species and calls of a record come from the unfiltered hits. Until version 33 these were two values (80 and 98). |
| `MIN_RRS3END_SPECIES_IDENTITY` | 99 | [lib.rs](../tb-sequencing/src/lib.rs) | Report species of a 16S 3′-end read whose sample has no 16S read: a *M. marinum* / *M. ulcerans* hit must be above it. |
| `RRL_SECONDARY_PEAK_RATIO` | 0.25 | [rrl.rs](../tb-sequencing/src/rrl.rs) | A second trace peak at rrl 2058/2059 of at least this fraction of the stronger signal gives a mixed-read warning. Set on few reads. |
| `MIXED_TRACE_PEAK_RATIO` | 0.25 | [mixed_trace.rs](../tb-sequencing/src/mixed_trace.rs) | A second trace peak of at least this fraction of the stronger signal counts for the mixed-trace warning (any gene, whole read). |
| `MIXED_TRACE_MIN_SITES` | 5 | [mixed_trace.rs](../tb-sequencing/src/mixed_trace.rs) | Positions with a second peak (or a mixed basecall) that flag a read as a mixed trace. Calibrated on 8,226 local reads: 3.9 % of the 16S reads of mean quality ≥ 40 reach it ([RESISTANCE.md](RESISTANCE.md#mixed-trace-whole-read-every-gene)). |
| `SKIP_START`, `SKIP_END` | 20, 50 | [mixed_trace.rs](../tb-sequencing/src/mixed_trace.rs) | Bases at the start and end of the Q20 window that the mixed-trace count leaves out. |
| `SPACING_WINDOW` | 10 | [indel_trace.rs](../tb-sequencing/src/indel_trace.rs) | Calls on each side of a single-base indel whose peak spacing gives the local base period. |
| `DELETION_MAX_SPACING` | 1.5 | [indel_trace.rs](../tb-sequencing/src/indel_trace.rs) | Local base periods between the calls flanking a single-base deletion from which the trace has room for a peak the basecaller missed, so the gap carries no grade, neither the frameshift class's nor its catalogue row's ([RESISTANCE.md](RESISTANCE.md#a-single-base-indel-must-be-supported-by-the-trace)). |
| `INSERTION_MIN_SPACING` | 0.5 | [indel_trace.rs](../tb-sequencing/src/indel_trace.rs) | Local base periods an inserted peak must stand from both neighbours to be a base of its own rather than a spike or a shoulder. |
| `MIN_FLANK_QUALITY` | 20 | [indel_trace.rs](../tb-sequencing/src/indel_trace.rs) | Phred floor for the calls around a single-base indel (in a run of one base, the whole run and the calls beside it; for an insertion, the inserted call and its neighbours); below it the spacing says nothing about the template. |
| `PEAK_SEARCH_SCANS` | 3 scans | [rrl.rs](../tb-sequencing/src/rrl.rs) | Scans on either side of a called peak searched for each channel's local maximum. |
| `MAX_HITS_PER_SOURCE` | 10 | [lib.rs](../tb-sequencing/src/lib.rs) | Top hits kept per reference source (NCBI, GTDB); `truncate_per_source` adds the hits the calls need. The preview lists at most this many. |
| `TIE_MISMATCHES` | 0.5 | [batch.rs](../tb-sequencing/src/batch.rs) | Hits within this many mismatches of the best hit (measured over the best hit's aligned reference span) are tied and named together, for every gene: two references with the same differences but spans one base apart are a tie, a hit with one difference more is not. Until version 85 only exact identity ties (`TIE_IDENTITY` = 0). |
| `MIN_SPECIES_IDENTITY_16S` | 99 | [batch.rs](../tb-sequencing/src/batch.rs) | A 5′-part 16S read whose best hit is below it (and at least `MIN_SEQ_ID_IDENTITY`) names the genus only: "Mycobacterium sp." for Mycobacteriaceae hits, "Genus sp." for others (`genus_call`). Since version 85. |
| `MIN_H37RV_IDENTITY` | 80 | [rpob.rs](../tb-sequencing/src/rpob.rs), [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs), [rrs_mtb.rs](../tb-sequencing/src/rrs_mtb.rs) | Minimum identity to the H37Rv reference for any Mtb call; one constant per module. NTM reads align at about 85–92 % and are still called, flagged by `species_validated`. Independent of `MIN_SEQ_ID_IDENTITY`. |
| `MIN_RPOB_REF_LEN` | 400 bp | [lib.rs](../tb-sequencing/src/lib.rs) | Minimum length of NTM-region rpoB references. A guard only: it drops nothing today, since the bulk NCBI query already bounds its records at 400 bp and every other feed is full length ([SHORT_REFERENCES.md](SHORT_REFERENCES.md#2-length-limits-on-the-ncbi-references) §2). Not applied to the Mtb regions, whose amplicons are shorter by design. |
| `MIN_PNCA_REF_LEN` | 500 bp | [lib.rs](../tb-sequencing/src/lib.rs) | Minimum length of pncA references. |
| `MIN_CDS_AMPLICON_REF_LEN` | 200 bp | [lib.rs](../tb-sequencing/src/lib.rs) | Minimum length of the GTDB amplicon references in the inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA pools (contamination check only); the shortest of their products is the 244 bp atpE amplicon. |

`MIN_SEQ_ID_IDENTITY`, `MIN_RRS3END_SPECIES_IDENTITY`, `MIN_SPECIES_IDENTITY_16S` and
`MIN_H37RV_IDENTITY` are floors in the sense of ADR
[0002](adr/0002-withheld-identification-beats-a-wrong-one.md): see it before moving one.

## 4. Primers and anchors

All matching is exact and case-insensitive: one mismatch in the read means no match.

### Primer trimming

If a primer is not found, that end of the read stays untrimmed. Both orientations are searched.

| Name | Sequence (5′→3′) | Defined in |
|---|---|---|
| `ERM41_FWD_START` | `gtgtccggccaacggtcgcg` | [lib.rs](../tb-sequencing/src/lib.rs) |
| `ERM41_FWD_END` | `tggtgatcaggcggcgctga` | [lib.rs](../tb-sequencing/src/lib.rs) |
| `PNCA_FWD_START` | `GCGTCGGTAGGCAAACTGCC` | [lib.rs](../tb-sequencing/src/lib.rs) |
| `PNCA_FWD_END` | `AGTTGGTTTGCAGCTCCTGA` | [lib.rs](../tb-sequencing/src/lib.rs) |
| `FWD_START` (hsp65) | `ATGGTGTGTCCATCGCCAAG`, `GAGGACCCGTACGAGAAGATCGGCGCTGA` | `trim_hsp65_primers` in [hsp65.rs](../tb-sequencing/src/hsp65.rs) |
| `FWD_END` (hsp65) | `GAGCTCACCGAGGGTATGCG`, `CGCTGTCCACCCTGGTCGTC` | `trim_hsp65_primers` |

`FWD_START` and `FWD_END` name the two boundaries of the amplicon **in forward orientation**.
`FWD_END` is not a "forward primer".

### Anchors for position calls

The called bases sit between a left (`_L`) and a right (`_R`) anchor. A call needs **both**
anchors, directly adjacent to the called bases. If the read as given yields no call, its reverse
complement is tried.

| Call | Left anchor | Called | Right anchor |
|---|---|---|---|
| erm(41) position 28 (`ERM41_ANCHOR_L` / `_R`) | `GCCAACGGTCGCGACGCCAG` | 1 base | `GGGGCTGGTATCCGCTCACT` |
| rrl 2058/2059 (`RRL_ANCHOR_L` / `_R`) | `CGTTACGCGCGGCAGGACGA` | 2 bases | `AGACCCCGGGACCTTCACTA` |
| rrs 1248 (`RRS3END_ANCHOR_L` / `_R`) | `ACATGCTACAATGGCCGGT` | 1 base | `CAAAGGGCTGCGATGCCGCG` |
| rrs 403 (`RRS403_ANCHOR_L` / `_R`) | `CTTTCACCATCGACGAAGGT` | 1 base | `CGGGTTTTCTCGGATTGACG` |

rrs 403 is the numbering of Soetaert et al. 2016 (J Med Microbiol 65:1307); it is H37Rv rrs nt 455. It is the only 16S
difference between *M. intracellulare* ATCC 13950 (C) and the *M. chimaera* type-strain genomes (T). The anchors are
conserved in the GTDB *M. avium* complex genomes; H37Rv differs in the right one.

All anchors are defined in [lib.rs](../tb-sequencing/src/lib.rs).

### Chromatogram display windows

Bases shown around the diagnostic position. These affect the view only, not the calls. The 16S windows (rrs 403,
rrs 1248) search the anchors with up to `ANCHOR_DISPLAY_MAX_MISMATCHES` (2) mismatches, mixed basecalls counting as
matches ([lib.rs](../tb-sequencing/src/lib.rs)).

| Position | `LEFT` | `RIGHT` | Function |
|---|---|---|---|
| erm(41) 28 | 9 | 11 | `find_erm41_display_window` ([erm41.rs](../tb-sequencing/src/erm41.rs)) |
| rrl 2058/2059 | 9 | 10 | `find_rrl_ntm_display_window` ([rrl.rs](../tb-sequencing/src/rrl.rs)) |
| rrs 1248 | 10 | 10 | `find_16s3end_display_window` ([rrs3end.rs](../tb-sequencing/src/rrs3end.rs)) |
| rrs 403 | 10 | 10 | `find_16s_403_display_window` ([rrs.rs](../tb-sequencing/src/rrs.rs)) |

## 5. Resistance calling

| Name | Value | Defined in | Meaning |
|---|---|---|---|
| `RRDR_CODONS` | 426–452 | [rpob.rs](../tb-sequencing/src/rpob.rs) | Rifampicin resistance-determining region, H37Rv numbering (WHO catalogue v2). |
| `RRDR_NT` | `(426 − 1) × 3 ..= 452 × 3 − 1` | [rpob.rs](../tb-sequencing/src/rpob.rs) | The same region as 0-based CDS indices (c.1276–c.1356). It repeats the codon numbers, so edit it together with `RRDR_CODONS`. |
| `RRDR_RULE_FALLBACK` | `"Assoc w R - Interim"` | [rpob.rs](../tb-sequencing/src/rpob.rs) | Confidence used when neither catalogue rule row can be read. |
| `UPSTREAM_FLANK` | 50 bp | [pnca.rs](../tb-sequencing/src/pnca.rs) | Promoter bases before the pncA start codon in the reference. **Must match** `upstream_flank` in [sequences.toml](../res/sequences/sequences.toml). |
| `UPSTREAM_FLANK` | 1,000 bp | [inha.rs](../tb-sequencing/src/inha.rs) | Promoter bases before the inhA start codon (the catalogue numbers the fabG1 promoter down to `c.-854`). **Must match** `upstream_flank` in [sequences.toml](../res/sequences/sequences.toml). |
| `UPSTREAM_FLANK` | 600 bp | [katg.rs](../tb-sequencing/src/katg.rs) | The same for katG (catalogue sites down to `c.-531`). |
| `UPSTREAM_FLANK` | 200 bp | [rv0678.rs](../tb-sequencing/src/rv0678.rs), [atpe.rs](../tb-sequencing/src/atpe.rs), [etha.rs](../tb-sequencing/src/etha.rs), [ddn.rs](../tb-sequencing/src/ddn.rs) | The same for Rv0678 (no catalogued promoter site; holds the F4 primer at `c.-64`), atpE (sites down to `c.-43`), ethA (`c.-50`) and ddn (`c.-32`). ethA and ddn also carry a downstream flank (150 bp and 300 bp), for the stretch their products reach past the stop codon; the catalogue numbers nothing there, so it is outside the called region. |
| `UPSTREAM_FLANK` | 0 bp | [embb.rs](../tb-sequencing/src/embb.rs) | embB has none: the catalogue lists no promoter site for it, and both its products lie inside the gene, so the reference is the CDS alone. |
| `UPSTREAM_FLANK` | 400 bp | [gyra.rs](../tb-sequencing/src/gyra.rs) | gyrA needs the widest flank: its product starts at `c.-308`, inside *gyrB*, so the flank has to hold the forward primer as well as the catalogue sites (down to `c.-34`). |
| `UPSTREAM_FLANK` | 300 bp | [tlya.rs](../tb-sequencing/src/tlya.rs) | tlyA has five products to hold: `tlyA_1fmod_1r` reaches back to `c.-237` and `tlyA_2fmod_2rmod` forward to `c.1008`, so the reference carries a 300 bp flank at each end. The upstream one also covers the catalogue sites, which reach `c.-234`. |
| `UPSTREAM_FLANK` | 300 bp | [rpsl.rs](../tb-sequencing/src/rpsl.rs) | rpsL is the only one of these genes whose flank is set by the catalogue rather than by the product: the catalogue lists promoter rows down to `c.-233`, while the S13/S16 product only starts at `c.-46`. Its reference also carries a 200 bp **downstream** flank, since the 504 bp product runs 83 bases past the 375 bp gene's stop codon. |
| `CDS_LEN` | 810 bp (inhA), 2,223 bp (katG), 498 bp (Rv0678), 246 bp (atpE), 1,470 bp (ethA), 456 bp (ddn), 3,297 bp (embB), 2,517 bp (gyrA), 375 bp (rpsL), 807 bp (tlyA), 561 bp (pncA) | [inha.rs](../tb-sequencing/src/inha.rs), [katg.rs](../tb-sequencing/src/katg.rs), [rv0678.rs](../tb-sequencing/src/rv0678.rs), [atpe.rs](../tb-sequencing/src/atpe.rs), [etha.rs](../tb-sequencing/src/etha.rs), [ddn.rs](../tb-sequencing/src/ddn.rs), [embb.rs](../tb-sequencing/src/embb.rs), [gyra.rs](../tb-sequencing/src/gyra.rs), [rpsl.rs](../tb-sequencing/src/rpsl.rs), [tlya.rs](../tb-sequencing/src/tlya.rs), [pnca.rs](../tb-sequencing/src/pnca.rs) | Coding length behind the flank, stop codon included; it bounds the called region. <!-- complete: CdsGene --> |
| `AA3` | 20 three-letter codes | [catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs) | Amino acid codes of the catalogue's `p.` notation, shared by pncA, inhA and katG. |
| `START_CODONS` | `ATG`, `GTG`, `TTG` | [catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs) | The codons that start a mycobacterial protein (61.6 %, 33.8 % and 4.5 % of the 3,906 RefSeq H37Rv coding sequences; katG and Rv0678 begin with `GTG`). Codon 1 is judged by its bases against these, so a change among them is no loss of function. |
| `MET1_UNKNOWN` | `p.Met1?` | [catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs) | The catalogue's own notation for a lost start codon, read as the `start_lost` class. Only this exact row; the `p.Ter…ext*?` stop-loss rows stay excluded. |
| `NOT_ASSOCIATED_RANK_FROM` | 3 | [catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs) | From this [confidence rank](#confidence-ranks) on the catalogue states that an allele is *not* resistance, rather than being unsure of it. Such a row beats a loss-of-function class. |

### Confidence ranks

`confidence_rank` ([tb_data.rs](../tb-sequencing/src/tb_data.rs)) turns a WHO catalogue label into a
number. Lower is stronger. The verdicts of the WHO-catalogue coding genes (pncA, inhA, katG, Rv0678,
atpE, ethA, ddn, embB, gyrA, rpsL, tlyA) and of rpoB treat **rank < 2** *(literal)* as resistance
(`catalogue_cds::RESISTANT_RANK_BELOW`).

| Rank | Label |
|---|---|
| 0 | `Assoc w R` |
| 1 | `Assoc w R - Interim` |
| 2 | `Uncertain significance` |
| 3 | `Not assoc w R - Interim` |
| 4 | `Not assoc w R` |
| 5 | any other text |

## 6. Embedded reference data

All are `include_str!` constants: the file is compiled into the binary, so a changed file needs a
rebuild. Paths are relative to `res/sequences/`.

| Constant | File(s) | Source |
|---|---|---|
| `REF_MYCO_RRS` | `myco_rrs.fasta` | NCBI, assembled by `tb-sequencing/build.rs` |
| `REF_MYCO_RPOB` | `myco_rpob.fasta` | NCBI, assembled by `tb-sequencing/build.rs` |
| `REF_MYCO_RRL` | `myco_rrl.fasta` | NCBI, assembled by `tb-sequencing/build.rs` |
| `REF_MYCO_HSP65` | `myco_hsp65.fasta` | NCBI, assembled by `tb-sequencing/build.rs` (type material) |
| `REF_NTMDB_RRS` | `ntmdb_rrs.fasta` | ntm-db, cut from the genomes by `tb-sequencing/build.rs`; the coordinate frame of the rrs and 16S 3′-end catalogue calls |
| `REF_NTMDB_RPOB` | `ntmdb_rpob.fasta` | ntm-db; species identification only |
| `REF_NTMDB_RRL` | `ntmdb_rrl.fasta` | ntm-db; the coordinate frame of the rrl catalogue calls |
| `REF_NTMDB_HSP65` | `ntmdb_hsp65.fasta` | ntm-db groEL2 (groEL1 left out by `is_hsp65_paralog2`); species identification only |
| `REF_ERM41_ABSCESSUS` | `erm41/erm41_abscessus_ATCC_19977.fasta` | single reference |
| `REF_ERM41_BOLLETII` | `erm41/erm41_bolletii_CIP_108541.fasta` | single reference |
| `REF_ERM41_MASSILENSE` | `erm41/erm41_massiliense_CCUG_48898.fasta` | single reference (the constant name is spelled with one "I") |
| `REF_PNCA` | `pnca/pnca_h37rv`, `pnca_bovis_AF2122_97`, `pnca_canettii_CIPT_140010059` (`.fasta`) | CDS + 50 bp promoter |
| `REF_RPOB_H37RV` | `rpob/rpob_h37rv.fasta` | H37Rv Rv0667 CDS (3519 bp), coordinate system for rifampicin calls |
| `REF_HSP65_H37RV` | `hsp65/hsp65_h37rv.fasta` | H37Rv groEL2, via `sequences.toml`; numbering of the hsp65 alignment PDFs only, not in the species pool (defined in [alignment_pdf/model.rs](../tb-sequencing/src/alignment_pdf/model.rs)) |
| `REF_AMPLICON_HSP65` | `references/hsp65_TB11_TB12`, `hsp65_TB11_TB12w` (`.fasta`) | GTDB (`tb-refs`) |
| `REF_AMPLICON_RPOB` | `references/rpoB_2573f_3337r.fasta` | GTDB |
| `REF_AMPLICON_RPOB_RRDR` | `references/rpoB_TR1_TR2b.fasta` | GTDB |
| `REF_AMPLICON_RPOB_5PRIME` | `references/rpoB_Tb176f_Tb176r.fasta` | GTDB |
| `REF_AMPLICON_RPOB_XPERT` | `references/rpoB_Xpert_F1_R`, `_F2_R`, `_F2_R2` (`.fasta`) | GTDB |
| `REF_AMPLICON_RRS` | `references/16S_IMMF_IMMR2`, `16S_Mbak283f_Mbak259r`, `16S_Mbak283f_Mbak264r` (`.fasta`) | GTDB |
| `REF_AMPLICON_RRS_MTB` | `references/rrs_289_261.fasta` | GTDB |
| `REF_RRS_H37RV` | `rrs/rrs_h37rv.fasta` | NCBI, via `sequences.toml` |
| `REF_AMPLICON_RRS3END` | `references/16S_Bact1098s_Bact1525a.fasta` | GTDB |
| `REF_AMPLICON_RRL` | `references/23S_MCLR19F_MCLR21R.fasta` | GTDB |
| `REF_AMPLICON_RRL_MTB` | `references/23S_SP1F_SP2Rmod.fasta` | GTDB |
| `REF_RRL_H37RV` | `rrl/rrl_h37rv.fasta` | NCBI, via `sequences.toml` |
| `REF_AMPLICON_PNCA` | `references/pncA_Ber.fasta` | GTDB; contamination check only |
| `REF_SPECIES_GROUPS` | `references/tables/species_groups.tsv` | species → complex label |

The `references/` folder is written by the `tb-refs` crate (`just refs export`); do not edit
or copy files there by hand. A file in that folder is used only if a `REF_*` constant embeds it.

The resistance catalogues (`res/sequences/ntm-db/db/<species>/variants.csv`,
`tbprofiler/mutations.csv`) and `res/tb_ecoli_mapping.csv` are embedded where they are parsed,
without a named constant.

## 7. Species names

| Name | Value | Defined in | Meaning |
|---|---|---|---|
| `DESC_ABSCESSUS` | `M. abscessus subsp. abscessus` | [lib.rs](../tb-sequencing/src/lib.rs) | Description of erm(41) hits. |
| `DESC_BOLLETII` | `M. abscessus subsp. bolletii` | [lib.rs](../tb-sequencing/src/lib.rs) | Same. |
| `DESC_MASSILIENSE` | `M. abscessus subsp. massiliense` | [lib.rs](../tb-sequencing/src/lib.rs) | Same. A top hit with exactly this description is reported susceptible. |
| `MYCOBACTERIUM_SYNONYMS` | `Mycobacteroides`, `Mycolicibacterium`, `Mycolicibacter`, `Mycolicibacillus` | [names.rs](../tb-refs/src/names.rs) | Genera read as *Mycobacterium* in the species-group lookup. Shared with the reference generator (`tb_refs::names`). |
| `UNGROUPED_16S_ACCESSIONS` | `GCF_003284975.1` | [batch.rs](../tb-sequencing/src/batch.rs) | References whose group-named species calls (16S, rrl) get no species group (GTDB *M. europaeum_A*, see [REFERENCES.md](REFERENCES.md#species-groups-16s-and-rrl)). |
| `M_INTRACELLULARE` | `Mycobacterium intracellulare` | [lib.rs](../tb-sequencing/src/lib.rs) | NCBI taxid 1767 (*M. intracellulare* and its subspecies, also as *chimaera*, *yongonense*; mapped like `M_AVIUM`): the 16S position-403 call (`m_intracellulare_call` in [batch.rs](../tb-sequencing/src/batch.rs)). |
| `M_AVIUM` | `Mycobacterium avium` | [lib.rs](../tb-sequencing/src/lib.rs) | NCBI taxid 1764 (*M. avium* and its subspecies, also under their former species names *hominissuis*, *paratuberculosis*, *silvaticum*, which `ncbi_species` maps by the `ncbi_name` column of `species_groups.tsv`): when every tied top hit is one of them, the species call is "Mycobacterium avium" (all genes but the 16S 3′ end; for rpoB only when several hits tie, see `mac_rpob_call` in [batch.rs](../tb-sequencing/src/batch.rs)). |
| `MIN_SPECIES_SPAN` | 100 | [batch.rs](../tb-sequencing/src/batch.rs) | Reference bases (`SeqIdHit::ref_span`) a hit's alignment must cover to count for a species call and the record's identity, for every gene but the 5′-part 16S; without such a hit the call reads `no_species_span` ("no alignment >= 100 bp"). |
| `MIN_SPECIES_SPAN_16S` | 400 | [batch.rs](../tb-sequencing/src/batch.rs) | The same for a 5′-part 16S read (`min_species_span`), whose routine assay (Mbak14, 32.43304) reads out well past it: a shorter read names no species ("no alignment >= 400 bp"). |
| `MIN_SPECIES_SPAN_16S_CULTURE` | 600 | [batch.rs](../tb-sequencing/src/batch.rs) | The same for a 16S culture read (`LC…`, `min_species_span_for`); direct-detection and untagged reads keep 400. |
| `NO_SPECIES_ASSAY` | `not used for identification` | [batch.rs](../tb-sequencing/src/batch.rs) | Species call of a read whose assay doesn't identify (`identifying_assay`): the *M. tuberculosis* complex rrs read (#289/#261, 32.43613, amikacin/capreomycin), whose 212 bp product the complex shares with other groups. |
| `MIN_SPECIES_SPAN_SHARE` | 0.80 | [batch.rs](../tb-sequencing/src/batch.rs) | Share of the longest reference span (among hits ≥ 96 %) a hit needs to count for a 16S, 16S 3′-end, rrs Mtb, rrl, rrl Mtb, pncA or erm(41) species call and identity (`covering_hits`). Not hsp65 and rpoB. |

The `DESC_*` strings are compared exactly, in the verdicts and in the preview code. Changing one
can silently change calls.

The `MIN_SPECIES_SPAN*` values are floors in the sense of ADR
[0002](adr/0002-withheld-identification-beats-a-wrong-one.md), which records what raising or lowering
one has to be measured against. `MIN_SPECIES_SPAN_16S` in particular is not one number: only culture
reads are special-cased today, while direct-detection reads fall through to 400 on a product that
aligns over 450–500 bases.

## 8. Caches and scanning

| Name | Value | Defined in | Meaning |
|---|---|---|---|
| `ANALYSIS_VERSION` | see the code | [batch.rs](../tb-sequencing/src/batch.rs) | Version of the analysis stored with cached records (see §1). |
| `MIN_REPORT_READ_LEN` | 100 | [batch.rs](../tb-sequencing/src/batch.rs) | Fewer bases after quality trimming make a read poor: no species, verdict or calls in the reports. |
| `MIN_REPORT_MEAN_QUALITY` | 20.0 | [batch.rs](../tb-sequencing/src/batch.rs) | A lower mean quality of the trimmed read makes it poor. |
| `SCHEMA_VERSION` | 2 | [disk_cache.rs](../tb-sequencing/src/disk_cache.rs) | SQLite table layout. A database with another `user_version` is recreated. |
| `FLUSH_EVERY_ROWS` | 20 | [disk_cache.rs](../tb-sequencing/src/disk_cache.rs) | Buffered scan rows that trigger a write. |
| `FLUSH_AFTER` | 5 s | [disk_cache.rs](../tb-sequencing/src/disk_cache.rs) | A row arriving this long after the last write attempt triggers a write. |
| *(literal)* busy timeout | 5 s | [disk_cache.rs](../tb-sequencing/src/disk_cache.rs) | How long SQLite waits for a lock. |
| `SYNCED_FOLDER_MARKERS` | `OneDrive`, `Dropbox`, `Google Drive`, `iCloud` | [disk_cache.rs](../tb-sequencing/src/disk_cache.rs) | A cache path containing one of these logs a warning. |
| `SCAN_CACHE_FILE_NAME` | `ab1_scan_cache.sqlite` | [batch.rs](../tb-sequencing/src/batch.rs) | Cache of the first scan directory. |
| `SCAN_CACHE_FILE_NAME_2` | `ab1_scan_cache_2.sqlite` | [batch.rs](../tb-sequencing/src/batch.rs) | Cache of the second scan directory. |
| `PREVIEW_CACHE_FILE_NAME` | `ab1_preview_cache.sqlite` | [batch.rs](../tb-sequencing/src/batch.rs) | Cache of files analysed for the preview. |
| *(literal)* scan threads | half the logical cores, 1–8 | `SCAN_POOL` in [batch.rs](../tb-sequencing/src/batch.rs) | Alignment worker pool shared by both scans. |
| `AB1_SCAN_STALL_TIMEOUT` | 12 h | [app.rs](../src/app.rs) | A scan running longer is presumed stalled; the next request starts a new one. |

## 9. Network and notification

| Name | Value | Defined in | Meaning |
|---|---|---|---|
| `HOST` | `shop.microsynth.com` | [microsynth.rs](../src/sequencing/microsynth.rs) | SFTP server. |
| `PORT` | 22 | [microsynth.rs](../src/sequencing/microsynth.rs) | SFTP port. |
| `MANIFEST_NAME` | `.microsynth_sync.json` | [microsynth.rs](../src/sequencing/microsynth.rs) | Records the archives already extracted. |
| `PENDING_NAME` | `.microsynth_pending.json` | [microsynth.rs](../src/sequencing/microsynth.rs) | Synced `.ab1` files not yet in a new-files report; survives a restart. |
| `POLL_INTERVAL` | 15 min | [microsynth.rs](../src/sequencing/microsynth.rs) | Interval of the Microsynth poll after the sync at launch. |
| `CONNECT_TIMEOUT` | 60 s | [microsynth.rs](../src/sequencing/microsynth.rs) | SSH connect and login. |
| `LIST_TIMEOUT` | 5 min | [microsynth.rs](../src/sequencing/microsynth.rs) | Listing the order folders. |
| `FETCH_TIMEOUT` | 10 min | [microsynth.rs](../src/sequencing/microsynth.rs) | Each archive download. |
| `KEYRING_SERVICE` | `cosmic-files-microsynth` | [microsynth.rs](../src/sequencing/microsynth.rs) | Keyring entry of the webshop password. |
| `KEYRING_SERVICE` | `cosmic-files-smtp` | [email_notify.rs](../src/sequencing/email_notify.rs) | Keyring entry of the SMTP password. |
| `PUSH_TIMEOUT` | 60 s | [ntfy_notify.rs](../src/sequencing/ntfy_notify.rs) | The ntfy push. |
| `SMTPS_PORT` | 465 | [email_notify.rs](../src/sequencing/email_notify.rs) | This port uses implicit TLS; every other port uses STARTTLS. |

A bare ntfy topic name is sent to the public server `https://ntfy.sh`
([ntfy_notify.rs](../src/sequencing/ntfy_notify.rs)); a full URL selects another server.

Renaming a keyring service orphans the stored password, which then has to be entered again.

### Related configuration defaults ([config.rs](../src/config.rs))

These are user settings (`TBConfig` in [config.rs](../src/config.rs)); the constants only set
their defaults.

| Name | Default | Meaning |
|---|---|---|
| `DEFAULT_REPORT_MAX_AGE_DAYS` | 60 | Default of `report_max_age_days` (`ab1_scan_path`) and `report_max_age_days_2` (`ab1_scan_path_2`), the age limits in days. |
| `DEFAULT_SMTP_PORT` | 587 | Default of `smtp_port`. |

A value of `0` means "no age limit" in the directory scan and the CSV, rare-mutation CSV and
PDF reports of that directory. `report_max_age_days` also limits the Microsynth download.

## 10. PDF layout

Millimetres unless stated. These affect appearance only, except the alignment-call thresholds.

### Susceptibility report ([lib.rs](../tb-sequencing/src/lib.rs))

| Name | Value |
|---|---|
| `PDF_PAGE_W` × `PDF_PAGE_H` | 297 × 210 (A4 landscape) |
| `PDF_MARGIN_L` / `_T` / `_B` | 10 / 8 / 12 |
| `PDF_ROW_H` | 5.5 |
| `PDF_LINE_H` | 3.5 (between the wrapped lines of one row) |
| `PDF_COL_X` | 0, 60, 75, 125, 175, 193 (offsets from the left margin) |
| `PDF_TABLE_W` | 277 |
| `pdf_col_headers()` | the six `report-col-*` texts, in the app language |
| `PDF_COL_CHARS` | 42, 10, 33, 33, 12, 60 (characters per line before a cell wraps) |

`PDF_COL_X`, `PDF_COL_CHARS` and the array `pdf_col_headers()` returns must have the same
number of entries.

### *M. kansasii* complex alignment ([kansasii_align_pdf.rs](../tb-sequencing/src/kansasii_align_pdf.rs))

| Name | Value | Meaning |
|---|---|---|
| `COMPLEX` | `M. kansasii complex` | Species-group label whose hsp65 reads get an alignment (best GTDB hit, or one tied with it, in the group). Must match the label in `species_groups.tsv`. |
| `SPECIES_ORDER` | kansasii, persicum, pseudokansasii, attenuatum, innocens, ostraviense, gastri | Display order; other species follow alphabetically. |
| `MIN_IDENTITY` | 0.98 | A **fraction**, unlike the other identity constants. A best hit below it is `divergent`. |
| `MIN_MARGIN` | 2 | A next-best species with fewer than this many additional differences makes the call `ambiguous`. |
| `BLOCK` | 80 | Alignment columns per block. |
| `PAGE_W` × `PAGE_H`, `MARGIN` ([canvas.rs](../tb-sequencing/src/alignment_pdf/canvas.rs)) | 297 × 210, 10 | Page size and margin, shared with the per-read alignment PDFs. |
| `FONT_PT` | 6.5 pt | Alignment font size. |
| `CHAR_W` | `FONT_PT × 0.6 × 0.352778` | Width of one Courier character. |
| `LINE_H` | 3.0 | Line height. |
| `LABEL_CHARS` | 36 | Width of the row-label column in characters. |

`MIN_IDENTITY` and `MIN_MARGIN` mirror `refalign.py::ReadResult` in sanger-microsynth.

## 11. Lazily parsed statics

`LazyLock` values built once, on first use, from the data above.

| Static | Content | Module |
|---|---|---|
| `SPECIES_GROUPS` | species → complex label | `mod.rs` |
| `HSP65_REFS`, `RRL_REFS`, `RRS_REFS` | reference pools (`RRS_REFS` exists separately in `rrs.rs` and `rrs3end.rs`) | gene modules |
| `RPOB_REFS_NTM`, `_RRDR`, `_5PRIME`, `_XPERT` | one rpoB pool per region | `rpob.rs` |
| `RPOB_H37RV`, `RPOB_RIF_SITES` | H37Rv CDS and rifampicin sites | `rpob.rs` |
| `ERM41_LOF_SNPS` | erm(41) loss-of-function variants | `erm41.rs` |
| `RRL_RESISTANCE_SNPS`, `RRS_RESISTANCE_SNPS` | ntm-db resistance variants | `rrl.rs`, `rrs.rs`, `rrs3end.rs` |
| `CATALOGUE` | catalogue maps (nucleotide, codon, indel, loss-of-function class) of one coding gene | `pnca.rs`, `inha.rs`, `katg.rs`, `rv0678.rs`, `atpe.rs`, `etha.rs`, `ddn.rs` |
| `TB_ECOLI_MAPPING` | TB → *E. coli* numbering | `tb_data.rs` |

`batch.rs` also holds run-time state in statics (`AB1_SEQ_CACHE`, `SIXTEEN_S_HITS_CACHE`,
`PREVIEW_DISK_CACHE`); these are caches rather than constants.
