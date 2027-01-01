# Primers of the routine Sanger reads

_Read against the code: not yet._

The primers the lab's mycobacterial Sanger reads are sequenced with: what each assay is for
(identification or resistance testing), sequence, binding site on the *M. tuberculosis* H37Rv 16S, the
16S amplicons, the handbook chapter that documents each one, how often each appears in the
lab-comparison reads, and how the app reads primer names. The first section lists the primers this app
analyses, the second those it does not (yet) analyse.

The sequences are those of the lab's molecular handbook. They are recorded, with chapter and source
file, in the primer table [`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv) (columns `protocol`
and `source_file`), the single source the app and `tb-refs` read. The full table of all 115 primers and
59 pairs of the lab's Sanger assays is the frozen [`tb-refs/data/PRIMERS.md`](../tb-refs/data/PRIMERS.md).

## Identification or resistance testing

The handbook separates two kinds of Sanger assay, and the app treats them differently.

**Identification** (handbook 32.43500 *Sequenzierung und Identifizierung*, plus the 16S of 32.43304):
16S Mbak14 (32.43304, algorithms 32.43103 and 32.43110), 16S 3' end (32.43506), hsp65 (32.43505), NTM
rpoB (32.43504), and the 16S-23S ITS of the *M. fortuitum* group (32.43606). These reads name the
species: the app calls one per read and combines them per sample ([REPORTS.md](REPORTS.md) §6).

**Resistance testing** (32.43600 *Spezielle Untersuchungen*):

- *M. tuberculosis* complex: rpoB 81 bp core (32.43612), rpoB 5' region (32.43619), rrs (32.43613), 23S
  (32.43604), pncA (32.43616), inhA (32.43609), katG (32.43610), Rv0678 (32.43620), atpE (32.43618),
  ethA (32.43607), ddn (NZM 1), embB (32.43603), gyrA (32.43611), rpsL (32.43615), tlyA (32.43621),
  and the genes the app does not analyse (below). Research protocol NZM 21
  sequences the region of the Xpert MTB/RIF assay. The GeneXpert MTB/XDR (32.43624) is a cartridge test,
  not a Sanger read.
- NTM: 23S clarithromycin (MCLR, 32.43605) and erm(41) (32.43622).

The MTBC assays are run on request ("wenn vom Tb angefordert", 32.43111) once the culture or the extract
is known to be the complex. That is settled outside sequencing: the LightCycler MTB probe (32.43522,
32.43110), the MPT64 antigen test (ahb 32-54007; it misses *M. bovis* BCG and some *M. africanum*), the
GenoType MTBC (HAIN, 32.43502) for the species within the complex, and the algorithm of ahb 32-55001.
The app sees none of these results. A complex identified this way, whose reads are only resistance
reads, has no read the app could name the species from.

So the app **does not identify from the MTBC resistance assays** (`Ab1Gene::is_mtbc_resistance_assay`,
`batch::identifying_assay`): their species column says "not used for identification", and the sample
summary takes no taxon from them. Their amplicons lie in stretches the complex shares with other
mycobacteria (the 212 bp rrs product with the *M. kansasii* complex, for example), so they could not
separate the complex reliably anyway. Their hits serve only as a **contamination check**: if no hit of
the complex reaches 96 % among the best tied hits, the read gets the warning "NOT THE M. TUBERCULOSIS
COMPLEX" (`batch::NotMtbc`), shown in the preview, the PDF and CSV reports, and as a flag in the sample
summary. The resistance calls themselves stand.

Of the NTM resistance assays, erm(41) still identifies: it names the *M. abscessus* subspecies. The
MCLR 23S read (32.43605, also *Spezielle Untersuchungen*) does not: the assay is an extended
resistance test on an isolate already identified, so its read reads "not used for identification"
like the complex's assays and the sample summary takes no taxon from it. It has no contamination
check, since its pool holds the NTM and no one organism is expected; its hits are still shown.

## Primers used by this app

Each read whose file name gives a gene ([File names](#file-names)) is aligned and called. For the
identification and NTM assays the GTDB amplicons of the same primer pair are a second reference source
next to NCBI. The two are not a fallback for each other: the sample summary identifies from NCBI alone,
and a read whose NCBI and GTDB calls share no taxon is flagged, so the user sees the disagreement.

Positions are on the H37Rv 16S rDNA,
[`res/sequences/rrs/rrs_h37rv.fasta`](../res/sequences/rrs/rrs_h37rv.fasta) (NC_000962.3:1471846–1473382,
1537 bp), the sequence printed in handbook chapter 32.43303. Every 16S primer matches it exactly, IUPAC codes
(`R` in Mbak14 and Bact-1525a) included; reverse primers bind the opposite strand. Primers of other targets
have no position ("–").

Reads are the `.ab1` files of the lab-comparison set (`D:\cosmic-myc\id-test\sequences`, 10,305 files,
2023–2026) that name the primer, as `primer_from_filename` reads it.

### Identification

| Primer | Target | Reads | Sequence 5'→3' | H37Rv 16S position | Protocol |
|---|---|---:|---|---|---|
| TB-11 | hsp65, forward | 78 + 3 as `11` | ACCAACGATGGTGTGTCCAT | – | 32.43505 |
| TB-12w | hsp65, reverse (routine) | 24 | CTTGTCGAASCGCATACCCT | – | 32.43505 |
| TB-12 | hsp65, reverse (fallback) | 6 + 2 as `12` | CTTGTCGAACCGCATACCCT | – | 32.43505 |
| Mbak14 | 16S, sequencing primer | 2,431 named + 190 label only | GRGRTACTCGAGTGGCGAAC | 86–105, forward | 32.43304 |
| Mbak259r | 16S, reamplification and repeat sequencing | 23 | TTTCACGAACAACGCGACAA | 581–600, reverse | 32.43304 |
| Mbak264r | 16S, amplification | 4 | TGCACACAGGCCACAAGGGA | 1018–1037, reverse | 32.43522, 32.43304 |
| Mbak283f | 16S, amplification | 0 | GAGTTTGATCCTGGCTCAGGA | 12–32, forward | 32.43522, 32.43304 |
| IMM F | 16S, amplification (direct detection assay) | 0 | TTAACACATGCAAGTCGAACGGAA | 51–74, forward | 32.43325 |
| Bact-1098s / Bact-1525a | 16S 3' end | 37 / 9 | CGCAACGAGCGCAACCC / AAGGAGGTGATCCARCC | 1089–1105, forward / 1518–1534, reverse | 32.43506 |
| rpoB-2573f / rpoB-3337r | rpoB (NTM species ID) | 286 / 2 | GGCAAGGTCACCCCGAAGGG / AGCGGCTGCTGGGTGATCATC | – | 32.43504 |

Notes on the counts:

- Mbak14 is the standard sequencing primer of the 16S (handbook 32.43103 and 32.43110). The 190 label-only
  reads (`LC1`, `MTB A5`, …) name no primer; they are Mbak14 reads, as their sequences show (see
  [below](#label-only-16s-reads)).
- Thirteen 16S reads of 2023–2024 name `Mbak15` to `Mbak24` (`2023900047 LC4_Mbak16`,
  `2023900048 LC5_Mbak17`, … `2023900049 LC10_Mbak24`), primers that do not exist: the number runs with
  the sample, an auto-filled Mbak14. Four more name `Mbakt14`. All count as 16S, with the primer as
  written; they are not in the Mbak14 count.
- Five hsp65 reads name the primer only as `11` or `12` next to the gene (`2024900065 hsp65_11.ab1`).
- Mbak283f and IMM F amplify; no read in this set is named after them.

### NTM resistance testing (also identify)

| Primer | Target | Sequence 5'→3' | Protocol | App gene |
|---|---|---|---|---|
| MCLR 19 F / MCLR 21R | 23S (rrl), clarithromycin, *E. coli* 2058/2059 | GTAGCGAAATTCCTTGTCGG / TTCCCGCTTAGATGCTTTCAG | 32.43605 | rrl |
| erm41f2 / erm41r2 | erm(41), routine | GACCGGGGCCTTCTTCGTGAT / GACTTCCCCGCACCGATTCC | 32.43622 | erm41 |
| erm41f / erm41r | erm(41), alternative after consultation | TGGTATCCGCTCACTGATGA / GCGGTGGATGATGGAAAG | 32.43622 | erm41 |
| ermpromfor / ermpromrev | erm(41) promoter region | ACCGTGCAGATGGAGAAGTC / CCAGATCCACAACGAACTCC | NZM (erm41 promoter) | erm41 |

### MTBC resistance testing (no identification; contamination check)

| Primer | Target | Sequence 5'→3' | Protocol | App gene |
|---|---|---|---|---|
| TR1 / TR2b | rpoB 81 bp core region (RRDR), rifampicin | TACGGTCGGCGAGCTGATCC / TACGGCGTTTCGATGAACC | 32.43612 | rpoB RRDR |
| Tb176-f / Tb176-r | rpoB 5' region (V170F), rifampicin | CTTCTCCGGGTCGATGTCGTTG / CGCGCTTGTCGACGTCAAACTC | 32.43619 | rpoB 5' |
| rpoB-F1, rpoB-F2 / rpoB-R, rpoB-R2 | rpoB, region of the Xpert MTB/RIF assay, rifampicin | CGTGGAGGCGATCACACCGCAGAC, ATCAACATCCGGCCGGTGGTCGCC / AGCTCCAGCCCGGCACGCTCACGT, TCACGTGACAGACCGCCGGGC | NZM 21 (research) | rpoB Xpert |
| #289 / #261 | rrs 1401–1484, amikacin / capreomycin | AAGTCGGAGTCGCTAGTAATCG / AAAGGAGGTGATCCAGCCGC | 32.43613 | rrs Mtb |
| SP1 F / SP2 R mod | 23S (rrl), linezolid | CCTGCACGAATGGCGTAACG / CACCAGAGGTTCGTCCGTC | 32.43604 | rrl Mtb |
| pncA-Ber-fw / pncA-Ber-rv | pncA, pyrazinamide | CGCTGACCTGGGTGGAG / GCCGCCAACAGTTCATCC | 32.43616 | pncA |
| inhAprom-for / inhAprom-rev | fabG1 promoter (inhA c.-877..c.-427), isoniazid and ethionamide | ACAAACGTCACGAGCGTAACC / GTTGGCGTTGATGACCTTCTC | 32.43609 | inhA |
| inhA-for / inhA-rev | inhA gene (c.-84..c.960), isoniazid and ethionamide | GAGGATGCGAGCTATATCTCC / CGAAATGCAGGTAGTGCTCG | 32.43609 | inhA |
| katG_core_for / katG_core_rev | katG codons 291-523 (c.872..c.1568), isoniazid | CTCCGCTGGAGCAGATGGGC / TCTTCCAGGGTGCGAATGACCT | 32.43610 | katG |
| Rv0678-F4 / Rv0678-R1 | Rv0678 (mmpR5) c.-64..c.496, bedaquiline and clofazimine | TGAAGTTCACGCCGGTCTGG / AGTCGTCCTCTCCGGTTCGCT | 32.43620 | Rv0678 |
| Rv0678-F1, -F2 / Rv0678-R2 | the same gene, alternative primers (pairing not written in the protocol) | AGCGTCAACGACGGGGTCG, GCGCCGAGCCCGACATC / TCTCCGGTTCGCTGGCTGTATC | 32.43620 | Rv0678 |
| atpE Forward / atpE Reverse | atpE c.3..c.246 (the whole gene), bedaquiline | GGACCCCACTATCGCTGCCGGCG / TTACTTGACGGGTGTAGCGAA | 32.43618 | atpE |
| ethAf1_mod / ethAr1_mod | ethA c.-73..c.766, ethionamide | TGGCAGCTTACTACGTGTCG / ACTTCTGGCAGGCGCTGTA | 32.43607 | ethA |
| ethAf2_mod / ethAr2_mod | ethA c.690..c.1523 (the rest of the gene) | GGAGACCATGGCCTACACC / GGCATCATCGTCGTCTGACT | 32.43607 | ethA |
| Rv3547_F / Rv3547_R | ddn (Rv3547) c.-196..c.650 (the whole gene), delamanid and pretomanid | CGAGCGCACCGACCAGAGC / GCATGGCCCGCAGGTGGACAA | NZM 1 (research) | ddn |
| embB-1f_mod2 / embB-1r | embB c.477..c.1154 (whole codons 160-384), ethambutol | CAACTTCGTCGGGCTCAAG / CAGTAGGCGGGTTTGCTG | 32.43603 | embB |
| embB-2f / embB-2r | embB c.1074..c.1596 (whole codons 359-532) | GCTAGTGTGCTGGCTGCTG / GGTGGGCAGGATGAGGTAG | 32.43603 | embB |
| gyrA 174-f1 / gyrA 72-r2 | gyrA c.-308..c.787 (whole codons 1-262, the QRDR), levofloxacin and moxifloxacin | CGAGCGCGACGGTCTGCT / AATCCTCTTCTACCTCAACAACT | 32.43611 | gyrA |
| S13 / S16 | rpsL c.-46..c.458 (the whole 124-codon gene), streptomycin | GGCCGACAAACAGAACGT / GTTCACCAACTGGGTGAC | 32.43615 | rpsL |
| tlyAF3 / tlyAR3 | tlyA c.-81..c.900 (the whole 268-codon gene), capreomycin; the routine pair | AAGGCATCGCACGTCGTCTTTCC / TGTCGCCCAATACTTTTTCTACGC | 32.43621 | tlyA |
| Mtb_tlyA-1f / -1r | tlyA c.-97..c.488, the 5′ half; alternative pair | TCTCTGGCCGAACTCGAA / ACGGTAGCCAACGAGATGAA | 32.43621 | tlyA |
| Mtb_tlyA-1f-mod / -1r | tlyA c.-237..c.488, the same half with more promoter | CAACGCTGGTCGTTGATG / ACGGTAGCCAACGAGATGAA | 32.43621 | tlyA |
| Mtb_tlyA-2f / -2r | tlyA c.295..c.917, the 3′ half; alternative pair | GTACTGCTGGACCGTGGTG / GCGAAGCGCAATTTTATTGT | 32.43621 | tlyA |
| Mtb_tlyA-2f-mod / -2r-mod | tlyA c.196..c.1008, the same half, wider | GGAGCGCACAAACTAGTCG / CGTCAACCACCTCGATCTC | 32.43621 | tlyA |
| Mtb_tlyA-3f | tlyA, sequencing only (no pair of its own) | GTTCCACTGGTGAAGCCGCAGTT | 32.43621 | tlyA |

The Mtb rpoB regions have no NCBI references of their own, only the GTDB amplicons of these primer pairs
([SHORT_REFERENCES.md](SHORT_REFERENCES.md)); the calls are made against the H37Rv rpoB CDS, and the
amplicons serve the contamination check alone. inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA are called against their own H37Rv
references (`res/sequences/<gene>/<gene>_h37rv.fasta`: the CDS with the promoter flank the WHO
catalogue numbers, plus for rpsL and tlyA a downstream flank, since their products run past the stop codon), next to the GTDB amplicons of their primer pairs, which likewise only check for
contamination.

## Primers not (yet) used by this app

These are in the primer table, and `tb-refs` exports their amplicons to `res/sequences/references/`, but
no file name gives them a gene, so their reads are not analysed. Sequences:
[`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv).

| Assay | Primers | Purpose | Protocol |
|---|---|---|---|
| 16S-23S ITS (*M. fortuitum* group) | 16-23S-ITS-1f / -2r | identification | 32.43606 |
| ethR | F02, R07 | MTBC resistance: ethionamide | 32.43608 |
| thyA | thyAF1, thyAR1, thyAI1 | MTBC resistance: PAS | 32.43614 |
| rplC | rplC_5\`, rplC_3\` | MTBC resistance: linezolid | 32.43617 |
| eis and its promoter | eispromtbF/R, eistbF/R, eistbseq | MTBC resistance: kanamycin | NZM 2 (research) |
| gyrA QRDR (genus) | Pri8, Pri9, Pri10 | resistance: fluoroquinolones | NZM 3 (research) |
| panD | panD_F/_R | MTBC resistance: pyrazinamide | NZM 5 (research) |
| gidB | gidB 5, gidB 3 | MTBC resistance: streptomycin | NZM 14 (research) |
| gyrA *M. chimaera* | gyrA-Mchim fw/rev | NTM resistance: fluoroquinolones | NZM 15 (research) |
| gyrA *M. abscessus* | mabs-gyrA f1/r1 | NTM resistance: fluoroquinolones | NZM 16 (research) |
| erm(38/39/40) | CME-1Y, CME-2 | NTM resistance: macrolides (*M. fortuitum* group) | NZM 18 (research) |
| embB (alternative) | emb 151, emb 131 | resistance: ethambutol (marked not finished) | NZM 28 (research) |
| rpsA | rspA-1F … rspA-M5R | MTBC resistance: pyrazinamide | NZM 29 (research) |
| folC | folCF1/R1, folCF2/R2 | MTBC resistance: PAS | NZM 30 (research) |

Should one of the MTBC assays be wired in, it belongs with the other MTBC resistance assays: calls
against H37Rv and the WHO catalogue, no species, and its amplicons for the contamination check only.

## 16S amplicons

Lengths on H37Rv, from the positions above:

| Primer pair | Protocol | Product | Length |
|---|---|---|---|
| IMM F + IMM R2 | 32.43325 (direct detection, LC480) | 51–616 | 566 bp |
| Mbak283f + Mbak264r | 32.43304 protocol 3, 32.43522 | 12–1037 | 1026 bp |
| Mbak283f + Mbak259r | 32.43304 protocol 4 (reamplification) | 12–600 | 589 bp |

All three products contain the Mbak14 site (86–105), so each can be sequenced with Mbak14. IMM R2 overlaps
Mbak259r by 11 nt (590–600).

## Other oligos in the protocols

- IMM R2, reverse primer of the direct detection assay (32.43325): `CAGTTAAGCCGTGAGATTTCACGAACA`, position
  590–616, reverse. No read is named after it.
- Probes of both LC480 assays (32.43522 and 32.43325, identical sequences): MTBs
  `FAM-AAAGCGCTTTAGCGGTGTGG-BHQ1` (206–225, forward), Gui610 `LC610-CGACAAACCACCTACGAGCTCTTTACGC-BBQ`
  (559–586, reverse).
- Drawn on the H37Rv 16S position map (32.43303) without a written sequence in any protocol: Mbak TB-705,
  Mbak TB-F, Mbak GE-F, Mbak GE-640. The positions drawn for Mbak14, Mbak259, Mbak264r, Mbak283f, IMM F,
  IMM R2, MTBs and Gui610 agree with the written sequences.

## Which protocol says what

| Protocol | Content relevant to primers |
|---|---|
| 32.43505 | hsp65 (65 kDa) sequencing: TB-11, TB-12w, TB-12 |
| 32.43304 | Genus amplification: protocol 3 = Mbak283f + Mbak264r, protocol 4 (reamplification) = Mbak283f + Mbak259r, sequencing with Mbak14, possibly Mbak259r |
| 32.43325 | LC480 direct detection from clinical material: IMM F, IMM R2, probes MTBs and Gui610; positive genus products are sequenced according to 32.43103 |
| 32.43522 | LC480 culture differentiation: Mbak283f, Mbak264r, probes MTBs and Gui610 |
| 32.43303 | Position map of primers and probes on the H37Rv 16S rDNA |
| 32.43103, 32.43110 | Algorithms; name the primers only |
| 32.43111 | Mutation detection from MTB-positive extracts, on request |
| 32.43502 | GenoType MTBC (HAIN): differentiation within the complex, no Sanger read |
| 32.43504 | rpoB sequencing (NTM) |
| 32.43506 | 16S 3' end |
| 32.43600 | *Spezielle Untersuchungen*: the resistance assays above, and the ITS (32.43606) |
| 32.46026 | ExoSAP clean-up and Microsynth ordering; no primer sequences |

## Use in this repository

**Sequences.** The primers above are rows of [`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv), and
their pairs are rows of [`tb-refs/data/amplicons.tsv`](../tb-refs/data/amplicons.tsv). `tb-refs` uses them
for the in-silico PCR that builds the GTDB amplicon references ([REFERENCES.md](REFERENCES.md#4-how-the-gtdb-references-are-built)).
The pools use these amplicons:

- the 16S pool (`REF_AMPLICON_RRS`): `16S_IMMF_IMMR2`, `16S_Mbak283f_Mbak259r` and `16S_Mbak283f_Mbak264r`.
  All three hold the Mbak14 site, as noted above.
- the 16S 3' end pool: `16S_Bact1098s_Bact1525a`.
- the hsp65 pool: `hsp65_TB11_TB12w` and `hsp65_TB11_TB12`.
- the NTM rpoB pool: `rpoB_2573f_3337r`.
- the NTM 23S pool: `23S_MCLR19F_MCLR21R`.
- the MTBC resistance pools, for the contamination check only: `rpoB_TR1_TR2b`, `rpoB_Tb176f_Tb176r`,
  `rpoB_Xpert_F1_R`, `rpoB_Xpert_F2_R`, `rpoB_Xpert_F2_R2`, `rrs_289_261`, `23S_SP1F_SP2Rmod`,
  `pncA_Ber`, `inhAprom_for_rev`, `inhA_for_rev`, `katG_core`, `Rv0678_F4_R1`, `Rv0678_F1_R2`,
  `Rv0678_F2_R2`, `atpE_F_R`, `ethA_f1_r1`, `ethA_f2_r2`, `embB_1f_1r`, `embB_2f_2r`,
  `gyrA_174f1_72r2`, `rpsL_S13_S16`, `tlyA_F3_R3`, `tlyA_1f_1r`, `tlyA_1fmod_1r`, `tlyA_2f_2r`,
  `tlyA_2fmod_2rmod` and `ddn_Rv3547_F_R`.

`erm41_f2_r2` is only the alignment PDFs' coordinate reference; the other exported amplicons
(`ITS_1f_2r` and those of the assays in [Primers not (yet) used](#primers-not-yet-used-by-this-app)) are in
no pool. The alignment PDFs draw the sequencing primer and the amplicon's primers from the same table,
exported as `res/sequences/references/tables/primers.tsv` ([REPORTS.md](REPORTS.md)).

## File names

`parse_ab1_filename` ([FILENAME_PARSING.md](FILENAME_PARSING.md#step-4-gene)) gives the gene,
`primer_from_filename` the primer. A read gets no analysis when its name gives no gene.

| Name | Gene | Primer |
|---|---|---|
| `Mbak14`, `Mbak259r`, `Mbak264r`, `Mbak283f`, also joined to the tag (`LC2-Mbak259r`) | 16S (5' part) | known, with direction |
| Label only (`LC<n>`, `MTB`, `MTB A5`, no primer) | 16S (rule 15) | none |
| `TB-11`, `TB-12w`, `TB-12`, or a gene word (`hsp65`, `65kDa`) | hsp65 | known with the `TB` prefix; a bare `11`/`12` is taken as written |
| `Bact-1098s` / `Bact-1525a` | 16S 3' end | known |
| `rpoB-2573f` / `rpoB-3337r` | NTM rpoB ([rpoB regions](FILENAME_PARSING.md#rpob-regions)) | known |
| `TR1`, `Tb176-f` / `-r`, `rpoB-F1`/`-F2`/`-R`/`-R2` or `GeneXpert` | Mtb rpoB RRDR, 5', Xpert | known |
| `#289`, `rrs` with `289` / `261` | rrs Mtb | known |
| `SP1`, `SP2` | rrl Mtb | known |
| `MCLR 19F` / `21R`, `rrl`, `clr` | rrl (NTM) | known for MCLR |
| `erm41f2`, `erm41f`, `ermpromfor` / `-rev`, `erm` | erm(41) | known |
| `pncA-Ber-fw` / `-rv`, `pncA` | pncA | known |
| `inhAprom-for` / `-rev`, `inhA-for` / `-rev`, `inhA` | inhA | known |
| `katG_core_for` / `_rev`, `katG` | katG | known |
| `Rv0678`, `Rv0678-F4` / `-R1` / `-F1` / `-F2` / `-R2` | Rv0678 | known |
| `atpE`, `atpE Forward` / `Reverse`, `atpE F` / `R` | atpE | known |
| `ethA`, `ethAf1_mod` / `ethAr1_mod` / `-f2` / `-r2`, `ethA1` / `ethA2` (the amplicon, old names) | ethA | known |
| `Rv3547`, `Rv3547_F` / `_R`, `ddn` | ddn | known |
| `embB`, `embB-1f_mod2` / `embB-1r` / `-2f` / `-2r`, `embB-1` / `embB-2` (the amplicon) | embB | known |
| `gyrA` **with** `174-f1` or `72-r2` (the gene name alone is another organism's assay) | gyrA | known |
| `rpsL` (the primer names `S13`/`S16` alone are too short to dispatch) | rpsL | known |
| `tlyA`, also joined to the lab number (`2015900011tlyA`) | tlyA | known |
| `IMMF`, `16S` alone, `16-23S-ITS-1f` / `-2r`, the assays not used | none | – |

## Checked against the lab-comparison reads (2026-12-21)

All 10,305 `.ab1` names of the lab-comparison set were run through `parse_ab1_filename`. 3,891 get a gene,
4,019 since inhA (64 reads), katG (28), Rv0678 (22) and atpE (14) were wired in on 2026-12-24, and 4,075
since ethA (20) and ddn (36) followed on 2026-12-26, 4,086 since embB (11) followed on
2026-12-27, 4,088 since gyrA (2) followed the same day, 4,090 since rpsL (2) followed it, and 4,094
since tlyA (4) followed on 2026-12-27. The 6,211
without one are mostly other assays (eubacterial `DPO-F` and `Bak11w`, `FungiQuant`, *H. pylori*, `parC`, `MN23S…`, fungal
`ITS1F`).

### Label-only 16S reads

190 reads carry only a label (`LC<n>`, `MTB`, a well such as `A5`, `rep`, `wdh`), e.g.
`2023900029_LC1_2023-03-01_15-06-44_B06.ab1` or `2023900037 LC5.ab1` (lab numbers in the examples are
invented). Their real lab numbers are in the tbc
(333–342xxx) and tbe (500xxx) ranges ([lab numbers](FILENAME_PARSING.md#lab-number-structure-and-ranges)),
and they date from 2022 to November 2023; only 2 are later. Aligned to H37Rv (16S, hsp65 and rpoB, both
orientations):

- 182 align to the 16S, 167 of them at ≥ 90 % identity;
- 166 run forward from H37Rv 16S position 125–139, just after the Mbak14 site (86–105): Mbak14 reads;
- the other 10 are failed reads (5 bases, or unreadable).

Until 2026-12-21 these reads got no gene; rule 15 of [FILENAME_PARSING.md](FILENAME_PARSING.md#step-4-gene)
makes them 16S. Current names carry the primer (`… LC1_Mbak14.ab1`), so the label-only form is that of
2022–2023 files.

### Other findings

- `2023900042_LC2-Mbak259r_2023-02-09_14-28-00_C06.ab1` named its primer and still got no gene:
  `LC2-Mbak259r` is one token, so no token started with `mbak`. The read is 16S (reverse, 90 % to H37Rv
  11–541); rule 4 now looks inside tokens.
- `2024900058 16S.ab1` and `2024900059 16S.ab1` name the gene only as `16S`, which is no rule
  (`2024900059` is a failed read).
- No hsp65 read names its primer without a gene word or a `TB` prefix, and no read is named `IMMF`.
