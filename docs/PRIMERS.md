# Primers of the routine Sanger reads

The primers the routine mycobacterial Sanger reads are sequenced with: sequence, binding site on the
*M. tuberculosis* H37Rv 16S, the 16S amplicons, the handbook chapter that documents each one, how
often each appears in the lab-comparison reads, and how the app reads primer names.

The sequences are those of the lab's molecular handbook. They are recorded, with chapter and source
file, in the primer table [`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv) (columns `protocol`
and `source_file`), the single source the app and `tb-refs` read. The full table of all 115 primers and
59 pairs of the lab's Sanger assays is the frozen [`tb-refs/data/PRIMERS.md`](../tb-refs/data/PRIMERS.md);
this page covers the primers of the identification reads.

## Primers

Positions are on the H37Rv 16S rDNA,
[`res/sequences/rrs/rrs_h37rv.fasta`](../res/sequences/rrs/rrs_h37rv.fasta) (NC_000962.3:1471846–1473382,
1537 bp), the sequence printed in handbook chapter 32.43303. Every 16S primer matches it exactly, IUPAC codes
(`R` in Mbak14 and Bact-1525a) included; reverse primers bind the opposite strand. Primers of other targets
have no position ("–").

Reads are the `.ab1` files of the lab-comparison set (`D:\cosmic-myc\id-test\sequences`, 10,305 files,
2023–2026; [LAB_COMPARISON.md](LAB_COMPARISON.md)) that name the primer, as `primer_from_filename` reads it.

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
| 16-23S-ITS-1f / -2r | 16S-23S spacer (*M. fortuitum* group) | 0 | ACCTCCTTTCTAAGGAGCACC / GATGCTCGCAACCACTATCCA | – | 32.43606 |

Notes on the counts:

- Mbak14 is the standard sequencing primer of the 16S (handbook 32.43103 and 32.43110). The 190 label-only
  reads (`LC1`, `MTB A5`, …) name no primer; they are Mbak14 reads, as their sequences show (see
  [below](#label-only-16s-reads)).
- Thirteen 16S reads of 2023–2024 name `Mbak15` to `Mbak24` (`2023500323 LC4_Mbak16`,
  `2023500324 LC5_Mbak17`, … `2023500331 LC10_Mbak24`), primers that do not exist: the number runs with
  the sample, an auto-filled Mbak14. Four more name `Mbakt14`. All count as 16S, with the primer as
  written; they are not in the Mbak14 count.
- Five hsp65 reads name the primer only as `11` or `12` next to the gene (`2024500472 hsp65_11.ab1`).
- Mbak283f, IMM F and the ITS primers amplify; no read in this set is named after them.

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
| 32.43504 | rpoB sequencing |
| 32.43506 | 16S 3' end |
| 32.43606 | 16S-23S ITS (*M. fortuitum* group) |
| 32.46026 | ExoSAP clean-up and Microsynth ordering; no primer sequences |

## Use in this repository

**Sequences.** The primers above are rows of [`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv), and
their pairs are rows of [`tb-refs/data/amplicons.tsv`](../tb-refs/data/amplicons.tsv). `tb-refs` uses them
for the in-silico PCR that builds the GTDB amplicon references ([REFERENCES.md](REFERENCES.md#4-how-the-gtdb-references-are-built)).
The species pools use these amplicons:

- the 16S pool (`REF_AMPLICON_RRS`): `16S_IMMF_IMMR2`, `16S_Mbak283f_Mbak259r` and `16S_Mbak283f_Mbak264r`.
  All three hold the Mbak14 site, as noted above.
- the 16S 3' end pool: `16S_Bact1098s_Bact1525a`.
- the hsp65 pool: `hsp65_TB11_TB12w` and `hsp65_TB11_TB12`.
- the NTM rpoB pool: `rpoB_2573f_3337r`.

`ITS_1f_2r` is exported but is in no pool. The alignment PDFs draw the sequencing primer and the
amplicon's primers from the same table, exported as `res/sequences/references/tables/primers.tsv`
([REPORTS.md](REPORTS.md)).

**File names.** `parse_ab1_filename` ([FILENAME_PARSING.md](FILENAME_PARSING.md#step-4-gene)) gives the
gene, `primer_from_filename` the primer. A read gets no analysis when its name gives no gene.

| Name | Gene | Primer |
|---|---|---|
| `Mbak14`, `Mbak259r`, `Mbak264r`, `Mbak283f`, also joined to the tag (`LC2-Mbak259r`) | 16S (5' part) | known, with direction |
| Label only (`LC<n>`, `MTB`, `MTB A5`, no primer) | 16S (rule 11) | none |
| `TB-11`, `TB-12w`, `TB-12`, or a gene word (`hsp65`, `65kDa`) | hsp65 | known with the `TB` prefix; a bare `11`/`12` is taken as written |
| `Bact-1098s` / `Bact-1525a` | 16S 3' end | known |
| `rpoB-2573f` / `rpoB-3337r` | NTM rpoB ([rpoB regions](FILENAME_PARSING.md#rpob-regions)) | known |
| `IMMF`, `16S` alone, `16-23S-ITS-1f` / `-2r` | none | – |

## Checked against the lab-comparison reads (2026-12-21)

All 10,305 `.ab1` names of the lab-comparison set were run through `parse_ab1_filename`. 3,891 get a gene.
The 6,414 without one are mostly other assays (eubacterial `DPO-F` and `Bak11w`, `FungiQuant`,
*H. pylori*, `parC`, `MN23S…`, fungal `ITS1F`).

### Label-only 16S reads

190 reads carry only a label (`LC<n>`, `MTB`, a well such as `A5`, `rep`, `wdh`), e.g.
`2023333980_LC1_2023-03-01_15-06-44_B06.ab1` or `2023342045 LC5.ab1`. Their lab numbers are in the tbc
(333–342xxx) and tbe (500xxx) ranges ([lab numbers](FILENAME_PARSING.md#lab-number-structure-and-ranges)),
and they date from 2022 to November 2023; only 2 are later. Aligned to H37Rv (16S, hsp65 and rpoB, both
orientations):

- 182 align to the 16S, 167 of them at ≥ 90 % identity;
- 166 run forward from H37Rv 16S position 125–139, just after the Mbak14 site (86–105): Mbak14 reads;
- the other 10 are failed reads (5 bases, or unreadable).

Until 2026-12-21 these reads got no gene; rule 11 of [FILENAME_PARSING.md](FILENAME_PARSING.md#step-4-gene)
makes them 16S. Current names carry the primer (`… LC1_Mbak14.ab1`), so the label-only form is that of
2022–2023 files.

### Other findings

- `2023500040_LC2-Mbak259r_2023-02-09_14-28-00_C06.ab1` named its primer and still got no gene:
  `LC2-Mbak259r` is one token, so no token started with `mbak`. The read is 16S (reverse, 90 % to H37Rv
  11–541); rule 4 now looks inside tokens.
- `2024333798 16S.ab1` and `2024333998 16S.ab1` name the gene only as `16S`, which is no rule
  (`2024333998` is a failed read).
- No hsp65 read names its primer without a gene word or a `TB` prefix, and no read is named `IMMF`.
