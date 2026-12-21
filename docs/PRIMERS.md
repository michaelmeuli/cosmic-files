# Primers: what the *M. kansasii* Sanger reads used vs. what the lab protocols document

Reviewed copy of kansasii-docs
[`docs/PRIMERS.md`](https://github.com/michaelmeuli/kansasii-docs/blob/master/docs/PRIMERS.md)
(commit `6fb2c41`, 2026-11-16). Sections 1–4 are the original text. The last section,
[Use in this repository](#use-in-this-repository), replaces the original's "Use in the code",
which describes the kansasii-docs Python code.

**Review (2026-12-21).** The table was checked against this repo's data:

- Every primer and probe sequence below matches the lab's primer table,
  [`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv).
- Every H37Rv 16S position was found again on
  [`res/sequences/rrs/rrs_h37rv.fasta`](../res/sequences/rrs/rrs_h37rv.fasta)
  (NC_000962.3:1471846–1473382, 1537 bp). That includes the reverse primers on the opposite strand
  and the IUPAC codes in Mbak14 (`R`) and Bact-1525a (`R`).
- The amplicon lengths and the 11 nt overlap of IMM R2 and Mbak259r follow from those positions.

The read counts and the protocol contents could not be re-checked here: the 680 reads and the
protocols are kept with kansasii-docs, not in this repo.

This page covers the primers of the *M. kansasii* reads only. The table of all 115 primers and 59
pairs of the lab's Sanger assays is the frozen [`tb-refs/data/PRIMERS.md`](../tb-refs/data/PRIMERS.md).

---

Checked 2026-11-16 against the 13 files in `data/protocols/` (of kansasii-docs).

**Conclusion:** every primer used for the kansasii Sanger reads has its sequence written in a lab protocol.
Chapter 32.43304 gives the sequences of Mbak14 and Mbak259r, chapter 32.43325 those of IMM F and IMM R2.

## Primers used for the kansasii reads

Counts are the 680 `.ab1` files in `data/sanger/seq_kansasii`, assigned by the primer named in the file name.
Positions are on the *M. tuberculosis* H37Rv 16S rDNA (1537 bp) printed in 32.43303; every 16S primer matches
that sequence exactly. Primers of other targets have no position ("–").

| Primer | Target | Reads | Sequence 5'→3' | H37Rv 16S position | Protocol |
|---|---|---|---|---|---|
| TB-11 | hsp65, forward | 212 | ACCAACGATGGTGTGTCCAT | – | 32.43505 |
| TB-12w | hsp65, reverse (routine) | 99 | CTTGTCGAASCGCATACCCT | – | 32.43505 |
| TB-12 | hsp65, reverse (fallback) | 40 | CTTGTCGAACCGCATACCCT | – | 32.43505 |
| Mbak14 | 16S, sequencing primer | 75 named + 169 label only | GRGRTACTCGAGTGGCGAAC | 86–105, forward | 32.43304 |
| Mbak259r | 16S, reamplification and repeat sequencing | 10 | TTTCACGAACAACGCGACAA | 581–600, reverse | 32.43304 |
| Mbak264r | 16S, amplification | 4 | TGCACACAGGCCACAAGGGA | 1018–1037, reverse | 32.43522, 32.43304 |
| Mbak283f | 16S, amplification | 2 | GAGTTTGATCCTGGCTCAGGA | 12–32, forward | 32.43522, 32.43304 |
| rpoB-2573f / rpoB-3337r | rpoB | 5 | GGCAAGGTCACCCCGAAGGG / AGCGGCTGCTGGGTGATCATC | – | 32.43504 |
| Bact-1098s / Bact-1525a | 16S 3' end | 4 | CGCAACGAGCGCAACCC / AAGGAGGTGATCCARCC | 1089–1105, forward / 1518–1534, reverse | 32.43506 |
| 16-23S-ITS-1f / -2r | 16S-23S spacer | 2 | ACCTCCTTTCTAAGGAGCACC / GATGCTCGCAACCACTATCCA | – | 32.43606 |
| IMM F | 16S, amplification (direct detection assay) | 2 | TTAACACATGCAAGTCGAACGGAA | 51–74, forward | 32.43325 |

How the counts were made:

- Bare `11`, `12w` and `12` in hsp65 file names are counted as TB-11, TB-12w and TB-12 (103, 73 and 27 reads).
  The typo `tbii` (3 reads) is counted as TB-11.
- 169 16S reads carry only a label (`LC<n>`, `MTB`, `K`) and no primer name. They are assumed to be Mbak14,
  because 32.43103 and 32.43110 name it as the standard sequencing primer. The file names do not confirm this.
- Not in the table: 20 hsp65 reads that name both primers or none, 29 reads with only a `ct<n>` label, and 7
  reads whose names could not be assigned.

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
  590–616, reverse. No kansasii read is named after it.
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

**Sequences.** All primers above are rows of [`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv), and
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

**File names.** `parse_ab1_filename` ([FILENAME_PARSING.md](FILENAME_PARSING.md)) does not read file names the
way the counts above do. A read gets no analysis when its name gives no gene.

| Name in the counts above | In this repo |
|---|---|
| Bare `11`, `12w`, `12`, `tbii` | No primer. hsp65 only with a gene word (`hsp65`, `65kDa`) or a `tb11`/`tb12…` token. |
| 16S label only (`LC<n>`, `MTB`, no primer) | 16S, as Mbak14 reads (rule 11 of [FILENAME_PARSING.md](FILENAME_PARSING.md#step-4-gene)); before 2026-12-21 no gene. |
| `IMMF` | No gene, as in kansasii-docs. |
| `Mbak14`, `Mbak259r`, `Mbak264r`, `Mbak283f` | 16S (5' part), primer and direction known, also when joined to the tag (`LC2-Mbak259r`). |
| `Bact-1098s` / `Bact-1525a` | 16S 3' end. |
| `rpoB-2573f` / `rpoB-3337r` | NTM rpoB. |
| `16-23S-ITS-1f` / `-2r` | No gene; the ITS has no analysis. |

### Checked against the lab-comparison reads (2026-12-21)

All 10,305 `.ab1` names under `D:\cosmic-myc\id-test\sequences` (2023–2026 folders, the reads
`just lab-id-test` uses) were run through `parse_ab1_filename`. 3,700 get a gene. The 6,605 without
one are mostly other assays (eubacterial `DPO-F` and `Bak11w`, `FungiQuant`, *H. pylori*, `parC`,
`MN23S…`). Within those:

- **No bare `11`/`12w`/`12`/`tbii` hsp65 read and no `IMMF` read occurs.** All 116 hsp65 reads name
  `hsp65`, `65kDa` or `TB-1…`. The first two rows of the table above don't affect this data.
- **190 reads carry only a label** (`LC<n>`, `MTB`, a well such as `A5`, `rep`, `wdh`), e.g.
  `2023333980_LC1_2023-03-01_15-06-44_B06.ab1` or `2023342045 LC5.ab1`. Their lab numbers are in the
  tbc (333–342xxx) and tbe (500xxx) series, and the reads date from 2022 to November 2023. Only 2 are later.
  Aligned to H37Rv (16S, hsp65 and rpoB, both orientations):
  - 182 align to the 16S, 167 of them at ≥ 90 % identity;
  - 166 run forward from H37Rv 16S position 125–139, just after the Mbak14 site (86–105).
    These are Mbak14 reads, as kansasii-docs assumes;
  - the other 10 are failed reads (5 bases, or unreadable).

  These 16S reads got no analysis until the parser change of 2026-12-21 (rule 11 of
  [FILENAME_PARSING.md](FILENAME_PARSING.md#step-4-gene)), which makes them 16S.
- **One read named its primer and still got no gene:**
  `2023500040_LC2-Mbak259r_2023-02-09_14-28-00_C06.ab1`. `LC2-Mbak259r` is one token, so no token
  started with `mbak`. The read is 16S (reverse, 90 % to H37Rv 11–541); rule 4 now looks inside
  tokens.
- `2024333798 16S.ab1` and `2024333998 16S.ab1` name the gene only as `16S`, which is no rule
  (`2024333998` is a failed read).

Current names carry the primer (`… LC1_Mbak14.ab1`), so the label-only form is that of 2022–2023
files.
