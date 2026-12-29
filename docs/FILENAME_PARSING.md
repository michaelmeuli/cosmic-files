# AB1 file name parsing

<!-- read against the code: 2026-12-29 -->

An AB1 file's name decides which sample the read belongs to and which analysis it gets. Both
come from one function, `parse_ab1_filename` in
[`tb-sequencing/src/ab1_filename.rs`](../tb-sequencing/src/ab1_filename.rs). The batch scan, the disk
caches and the preview pane all use it, so they cannot disagree about a file's gene.

This document describes the parser, the types it produces and where they are used afterwards,
together with the naming conventions behind its rules: how lab numbers are built
([lab numbers](#lab-number-structure-and-ranges)) and which rpoB region a name stands for
([rpoB regions](#rpob-regions)). The conventions come from a survey of the lab's routine Sanger
archive (state 2026-11-19). Primer names are those of the lab's primer table
[`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv); [PRIMERS.md](PRIMERS.md) describes the
primers of the identification reads and how often each name occurs.

The lab numbers in the examples here and in the tests are invented: their counter starts at 900001,
above every range the lab uses. Never write a real one into this repository.

## Overview

```text
file name
   │  parse_ab1_filename
   ▼
(sample_id: String, gene: Option<Ab1Gene>)
   │
   ├─ batch::align_ab1 ──────► identify_sequence_* ──► Vec<SeqIdHit>
   │      └─ analyse_ab1_file ──► SampleSusceptibilityRecord
   │                                 ├─ SQLite disk cache
   │                                 ├─ CSV reports and PDF reports
   │                                 └─ new-files e-mail (alignment PDF)
   │
   └─ Item::ab1_gene / sibling_16s_hits ──► preview pane
```

The tuple itself is never stored. The preview re-parses the name each time it needs it, and the
scan copies the two values into a `SampleSusceptibilityRecord`.

## Parsing

A typical name is

```text
<lab number><sep><marker/primer part>[_<run date>_<time>_<well>].ab1
```

for example `2014900010_clr_mclr_21r_2014-08-04_12-04-17_H05.ab1` or
`2025900075 rpoB_rpoB-2573f.ab1`.

`parse_ab1_filename(name)` works in four steps:

1. Take the file stem (the name without its last extension).
2. `find_lab_number`: locate the lab number and the byte range it occupies.
3. `marker_part`: reduce the stem to the lowercase marker/primer text.
4. `gene_from_marker`: match keywords in that text.

It never fails. An unrecognized name gives `gene = None`, and a name without a lab number gives
the whole stem as `sample_id`.

### Step 2: lab number

The forms are tried in this order, each over the whole stem. A digit run counts only if it is
not part of a longer run of digits.

| Form in the name | Example | `sample_id` |
|---|---|---|
| 10 digits starting with `20` | `2014900010` | `2014900010` |
| `YYYY_NNNNNN` or `YYYY NNNNNN`, year starting with `20` | `2010_900008` | `2010900008` |
| `NNNNNN` before a run suffix from a run up to 2012 (`LAST_SIX_DIGIT_RUN_YEAR`); the year is the run date's | `900002-08rpob_2008-08-11_…`, `900003-65kDa_2008-08-22_…`, `900005k_2008-08-11_…` | `2008900002`, `2008900003`, `2008900005` |
| none of the above | `12345`, `900002-08_rpoB` | the whole stem |

Six-digit numbers in names without a run suffix are not unique across years, so they are not
treated as lab numbers. Names from later runs carry the 10-digit form, so a six-digit number
there is something else (`QCCH_2023_1_900105_…`, a QC strain) and is not one either. The same holds for malformed numbers such as the 9-digit `202390026`.

What follows the six digits is never read as a year: after a dash it is as often a gene
(`900003-65kDa`, `900104-64kda`, `900006-16S-1098s`) or a volume (`900001-10`) as two digits
that look like one. The year comes from the run date after `_`, and only the six digits are
blanked, so `-65kDa` and `-16S` stay in the marker part (`900003-65kDa_2008-…` is an hsp65
read).

#### Lab-number structure and ranges

```text
2014 900010 _clr_mclr_21r_2014-08-04_12-04-17_H05.ab1
^^^^ ^^^^^^  ^^^^^^^^^^^^ ^^^^^^^^^^^^^^^^^^^ ^^^
year counter marker/primer run date+time     well
     ^^^ workstation range (first 3 digits of the counter)
```

- The lab number (TNR) is the **year** (4 digits) and a **counter** (6 digits). The counter starts
  again every year and rises month by month; its first digits mark the workstation.
- Before 2011 most files carry a six-digit number without year (`900103k_2010-…`), which is why
  step 2 reads those only before a run suffix and takes the year from the run date.
- The separator between number and marker is `_` until about 2022 and a space later
  (`2025900072 LC1_Mbak14.ab1`).

Known from the lab: **500 = tbe** and **33x/34x = tbc**. The other ranges are read from the data:

| Counter range | Workstation | Years | Most frequent markers |
|---|---|---|---|
| 500001–500999 | **tbe** | 2011– | rpoB, pncA, erm41, LC1–LC8 |
| 333000–343999 | **tbc** | 2016– | MTB, LC1–LC4, rpoB, pncA, erm41 |
| 176000–185999 | probably tbc before 2016 | 2011–2015 | CT, LC, rpoB, erm41, inhA, katG |
| 186000–186xxx | separate small counter (resistance genes) | 2007– | ethA, pncA, embB, inhA, rrs, tlyA, atpE, rplC |
| 316000–316999, overflow 317xxx | unknown (markers K, P) | 2011– | K, P, recA, bak2 |
| 120xxx–131xxx | bacteriology | 2011– | eub (16S), sn0/sn5, ATL, panf, parC, gyrA |
| 670xxx | pncA series | 2014–2016 | pncA, inhA |
| 100xxx, 650xxx | rare | 2013– | JAR, H; V25/V100 |

- **tbe** has at most 999 numbers a year (2024 reached 500978).
- **tbc** is one counter from about 333000 to 343999, about 10,000 numbers a year of which about
  450 are sequenced. Until 2015 the same TB markers carry numbers 176xxx–185xxx that rise through
  the year in the same way; that range stops in 2016 when 333xxx starts.
- **186** stays at 186001–186210 all year, with its own resistance-gene panel; it is not the end of
  the 176–185 range.
- **317** is the overflow of 316 and appears only in 2012–2017, the years 316 passed 999.

The parser does not use the ranges: every 10-digit number is a lab number, whatever its range. They
explain the names, e.g. why the label-only 16S reads ([PRIMERS.md](PRIMERS.md#label-only-16s-reads))
all have tbc or tbe numbers.

### Step 3: marker part

`marker_part` prepares the text that the gene rules see:

- lowercases it (ASCII only, which keeps byte offsets valid);
- replaces the lab number with a space;
- cuts everything from the first `_YYYY-MM-DD` or ` YYYY-MM-DD` onwards (the run date, time and
  well);
- replaces `_peaktraced` with a space.

This keeps digits of the lab number or run date from triggering a rule. For example, the `81`
in `2026908109` is not read as the rpoB 81 bp marker.

### Step 4: gene

`gene_from_marker` uses two views of the marker text besides the text itself:

- **tokens**: split on `_`, space and `.`, with `- ( ) # ` '` removed from each token
  (`rpoB-2573f` → `rpob2573f`, `TB-12w` → `tb12w`);
- **compact**: all ASCII alphanumerics joined together.

The rules are checked in this order and the first match wins.

| # | Matches | Result |
|---|---|---|
| 1 | token `erm`, `erm41…`, `ermprom…`, or `erm` + `f`/`r` + at most two more characters | `Erm41` |
| 2 | compact contains `hsp65` or `65kda`, or a token starts with `tb11` / `tb12` | `Hsp65` |
| 3 | text contains `rpo`, `81bp`, `81 bp`, `tb176` (no digit after), or `tr` + optional space + digit | rpoB, see below |
| 4 | token contains `mbak` (also `LC2-Mbak259r` → `lc2mbak259r`) | `Rrs16S` |
| 5 | compact contains `1098s` or `1525a` | `Rrs3End` |
| 6 | `#289` / `#261`, or an `rrs…` token plus a standalone `289` / `261` | `RrsMtb` |
| 7 | any other `rrs…` token | `Rrs3End` |
| 8 | token starts with `sp1` / `sp2`, not followed by a further digit | `RrlMtb` |
| 9 | token starts with `rrl`, `mclr` or `mcrl`, or equals `clr` | `Rrl` |
| 10 | token starts with `pnca` | `PncA` |
| 11 | token starts with `inha` | `InhA` |
| 12 | token starts with `katg`, or the compact name contains `katg` | `KatG` |
| 13 | token starts with `rv0678`, or the compact name contains `rv0678` | `Rv0678` |
| 14 | token starts with `atpe` | `AtpE` |
| 15 | token `etha`, or one starting with `ethaf` / `ethar` or `etha` + a digit, or the compact name contains `ethaf` / `ethar` | `EthA` |
| 16 | token starts with `rv3547` or `ddn`, or the compact name contains `rv3547` | `Ddn` |
| 17 | label only: an `LC<n>` or `MTB<n>` tag (also `MTB-A5` → `mtba5`), and nothing else but wells (`a1`–`h12`), `rep<n>`, `wdh<n>`, `v<n>` and `tb` (`is_label_only`) | `Rrs16S` |
| – | nothing matched | `None` |

Rule 17 covers the 2022–2023 16S reads, whose names carry no primer
(`2023900029_LC1_2023-03-01_15-06-44_B06.ab1`, `2023900037 LC5.ab1`, `2023900038 MTB A5.ab1`).
In the lab-comparison reads every readable one of them aligns to the 16S, from just after the
Mbak14 site ([PRIMERS.md](PRIMERS.md#checked-against-the-lab-comparison-reads-2026-12-21)). A
label with any other word (`K_Bak11w`, `LC8_FungiQuant-F`) stays `None`.

Two points about the order:

- `RrlMtb` is checked before `Rrl` because Mtb 23S names often contain `rrl` too.
- A bare `0678` is not Rv0678: lab numbers hold such digits (`2023920678_eub`, `2024910678 LC2`),
  so only `rv0678` matches.
- `ethA` matches only the gene's own spellings, never a drug name: `ethR` is an assay of its own
  (32.43608, no analysis), and `Ethambutol` in a name must not become ethA. `ethA1` and `ethA2`
  number the two amplicons in the old underscore names (`2022900021_ethA1_WDH_f_…`).
- `embB` matches only the gene's own name: the research pair `emb 151` / `emb 131` (NZM 28) is no
  MTBC assay and gives no gene, and the drug name `Ethambutol` holds no `embb`. `embB-1` and
  `embB-2` number the two amplicons (`embB-1_embB-1f_mod2`).
- `gyrA` is the one gene the name alone never settles, because the laboratory sequences gyrA of
  other organisms far more often than the MTBC assay: of the 177 gyrA names in the lab-comparison
  set, only 2 are this assay. Most of the other 175 name their organism — *Helicobacter pylori*
  (`Hp1_gyrA_fw`, `HpgyrA-f`, `Hp Chinolon_Hp1_gyrA_fw`) or *Mycoplasma genitalium* (`MG-gyrA-F`,
  `Mg gyrA R`) — but a good many carry the bare gene name and nothing else (`gyrA_F`,
  `gyrA_gyrA-R`, `gyrA 10ul_gyrA-F`), which a rule on `gyrA` would align to H37Rv. So a read is
  the MTBC assay only when it also names one of the two primers of protocol 32.43611, `174-f1`
  or `72-r2`; `gyrA174f1` written as one token counts too. The NTM gyrA protocols (NZM 3, 15
  and 16: `Pri8`/`Pri9`/`Pri10`, `gyrA-Mchim`, `mabs-gyrA`) give no gene either.
- `rpsL` is the reverse case, and the only gene whose primers are deliberately ignored. Its
  primer names, `S13` and `S16`, are two letters and a number: too short and too generic to
  dispatch a read, and the laboratory writes other short `S<nn>` tokens in the same place
  (`S18_FungiQuant F`, a fungal 18S assay). The gene name, on the other hand, is unambiguous —
  of the 10,305 names in the lab-comparison set, the only two holding `rps` at all are this
  assay's pair, `rpsL_S13` and `rpsL_S16`. So a token starting with `rpsl` settles the read, and
  `S13`/`S16` alone settle nothing. The two primer names are still resolved for the alignment
  PDF’s heading, but only as a token of their own, the way `#289`/`#261` are.
- `tlyA` needs no primer either, and for the opposite reason to gyrA: the laboratory sequences no
  other organism’s tlyA, so the gene name alone settles the read. All four names of the
  lab-comparison set are this assay (`…tlyA_tlyAF3`, `… tlyA F_tlyA F3`), and two of them join the
  gene to the lab number with no separator, which the lab-number rule strips first. A token
  starting with `tlya` gives the gene; the ten primer names of protocol 32.43621 are resolved for
  the heading.
- A bare `INH` is not the inhA or katG gene: it is the drug tag of a resistance-testing culture
  (`2023900052 INH LC14_Mbak14`, `ab1_filename::mtbc_dst_drug`, see
  [REPORTS.md](REPORTS.md#7-sample-summary)). Only a token starting with `inha` or `katg` gives one of
  the two genes, so such a read keeps the gene its primer names.
- A bare `23S` matches nothing. In the routine archive it occurs only on non-mycobacterial
  reads (for example *H. pylori*).

### rpoB regions

The lab sequences several non-overlapping rpoB regions, and a read is aligned only against the
references of its region. The one distinction that matters most is **NTM species identification
(rpoB-2573f/3337r)** against **Mtb rifampicin resistance (RRDR, TR1/TR2b)**.

| Region | Purpose | Handbook | Primers | Product (H37Rv) | Tokens in the file name |
|---|---|---|---|---|---|
| **NTM: 2573f/3337r** | species ID of NTM | 32.43504 | rpoB-2573f / rpoB-3337r | 761 bp | `2573f` (also `2573_f`, `2573-f`, `2572f`, `2575f`, `573f`, `258f`), `3337r`, `337r`, `MycoR2`; `rpoBs`, `rpoB-S`, `rpoBS`, `rpo_BS`; often only `F`/`R` or nothing |
| **Mtb: RRDR 81 bp** | rifampicin resistance | 32.43612 | TR1 / TR2b | 411 bp | `TR1`, `TR2b` (also `TR2`, `TR12b`, `TR26`, `TR1F`, `TR2bR`), `81bp`, `81 bp`, `rpoB81`, `81core`, `mut`, `Mutation`, `rpoBc` |
| Mtb: Xpert region | sequencing of GeneXpert MTB/RIF results | NZM 21 | rpoB-F1, -F2 / rpoB-R, -R2 | 146–192 bp | `rpoB-F1`, `-F2`, `-R2`, `GeneXpert`; a bare `rpoB-R` next to F1/F2 of the same lab number |
| Mtb: 5′ region | rifampicin, outside the RRDR | 32.43619 | Tb176-f / Tb176-r | 365 bp | `Tb176_f`, `Tb176-r`, `TB176r` (no "rpoB" in the name) |
| NTM: *M. abscessus* | rpoB of *M. abscessus* | – | MAB F / R | ~360 bp read | `rpoB_MAB_F`, `_MAB_R` (2015 only) |
| NTM: *M. marinum* | rpoB of *M. marinum* | "10-rpoB für M. marinum" | RPO F / R | ~330 bp read | `M.marinum_RPO_F`, `_RPO_R` (2015 only) |
| other genus | not mycobacterial | – | rpoB-univ-FW, Strepto F/R, GrpoB1/2 | | `univ`, `Strep`, `Strepto`, `GrpoB` |

- The `S` in `rpoBs` / `rpoB-S` marks the NTM species-ID assay ("Spezies"); it never means the RRDR.
- "Mtb" names the assay, not the organism: TR1/TR2b is sometimes run on NTM
  (`M.avium_ATCC_TR1`, tbe numbers 500xxx).
- The **Xpert region** (protocol NZM 21, released 16.08.2018, outside the accredited handbook): the
  PCR product of a used Xpert MTB/RIF Ultra cartridge is drawn from its reaction chamber, purified
  and sequenced with rpoB-F2 and rpoB-R, which gives the exact RRDR mutation behind a shifted melting
  peak without a culture. It is the same RRDR as TR1/TR2b, shorter and from direct material. All 28
  files come from three lab numbers sequenced in August 2018; the assay has not been run since.
- The Mtb rules come before the NTM default because names carry both kinds of token: `rpoB_R_TR2b` and
  `rpoB 81 r_TR2b` are RRDR reads, not the NTM reverse read.
- **A name without a primer token is NTM species ID**: 334 of the 336 such reads with a sequence
  hold no Mtb RRDR, and they are about 730 bp long, as 2573f/3337r reads are.

The rules were checked against the reads. An Mtb RRDR read contains `CACAAGCGCCGACTGTC`,
`CTGTCGGCGCTGGGG` or `CCGCTGTCGGGGTTGAC` (codons ~516–531, either strand); NTM RRDRs differ. No
NTM-named read with a primer token holds one of these motifs (0 of 2,077), and 472 of the 541 RRDR
reads do (the rest are mostly tbe isolates, which are often NTM, repeats and weak reads). The motifs
only check the rules; the app never overrides a name by the sequence.

A name selected by rule 3 is decided by `rpob_region` and never falls through to later rules,
even when the result is `None`. Again, the first match wins.

| Order | Marker text | Result |
|---|---|---|
| 1 | `strep`, `univ` or `grpob` (other genus) | `None` |
| 2 | `mab` or `marinum` (amplicons without references) | `None` |
| 3 | `tb176` | `RpoB(Mtb5Prime)` |
| 4 | `genexpert`, or `rpob-?[fr]` + exactly one digit | `RpoB(MtbXpert)` |
| 5 | standalone `81`, `tr` + digit, `core`, `mut` or `rpobc` | `RpoB(MtbRrdr)` |
| 6 | anything else | `RpoB(Ntm)` |

Known limitations:

- A bare `rpoB-R` from the August 2018 GeneXpert runs is the Xpert reverse primer but is
  classified as NTM. Telling them apart would need the folder or the other reads of the lab number.
- `1_rpoB_s_MF` / `1_rpoB_s_MR2` (2009-12-17) contain the RRDR although the name says `rpoB_s`.
  No rule covers them.

## Types produced

### `Ab1Gene`

Defined in `ab1_filename.rs`. `label()` gives the string stored in records, caches and exports.

| Variant | `label()` | Analysis function |
|---|---|---|
| `Erm41` | `erm(41)` | `identify_sequence_erm41` |
| `Hsp65` | `hsp65` | `identify_sequence_hsp65` |
| `RpoB(Ntm)` | `rpoB` | `identify_sequence_rpob` |
| `RpoB(MtbRrdr)` | `rpoB RRDR` | `identify_sequence_rpob` |
| `RpoB(Mtb5Prime)` | `rpoB 5'` | `identify_sequence_rpob` |
| `RpoB(MtbXpert)` | `rpoB Xpert` | `identify_sequence_rpob` |
| `Rrs16S` | `16S` | `identify_sequence_16s` |
| `Rrs3End` | `16S 3'-End` | `identify_sequence_16s3end` |
| `RrsMtb` | `rrs Mtb` | `identify_sequence_rrs_mtb` |
| `Rrl` | `rrl` | `identify_sequence_rrl_ntm` |
| `RrlMtb` | `rrl Mtb` | `identify_sequence_rrl_mtb` |
| `PncA` | `pncA` | `identify_sequence_pnca` |
| `InhA` | `inhA` | `identify_sequence_inha` |
| `KatG` | `katG` | `identify_sequence_katg` |
| `Rv0678` | `Rv0678` | `identify_sequence_rv0678` |
| `AtpE` | `atpE` | `identify_sequence_atpe` |
| `EthA` | `ethA` | `identify_sequence_etha` |
| `Ddn` | `ddn` | `identify_sequence_ddn` |
| `EmbB` | `embB` | `identify_sequence_embb` |
| `GyrA` | `gyrA` | `identify_sequence_gyra` |
| `RpsL` | `rpsL` | `identify_sequence_rpsl` |
| `TlyA` | `tlyA` | `identify_sequence_tlya` |

### `RpoBRegion`

Defined in [`rpob.rs`](../tb-sequencing/src/rpob.rs) and re-exported by the parser module. It is
carried inside `Ab1Gene::RpoB` and used for:

- the reference pool the read is aligned against;
- `label()`, the gene string;
- `protocol()`, the heading of the preview pane;
- `is_mtb()`, which decides whether the preview shows the rifampicin calls.

### `SampleSusceptibilityRecord`

Defined in [`batch.rs`](../tb-sequencing/src/batch.rs), one per file. `analyse_ab1_file` builds it.
These fields come from, or depend on, the file name:

| Field | Source |
|---|---|
| `sample_id` | parser |
| `gene` | `Ab1Gene::label()` as `Option<String>`, not the enum |
| `file_name` | the name that was parsed |
| `species`, `species_gtdb` | naming rule chosen by gene (`species_call`) |
| `identity`, `identity_gtdb`, `seq_id_hits` | alignment against the gene's references |
| `susceptibility_calls`, `is_susceptible` | derived from those hits |

The remaining fields (`file_path`, `file_created`, `analysis_version`) do not depend on the
name.

## Later use

### Alignment

`batch::align_ab1` parses the name, reads the file, quality-trims the sequence (Q20) and calls
the analysis function for the gene. With `gene = None` there is no alignment and the hit list is
empty. The record is still created.

`species_call` then picks the species naming rule:

| Gene | Rule |
|---|---|
| `Rrs16S` | species-group (complex) label, tied hits merged |
| `Rrs3End` | named only for *M. marinum* / *M. ulcerans*, otherwise an empty string |
| `RpoB(_)` | description of the top hit |
| `RrsMtb`, `Rrl`, `RrlMtb` | the `Rrs16S` rule, over the hits that cover the read |
| all others, and `None` | description of the top hit |

`susceptibility_from_hits` does not receive the gene. It takes the first per-gene verdict that
exists in the hits.

### Caches

| Cache | Key | Role of the parsed values |
|---|---|---|
| `AB1_SEQ_CACHE` (memory) | canonical path | none |
| `SIXTEEN_S_HITS_CACHE` (memory) | `sample_id` | filled only by `Rrs16S` reads that have hits |
| SQLite scan and preview caches | canonical path | stores the whole record |

A disk-cached record is reused only if `cached_record_current` accepts it: its
`analysis_version` equals `ANALYSIS_VERSION`, and its `gene` equals the label the **current**
parser gives for its `file_name`. See [`CACHE.md`](CACHE.md) for the mtime and
size checks.

### Reports

`scan_ab1_directory` returns the records sorted by `sample_id`, highest first. This is a string
sort, so files without a lab number are ordered by their stem.

| Output | Function | Selection | Uses |
|---|---|---|---|
| Susceptibility CSV | `write_ab1_csv` | known gene, identity threshold, report age | `file_name`, `sample_id`, `gene` columns |
| Rare mutations CSV | `write_rare_mutations_csv` | as above, plus a flagged mutation | same |
| PDF report | `build_report_pdf` | same filter as the susceptibility CSV | Filename, Gene columns |
| New-files PDF | `build_new_files_report_pdf` | new files of the newest order; known gene and identity threshold or poor read | same |
| *M. kansasii* complex alignment PDF | `build_kansasii_alignment_pdf` | records with GTDB hits in the complex | `sample_id` labels the read |

For the new-files e-mail, `App::report_new_files` ([`app.rs`](../src/app.rs)) selects records
whose `file_name` matches a file that the Microsynth sync wrote for the newest order. The match
is on the name only, not the full path.

### Preview pane

The preview does not read the record's `gene` string. `Item::ab1_gene`
([`item/sequencing.rs`](../src/item/sequencing.rs)) parses the item's name again, but only for
local files with the `.ab1` extension (any case). The predicates `is_erm41`, `is_hsp65`,
`rpob_region`, `is_16s`, `is_16s3end`, `is_rrl_ntm`, `is_rrl_mtb`, `is_rrs_mtb`, `is_pnca` and `cds_gene` (inhA and katG)
are built on it, and `App::sequence_view` in `app.rs` uses them to choose the `preview_*`
function for the selected item on the Sequence analysis page.

All other items get no gene preview, whatever their name. This includes folders and remote
(SFTP) and trashed `.ab1` files.

### Linking reads of one sample

`sample_id` is what connects the reads of a sample. `Item::sibling_16s_hits` finds the 16S read
for the file being previewed:

1. the first AB1 file in the current listing that parses to `Rrs16S` with the same
   `sample_id` and has hits;
2. if the listing has no such file, `SIXTEEN_S_HITS_CACHE`, which also covers other
   directories.

Its result feeds the 16S species lines in other genes' previews and the combined calls
`is_chelonae`, `is_marinum` and `is_ulcerans`.

Consequences:

- A file without a lab number has its stem as `sample_id`, so it is not linked to reads with
  other names.
- If a sample has several 16S reads with hits, the cache keeps whichever was inserted last.
  A read that loses all its hits on re-analysis leaves the earlier entry in place until
  restart.

## Changing the parser

1. Edit the rules in `ab1_filename.rs`. Check the rule order, since an earlier rule hides a
   later one.
2. Add real file names to the tests in that file (`routine_corpus` holds names from the routine
   archive) and run `cargo test -p cosmic-files -- ab1_filename`.
3. Consider the disk caches. A changed **gene label** invalidates a cached record
   automatically. A change that only affects **`sample_id`** does not, so bump
   `ANALYSIS_VERSION` in `batch.rs`.
4. For a new gene, add the `Ab1Gene` variant and its `label()`, the arm in `align_ab1`, the
   `species_call` rule if needed, the `Item` predicate and the branch in `App::sequence_view`.

## FASTQ file names (TB Profiler)

FASTQ pairs are parsed separately and do not use the types above. The configured suffixes
`pair1_suffix` and `pair2_suffix` are stripped from each selected name, and what remains is the
sample name.

- `is_valid_fastq_selection` ([`menu.rs`](../src/menu.rs)) accepts a selection only if every
  name ends in one of the suffixes and every sample has both reads.
- `run_tbprofiler` ([`russh/client.rs`](../src/russh/client.rs)) builds the same map of sample
  name to read numbers, requires all files to be in one directory, and passes the sample names,
  comma-separated, to the cluster job.
