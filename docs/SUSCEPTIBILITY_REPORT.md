# The AB1 susceptibility report: content, timing and adjustment

<!-- read against the code: 2026-12-29 -->

What `ab1_susceptibility_report*` shows, when it is written, and which settings and constants
change it.

- How to read each "Calls" entry, gene by gene: [AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md).
- Why a verdict comes out as it does: [RESISTANCE.md](RESISTANCE.md).
- The other outputs (rare mutations, new-files report, email, ntfy): [REPORTS.md](REPORTS.md).

## 1. The files

| File | Scan directory | Default location | Output setting |
|---|---|---|---|
| `ab1_susceptibility_report.csv` | `ab1_scan_path` | the scan directory | `ab1_out_dir_csv` |
| `ab1_susceptibility_report.pdf` | `ab1_scan_path` | next to the CSV | `ab1_out_dir_pdf` |
| `ab1_susceptibility_report_2.csv` | `ab1_scan_path_2` | the second scan directory | `ab1_out_dir_csv_2` |
| `ab1_susceptibility_report_2.pdf` | `ab1_scan_path_2` | next to the `_2` CSV | `ab1_out_dir_pdf_2` |

An output setting may name a folder or a file. It is taken as a file name if it ends in `.csv`
(CSV setting) or `.pdf` (PDF setting) and is not an existing folder; the report then has that
name instead of the one above. Missing folders are created.

The CSV and the PDF of one directory list the same records. The two directories are independent.

## 2. When they are written

A report is written at the end of every completed scan, whether or not anything changed. The old
file is overwritten.

| Trigger | `ab1_susceptibility_report` | `…_2` |
|---|---|---|
| App launch | yes (after a Microsynth sync, if sync is on) | yes |
| Microsynth poll, every 15 minutes | only if it downloaded files | only if the poll downloaded files |
| Saving the Microsynth password (a poll starts at once) | only if it downloaded files | only if the poll downloaded files |

- Nothing is written while the app is closed, or while the scan path of that directory is empty.
- Changing a setting does **not** start a scan. It takes effect with the next scan: at the next
  trigger above, or at the next launch.
- A failed scan leaves the old reports unchanged. So does a scan whose path was changed while it
  ran; the new path is then scanned at once.
- A scan with no listed record still writes both files (CSV header only, empty PDF table).
- The first scan after an `ANALYSIS_VERSION` change re-aligns every file and takes longer.

Timers, queuing and stalled scans: [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md).

## 3. Which files are listed

A row is one `.ab1` file found in the scan directory or its subfolders. It is listed if all of
these hold:

| Condition | Controlled by |
|---|---|
| The file name gives a known gene | rules in [FILENAME_PARSING.md](FILENAME_PARSING.md) |
| The file was created at most *N* days ago (`0` = no limit; unknown creation time passes) | `report_max_age_days` / `report_max_age_days_2` (default 60) |
| Best identity, NCBI or GTDB, is at least 96 %, **or** the read is poor | `MIN_SEQ_ID_IDENTITY` |

"Created" is the creation time of the file on disk, not the sequencing date. A copied file can
count as new. The age limit also stops older files from being scanned at all.

Rows are sorted by sample ID, highest first, as text.

A **poor read** has no basecalls, no region clearing Phred 20, fewer than 100 bp after
quality trimming, or a mean quality below 20 after trimming. It is listed so that a failed run
shows: species, verdict and calls are empty and a `POOR READ` note gives the reason.

## 4. What the PDF shows

A4 landscape. The title line gives the report date (UTC) and the number of records. The header
row repeats on every page.

| Column | Content |
|---|---|
| Filename | the `.ab1` file name |
| Gene | the target recognised from the file name, e.g. `rpoB RRDR` |
| Species (NCBI) | species call from the NCBI references; below it identity, differences and aligned length, e.g. `99.8 % (1/641)` |
| Species (GTDB) | the same from the GTDB amplicons |
| Susceptible | `S`, `R`, or empty (**no verdict**, which is not "susceptible") |
| Calls | what was found at the diagnostic positions; wild-type catalogue calls are left out, and a note may follow them (below) |

- Long text wraps within its cell; nothing is cut off.
- After the calls of a pncA read called **susceptible**, a note names the listed catalogue sites
  the verdict passed over — ones the read never reached whose alleles no grade could have made it
  resistant ([which sites a susceptible pncA verdict rests on](RESISTANCE.md#which-sites-a-susceptible-pnca-verdict-rests-on)),
  the CSV's `ungraded_cut_sites`. It is not a warning and the row is not marked `(!)`: the verdict
  was given, so there is nothing to repeat, only something to see. A read that reached every site
  it is judged on gets no note.
- A row with a warning is marked `(!)` under "Susceptible" and starts "Calls" with the warning
  text, both red bold. Warnings: poor read, a
  [mixed read](RESISTANCE.md#4-mixed-read-warnings), or a
  [mixed trace](RESISTANCE.md#mixed-trace-whole-read-every-gene).
- `(1/641)` means 1 difference over 641 aligned reference bases. Mismatches and every inserted or
  deleted base count as one difference each, and so does an ambiguity code opposite another base.
  Identity is matches per reference base, so with insertions (or IUPAC-aware alignment) it can be
  slightly higher than the count suggests. The line is missing for a poor read and generally
  for a best hit below 96 %, whose alignment is not stored.
- The PDF does not show the file date. The CSV does.

Species outside the family Mycobacteriaceae are reported by genus alone ("Corynebacterium sp.") for
every gene ([REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name)).

What each gene can report:

| Gene | Species columns | Possible verdicts |
|---|---|---|
| erm(41) | *M. abscessus* subspecies | `S`, `R`, empty |
| rrl (NTM) | species complex | `S`, `R`, empty |
| 16S, 5′ part | species complex | `R`, empty |
| 16S 3′ end | *M. marinum*, *M. ulcerans* or `not diagnostic (top: …)` | `R`, empty |
| rrs Mtb | `not used for identification` | `R`, empty |
| rrl Mtb | species complex | `R`, empty |
| pncA | best hit | `S`, `R`, empty |
| inhA | `not used for identification` | `R`, empty |
| katG | `not used for identification` | `R`, empty |
| Rv0678 | `not used for identification` | `R`, empty |
| atpE | `not used for identification` | `R`, empty |
| ethA | `not used for identification` | `R`, empty |
| ddn | `not used for identification` | `R`, empty |
| embB | `not used for identification` | `R`, empty |
| gyrA | `not used for identification` | `R`, empty |
| rpsL | `not used for identification` | `R`, empty |
| tlyA | `not used for identification` | `R`, empty |
| rpoB, Mtb regions | best hit (*M. abscessus* by subspecies) | `S`, `R`, empty |
| rpoB (NTM) | best hit (*M. abscessus* by subspecies) | always empty |
| hsp65 | best hit | always empty |

For every gene, a species column reads `no match >= 96%` if the best hit of that source is below
96 % identity. Hits whose alignment covers fewer than 100 reference bases don't count for the species
or its identity, fewer than 400 for a 5'-part 16S read; if no hit of the source covers that, the column reads
`no alignment >= 100 bp` (`>= 400 bp` for 16S). It is empty if the source has no references for the target.

The rrs Mtb columns (#289/#261, handbook 32.43613, amikacin/capreomycin) read `not used for identification`: the
212 bp product does not separate the *M. tuberculosis* complex from other groups, so the read is scored for
resistance only. The inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA columns (32.43609, 32.43610, 32.43620,
32.43618, 32.43607, NZM 1, 32.43603, 32.43611, 32.43615, 32.43621) read
the same, for the same reason, and like rrs Mtb and rrl Mtb they are never `S`: a wild-type read is no
susceptible verdict, since none of these assays reads everything its drug's resistance rests on
([RESISTANCE.md](RESISTANCE.md#inha-katg-rv0678-atpe-etha-ddn-embb-gyra-rpsl-and-tlya-the-other-catalogue-genes)).

## 5. What the CSV shows

One row per file. Column order is stable: later additions were appended at the end.

| Column | Content |
|---|---|
| `file_name`, `sample_id`, `gene` | from the file name |
| `overall_susceptible` | combined verdict: `susceptible`, `resistant` or empty |
| `species`, `identity_pct` | NCBI species call and the identity of its best hit |
| `erm41_position_28`, `erm41_lof_snp_calls`, `erm41_susceptible` | erm(41) |
| `rrl_position_2058_2059`, `rrl_snp_calls`, `rrl_susceptible` | rrl (NTM) |
| `rrs_snp_calls`, `rrs_susceptible` | 16S 5′ part |
| `rrs3end_position_1248`, `rrs3end_snp_calls`, `rrs3end_susceptible` | 16S 3′ end |
| `pnca_snp_calls`, `pnca_susceptible`, `pnca_species_validated` | pncA |
| `file_created` | creation time of the file |
| `rpob_snp_calls`, `rpob_susceptible`, `rpob_species_validated` | rifampicin calls, verdict, species check |
| `species_gtdb`, `identity_gtdb_pct` | GTDB species call and identity |
| `rrs_mtb_snp_calls`, `rrs_mtb_susceptible`, `rrs_mtb_species_validated` | Mtb rrs |
| `rrl_mtb_snp_calls`, `rrl_mtb_susceptible`, `rrl_mtb_species_validated` | Mtb rrl (linezolid) |
| `warning` | [mixed-read warnings](RESISTANCE.md#4-mixed-read-warnings), the `MIXED TRACE` or `READ STOPPED SHORT` warning, or the `POOR READ` note, else empty |
| `cut_sites` | the graded catalogue sites the read ended in front of, inside its own product ([read stopped short](RESISTANCE.md#read-stopped-short-of-a-catalogue-site-the-catalogue-genes)), else empty |
| `mixed_trace_sites` | positions with a second trace peak when there are 5 or more ([mixed trace](RESISTANCE.md#mixed-trace-whole-read-every-gene)), else empty |
| `differences`, `aligned_bp` | differences and aligned reference bases behind `identity_pct`, counted as in the PDF ([section 4](#4-what-the-pdf-shows)); empty where the PDF has no such line |
| `differences_gtdb`, `aligned_bp_gtdb` | the same for `identity_gtdb_pct` |
| `inha_snp_calls`, `inha_susceptible`, `inha_species_validated` | inhA (isoniazid, ethionamide) |
| `katg_snp_calls`, `katg_susceptible`, `katg_species_validated` | katG (isoniazid) |
| `rv0678_snp_calls`, `rv0678_susceptible`, `rv0678_species_validated` | Rv0678 / mmpR5 (bedaquiline, clofazimine) |
| `atpe_snp_calls`, `atpe_susceptible`, `atpe_species_validated` | atpE (bedaquiline) |
| `etha_snp_calls`, `etha_susceptible`, `etha_species_validated` | ethA (ethionamide) |
| `ddn_snp_calls`, `ddn_susceptible`, `ddn_species_validated` | ddn / Rv3547 (delamanid, pretomanid) |
| `embb_snp_calls`, `embb_susceptible`, `embb_species_validated` | embB (ethambutol) |
| `gyra_snp_calls`, `gyra_susceptible`, `gyra_species_validated` | gyrA (levofloxacin, moxifloxacin) |
| `rpsl_snp_calls`, `rpsl_susceptible`, `rpsl_species_validated` | rpsL (streptomycin) |
| `tlya_snp_calls`, `tlya_susceptible`, `tlya_species_validated` | tlyA (capreomycin) |
| `ungraded_cut_sites` | the listed catalogue sites a **susceptible** verdict passed over: ones the read never reached whose alleles no grade could have made it resistant ([which sites a susceptible pncA verdict rests on](RESISTANCE.md#which-sites-a-susceptible-pnca-verdict-rests-on)), else empty. pncA is the only gene that can fill it |

The `*_snp_calls` cells leave out catalogue sites read as wild type (pncA, inhA, katG, Rv0678, atpE,
ethA, ddn, embB, gyrA, rpsL, tlyA and rpoB list only changes). The three position columns are filled whenever there is a position call, wild type
included. The preview pane shows every site.

## 6. Adjusting the report: settings

No rebuild. Set them in the app's settings under **TB Profiler**; they apply from the next scan.

| Goal | Setting (label) | Field |
|---|---|---|
| Choose the folder that is reported | AB1 scan directory (2) | `ab1_scan_path`, `ab1_scan_path_2` |
| Include older or only newer files | Report max sample age (2) (days, 0 = no limit) | `report_max_age_days`, `report_max_age_days_2` |
| Move or rename the CSV | AB1 CSV output directory (2) | `ab1_out_dir_csv`, `ab1_out_dir_csv_2` |
| Move or rename the PDF | AB1 PDF report output directory (2) | `ab1_out_dir_pdf`, `ab1_out_dir_pdf_2` |
| Push the new files' results to a phone (text) after scans with new Microsynth files | ntfy topic | `ntfy_topic` |

`report_max_age_days` also limits which Microsynth orders are downloaded. All settings:
[CONFIGURATION.md](CONFIGURATION.md).

## 7. Adjusting the report: constants

These are in the source code, so each change needs a rebuild.

The **Bump** column says whether `ANALYSIS_VERSION`
([batch.rs](../tb-sequencing/src/batch.rs)) must also be raised. "yes" means the value is baked into
cached results: without the bump, unchanged files keep their old results. "no" means the value is
applied each time the report is written.

### Which rows appear

| Constant | Value | File | Effect | Bump |
|---|---|---|---|---|
| `MIN_SEQ_ID_IDENTITY` | 96 | [lib.rs](../tb-sequencing/src/lib.rs) | Identity needed to be listed and to name a species. Also limits the cached hits and the preview calls. The text `NO_SPECIES_MATCH` in [batch.rs](../tb-sequencing/src/batch.rs) repeats the value. | yes |
| `DEFAULT_REPORT_MAX_AGE_DAYS` | 60 | [config.rs](../src/config.rs) | Default age limit. A saved setting overrides it. | no |

### When a read counts as poor

| Constant | Value | File | Effect | Bump |
|---|---|---|---|---|
| `MIN_REPORT_READ_LEN` | 100 | [batch.rs](../tb-sequencing/src/batch.rs) | Minimum bases after quality trimming. The preview panes have their own `100` literals in [item/sequencing.rs](../src/item/sequencing.rs). | yes |
| `MIN_REPORT_MEAN_QUALITY` | 20.0 | [batch.rs](../tb-sequencing/src/batch.rs) | Minimum mean quality of the trimmed read. | yes |
| *(literal)* `20` | Phred 20 | `poor_read_reason` and `align_ab1` in [batch.rs](../tb-sequencing/src/batch.rs), [item/sequencing.rs](../src/item/sequencing.rs) | Quality a window must reach in trimming. Change all three together. | yes |
| `WINDOW` | 15 | `trim_to_min_quality` in [lib.rs](../tb-sequencing/src/lib.rs) | Trimming window. | yes |

### Species columns

| Constant | Value | File | Effect | Bump |
|---|---|---|---|---|
| `TIE_MISMATCHES` | 0.5 | [batch.rs](../tb-sequencing/src/batch.rs) | Hits within half a mismatch of the best one (over its aligned reference span) count as tied and are named together. | yes |
| `MIN_SPECIES_IDENTITY_16S` | 99 | [batch.rs](../tb-sequencing/src/batch.rs) | Identity a 5′-part 16S read needs to name a species or complex; between 96 % and this the read names the genus only ("Mycobacterium sp."). | yes |
| `MIN_SPECIES_SPAN` | 100 | [batch.rs](../tb-sequencing/src/batch.rs) | Reference bases a hit's alignment must cover to count for a species name (every gene but the 5′-part 16S). `no_species_span` repeats the value. | yes |
| `MIN_SPECIES_SPAN_16S` | 400 | [batch.rs](../tb-sequencing/src/batch.rs) | The same for a 5′-part 16S read (`min_species_span`). | yes |
| `NO_SPECIES_ASSAY` | `not used for identification` | [batch.rs](../tb-sequencing/src/batch.rs) | Species columns of a read whose assay doesn't identify (`identifying_assay`): rrs Mtb. | yes |
| `MIN_SPECIES_SPAN_SHARE` | 0.80 | [batch.rs](../tb-sequencing/src/batch.rs) | Reference span a hit needs to count for a 16S, 16S 3′-end, rrs Mtb, rrl, rrl Mtb, pncA or erm(41) species name. | yes |
| `UNGROUPED_16S_ACCESSIONS` | `GCF_003284975.1` | [batch.rs](../tb-sequencing/src/batch.rs) | References that give no complex name. | yes |
| `MIN_RRS3END_SPECIES_IDENTITY` | 99 | [lib.rs](../tb-sequencing/src/lib.rs) | Identity needed to name a 16S 3′-end read without a 16S read of the sample. Redone after every scan. | no |

Complex names come from `species_groups.tsv`, whose curated input is `tb-refs/data/species_groups.tsv` (see
[REFERENCES.md](REFERENCES.md)).

### Verdicts, calls and warnings

| Constant | Value | File | Effect | Bump |
|---|---|---|---|---|
| `ERM41_ANCHOR_*`, `RRL_ANCHOR_*`, `RRS3END_ANCHOR_*`, `RRS403_ANCHOR_*` | sequences | [lib.rs](../tb-sequencing/src/lib.rs) | Flanks of the position calls. 403 also decides the *M. intracellulare* subspecies in the 16S species columns. | yes |
| `RRDR_CODONS` and `RRDR_NT` | 426–452 | [rpob.rs](../tb-sequencing/src/rpob.rs) | Rifampicin region. Change together. | yes |
| `MIN_H37RV_IDENTITY` | 80 | [rpob.rs](../tb-sequencing/src/rpob.rs), [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs), [rrs_mtb.rs](../tb-sequencing/src/rrs_mtb.rs) | Minimum identity for any Mtb call. | yes |
| `SITES` | position lists | [rrs_mtb.rs](../tb-sequencing/src/rrs_mtb.rs), [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs) | Mtb sites that are always read. | yes |
| `PROTOCOL_PAIRS` | 2 double mutations | [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs) | Linezolid double mutations. | yes |
| `RRL_SECONDARY_PEAK_RATIO` | 0.25 | [rrl.rs](../tb-sequencing/src/rrl.rs) | Second-peak size that triggers the rrl mixed-read warning. | yes |
| `PEAK_SEARCH_SCANS` | 3 | [rrl.rs](../tb-sequencing/src/rrl.rs) | Search width for that second peak. | yes |
| `MIXED_TRACE_PEAK_RATIO`, `MIXED_TRACE_MIN_SITES`, `SKIP_START`, `SKIP_END` | 0.25, 5, 20, 50 | [mixed_trace.rs](../tb-sequencing/src/mixed_trace.rs) | Second-peak size, positions needed and read ends left out for the mixed-trace warning. | yes |

The verdict rules themselves are code (`is_susceptible_*` in the gene modules), and the order in
which genes fill "Susceptible" is in `susceptibility_from_hits`
([batch.rs](../tb-sequencing/src/batch.rs)). Resistance alleles come from the embedded catalogues.
Changing any of these needs a bump.

### PDF appearance

All in [lib.rs](../tb-sequencing/src/lib.rs); no bump.

| Constant or place | Value | Effect |
|---|---|---|
| `PDF_PAGE_W`, `PDF_PAGE_H` | 297, 210 mm | Page size |
| `PDF_MARGIN_L`, `_T`, `_B` | 10, 8, 12 mm | Margins |
| `PDF_ROW_H`, `PDF_LINE_H` | 5.5, 3.5 mm | Row spacing; line spacing within a wrapped row |
| `PDF_COL_X` | 0, 60, 75, 125, 175, 193 mm | Left edge of each column |
| `PDF_COL_CHARS` | 42, 10, 33, 33, 12, 60 | Characters before a cell wraps |
| `pdf_col_headers()` | six `report-col-*` texts | Column titles, in the app language |
| `PDF_TABLE_W` | 277 mm | Length of the separator lines |
| `PDF_FIRST_HIGHLIGHT_COL` | 4 | First column drawn red in a warned row |
| literals in `build_report_pdf_inner` | 10, 7.5, 7 pt | Font size of title, header, rows |
| literal in `pdf_write_row` | RGB 0.8, 0, 0 | Warning colour |
| literal in `build_report_pdf` | `AB1 Susceptibility Report` | Title |

`PDF_COL_X`, `PDF_COL_CHARS` and `PDF_COL_HEADERS` need the same number of entries. Widen a
column by moving the later `PDF_COL_X` values and raising its `PDF_COL_CHARS`.

### Content and timing without a constant

| Goal | Place | Bump |
|---|---|---|
| Show or hide entries in "Calls" | `report_tag` in each gene module; `Display for SusceptibilityCalls` in [lib.rs](../tb-sequencing/src/lib.rs) | no |
| Reword a warning | `warning` in each gene module; poor read: `warnings` and `poor_read_reason` in [batch.rs](../tb-sequencing/src/batch.rs) | only for the poor-read reason |
| Change CSV columns | `write_ab1_csv` in [batch.rs](../tb-sequencing/src/batch.rs); append at the end | no |
| Change the sort order | end of `scan_ab1_directory` in [batch.rs](../tb-sequencing/src/batch.rs) | no |
| Change the file names | `Ab1ScanComplete` and `Ab1ScanComplete2` in [app.rs](../src/app.rs) | no |
| Change the 15-minute poll | `POLL_INTERVAL` in [microsynth.rs](../src/sequencing/microsynth.rs) | no |

All constants of the module: [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md). Checklists for
a code change: [MAINTENANCE.md](MAINTENANCE.md).
