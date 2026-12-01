# Reports and notifications

What the module writes after a scan, what each output contains and which records it includes.
For when the reports are written, see [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md#5-when-reports-are-generated).
For where they go, see [CONFIGURATION.md](CONFIGURATION.md).

## 1. Overview

| Output | Written | Content |
|---|---|---|
| `ab1_susceptibility_report.csv` | after every scan | all reportable records, one row per file |
| `rare_mutations.csv` | after every scan; deleted when empty | records with a rare or Mtb resistance mutation |
| `ab1_susceptibility_report.pdf` | after every scan | same records as the CSV, A4 landscape |
| ntfy push | after every scan, if `ntfy_topic` is set | the PDF |
| `ab1_new_files_report.pdf` | after a scan with new Microsynth files | only those files |
| `kansasii_complex_alignment.pdf` | same, if a new file is in the *M. kansasii* complex | alignment of the new reads to the complex |
| Email | same, if SMTP is configured | the two PDFs above |

The second scan directory writes the same main reports with a `_2` suffix
(`ab1_susceptibility_report_2.csv`, `rare_mutations_2.csv`, `ab1_susceptibility_report_2.pdf`)
and pushes its PDF to the same ntfy topic. It has no new-files report and no email.

## 2. Which records are included

The CSV, the rare-mutation CSV and the PDF include a record only if:

- the file name gives a known gene;
- its best identity over both sources (`best_identity`, NCBI or GTDB) is at least 96 %
  (`MIN_SEQ_ID_IDENTITY`), or the read is [poor](AB1_REPORT_CALLS.md#poor-reads) (the
  rare-mutation CSV never lists a poor read); and
- the file was created within `report_max_age_days` (`0` = no limit). Files of unknown creation
  time are kept.

Rows are sorted by `sample_id`, highest first. This is a string sort, so files without a lab
number are ordered by their name.

The new-files PDF and the email apply the gene and identity filters but **no age filter**.

A [poor read](AB1_REPORT_CALLS.md#poor-reads) has empty species, identity, verdict and call cells and a `POOR READ`
warning.

## 3. `ab1_susceptibility_report.csv`

One row per file. Column order is stable: later additions were appended at the end.

| Column | Content |
|---|---|
| `file_name`, `sample_id`, `gene` | from the file name; `gene` is the `Ab1Gene` label, e.g. `rpoB RRDR` |
| `overall_susceptible` | combined verdict ([RESISTANCE.md](RESISTANCE.md#3-the-combined-verdict)) |
| `species`, `identity_pct` | NCBI species call and the identity of its best hit |
| `erm41_position_28`, `erm41_lof_snp_calls`, `erm41_susceptible` | erm(41) calls and verdict |
| `rrl_position_2058_2059`, `rrl_snp_calls`, `rrl_susceptible` | rrl (NTM) calls and verdict |
| `rrs_snp_calls`, `rrs_susceptible` | 16S 5′ calls and verdict |
| `rrs3end_position_1248`, `rrs3end_snp_calls`, `rrs3end_susceptible` | 16S 3′-end calls and verdict |
| `pnca_snp_calls`, `pnca_susceptible` | pncA calls and verdict |
| `file_created` | creation time of the file |
| `rpob_snp_calls`, `rpob_susceptible`, `rpob_species_validated` | rifampicin calls, verdict, species check |
| `species_gtdb`, `identity_gtdb_pct` | GTDB species call and identity |
| `rrs_mtb_snp_calls`, `rrs_mtb_susceptible`, `rrs_mtb_species_validated` | Mtb rrs calls |
| `rrl_mtb_snp_calls`, `rrl_mtb_susceptible`, `rrl_mtb_species_validated` | Mtb rrl (linezolid) calls |
| `warning` | [mixed-read warnings](RESISTANCE.md#4-mixed-read-warnings) or the `POOR READ` note, empty without one |

A verdict cell reads `susceptible`, `resistant` or is empty (none).

The `*_snp_calls` cells leave out catalogue sites read as wild type (`report_tag`; pncA and rpoB
list only changes). An empty cell is not a susceptible verdict. The position columns
(`erm41_position_28`, `rrl_position_2058_2059`, `rrs3end_position_1248`) are always filled when
there is a position call. The preview pane still shows every site.

For 16S 3′-end reads, both species columns name *M. marinum*, *M. ulcerans* or
`not diagnostic (top: M. …)`; see
[RESISTANCE.md](RESISTANCE.md#rrs-and-the-16s-3-end-aminoglycosides).

## 4. `rare_mutations.csv`

Lists the records that need a second look:

- a resistance SNP outside the position call (`is_susceptible_rare == Some(false)`) for rrl, rrs
  or the 16S 3′ end. For rrl, that means 2058/2059 is wild type but a catalogue SNP is resistant;
- a resistant Mtb rrs or Mtb rrl call.

It has the leading columns of the main CSV plus `rrl_susceptible_rare` and
`rrs_susceptible_rare`, followed by `file_created`, `species_gtdb`, `identity_gtdb_pct`,
`rrs3end_snp_calls`, `rrs3end_susceptible_rare` and the Mtb rrs and rrl columns. When no
record qualifies, an existing file is deleted, so it never shows an earlier scan's mutations.
Its last column is `warning`, as in the main CSV. A warning alone does not list a record here.

## 5. `ab1_susceptibility_report.pdf`

A4 landscape table (`build_report_pdf` in [mod.rs](../src/sequencing/mod.rs)) with the columns
Filename, Gene, Species (NCBI), Species (GTDB), Susceptible and Calls. "Calls" is the
`Display` text of the record's `SusceptibilityCalls`, which leaves out wild-type calls, including
the `A2058/A2059 wildtype` position call. Long text wraps onto further lines within
its cell, so nothing is cut off. A row moves to the next page as a whole unless it is taller
than a page.

A row with a [mixed-read warning](RESISTANCE.md#4-mixed-read-warnings) shows `S (!)`, `R (!)` or
`(!)` under "Susceptible" and the warning text at the start of "Calls", both in red bold.

## 6. New Microsynth files

When a scan included files that the Microsynth sync had just downloaded, `App::report_new_files`
([app.rs](../src/app.rs)) builds two more PDFs and saves them next to the main PDF:

- **`ab1_new_files_report.pdf`** (`build_new_files_report_pdf`): the main table for those files
  only.
- **`kansasii_complex_alignment.pdf`** (`build_kansasii_alignment_pdf` in
  [kansasii_align_pdf.rs](../src/sequencing/kansasii_align_pdf.rs)): for each new read whose GTDB
  hits are in the *M. kansasii* complex, an alignment against the complex's species, with a call
  per read. A best hit below 98 % identity is marked `divergent`; a next-best species fewer than
  2 differences behind makes the call `ambiguous`. This is a port of `refalign.py::write_pdf`
  from sanger-microsynth. It is skipped when no new read is in the complex.

Both are emailed when SMTP is configured ([email_notify.rs](../src/sequencing/email_notify.rs),
feature `russh`). Without SMTP they are only saved. Each new file is reported once, by the first
scan after it was written that returned records.

## 7. ntfy push

When `ntfy_topic` is set, the main PDF of each scan directory is sent after every scan
([ntfy_notify.rs](../src/sequencing/ntfy_notify.rs)). A bare topic name goes to the public
server `https://ntfy.sh`, where anyone who knows the topic can read the report, so the app logs
a warning. Set the full URL of a private server to avoid that.

## 8. Why the reports are rewritten every time

They must reflect the current folder: files age out of the window, are deleted, or are
re-analysed after an `ANALYSIS_VERSION` change. Rewriting is cheap compared with alignment.
