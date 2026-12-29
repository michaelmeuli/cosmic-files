# Reports and notifications

<!-- read against the code: 2026-12-29 -->

What the module writes after a scan. The main report, `ab1_susceptibility_report*`, has its own
page: [SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md). This page covers the other outputs.
For when they are written, see [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md#5-when-reports-are-generated).
For where they go, see [CONFIGURATION.md](CONFIGURATION.md).

## 1. Overview

| Output | Written | Content |
|---|---|---|
| [`ab1_susceptibility_report.csv` and `.pdf`](SUSCEPTIBILITY_REPORT.md) | after every scan | all reportable records, one row per file |
| `rare_mutations.csv` | after every scan; deleted when empty | records with a rare or Mtb resistance mutation |
| [`ab1_sample_summary.csv` and `.pdf`](#7-sample-summary) | after every scan | one identification per sample, with flags |
| `ab1_new_files_report.pdf` | after a scan with new Microsynth files | only those of the newest order |
| `kansasii_complex_alignment.pdf` | same, if a new hsp65 file is in the *M. kansasii* complex | alignment of the new hsp65 reads to the complex |
| [alignment PDFs](#4-alignment-pdfs) | after every scan of the AB1 scan directory, for reads within the max age that have none yet, if a folder is set; on request by right-click | one alignment and one comparison PDF per read |
| email | only after scans with new Microsynth files, if configured | `ab1_new_files_report.pdf` and `kansasii_complex_alignment.pdf` plus the main PDFs and sample summaries of both directories; not the alignment PDFs |
| ntfy push | same, if configured | the new-files report as one text message |

The main report's columns and the PDF's are listed in
[SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md) (§4 the PDF, §5 the CSV), down to the cells a
reader has to interpret: the warnings, `cut_sites` (graded sites a read stopped short of) and
`ungraded_cut_sites` (listed sites a susceptible pncA verdict passed over).

The second scan directory writes the main report and the rare-mutation list with a `_2` suffix
(`ab1_susceptibility_report_2.csv`, `ab1_susceptibility_report_2.pdf`, `rare_mutations_2.csv`).
Its PDF is sent along with the first one's. It has no new-files report.

## 2. `rare_mutations.csv`

Lists the records that need a second look:

- a resistance SNP outside the position call (`is_susceptible_rare == Some(false)`) for rrl, rrs
  or the 16S 3′ end. For rrl, that means 2058/2059 is wild type but a catalogue SNP is resistant;
- a resistant Mtb rrs or Mtb rrl call.

It lists only records with a known gene, at least 96 % identity (so never a poor read) and an age
within `report_max_age_days`. It has the leading columns of the main CSV plus `rrl_susceptible_rare` and
`rrs_susceptible_rare`, followed by `file_created`, `species_gtdb`, `identity_gtdb_pct`,
`rrs3end_snp_calls`, `rrs3end_susceptible_rare` and the Mtb rrs and rrl columns. When no
record qualifies, an existing file is deleted, so it never shows an earlier scan's mutations.
It ends with `warning`, as in the main CSV, followed by `rrs_mtb_species_validated` (appended
last so the other column positions stay stable). A warning alone does not list a record here.

## 3. New Microsynth files

When a scan included files that the Microsynth sync had just downloaded, `App::report_new_files`
([app.rs](../src/app.rs)) builds up to two more PDFs and saves them next to the main PDF.

Both PDFs and the email cover only the **newest order**: the order folder on the Microsynth
server that holds the most recently delivered of the new files (`microsynth::newest_order`),
with all of that order's new files. New files of older orders are left out and not reported
later; they are still in the main report.

- **`ab1_new_files_report.pdf`** (`build_new_files_report_pdf`): the main table for those files
  only, with the same gene and identity filters. It applies no age filter of its own, but the scan
  has already skipped files older than `report_max_age_days`.
- **`kansasii_complex_alignment.pdf`** (`build_kansasii_alignment_pdf` in
  [kansasii_align_pdf.rs](../tb-sequencing/src/kansasii_align_pdf.rs)): for each new hsp65 read whose best GTDB
  hit, or one tied with it, is in the *M. kansasii* complex, an alignment against the complex's species, with a call
  per read. A best hit below 98 % identity is marked `divergent`; a next-best species fewer than
  2 differences behind makes the call `ambiguous`. This is a port of `refalign.py::write_pdf`
  from sanger-microsynth. Reads of other genes are left out. It is skipped when no new
  hsp65 read is in the complex.

With **Open new-files report after Microsynth download** (`open_new_files_report`) on,
`ab1_new_files_report.pdf` is also opened in the default PDF viewer. Both are sent with the main
reports (section 5). Each new file is considered once, by the
first scan after it was written that returned records.

## 4. Alignment PDFs

Two PDFs per AB1 read, in the layout of the alignments the lab exported by hand
([alignment_pdf/](../tb-sequencing/src/alignment_pdf/mod.rs)):

- **`<file> alignment.pdf`**: header (sample, gene, primer, species, result), a map of the gene showing
  the stretch read and the relevant positions, then the alignment in blocks of 80: a ruler in
  gene coordinates, the gene annotation (genes as arrows, with the head in the block of the
  gene's 3′ end), the references, the read and its chromatogram. Each
  relevant position is flagged (red = resistant, orange = variant or undetermined, grey = wild
  type or not read) and listed in a table at the end. Under the gene map, one bold line says
  whether the whole read is identical to the row it is closest to (the reference for the
  resistance genes, then "wild type"; the closest species for the identification genes) or lists
  every difference: substitutions, mixed basecalls and indels, with `N`s counted apart. Below
  it, a table gives each annotated feature (e.g. pncA gene, rpoB RRDR) with the
  stretch read, the number of differences and unread bases, and a result. pncA PDFs end with
  a page of their own that lists, in a compact grid (site, read allele, wt / R / variant),
  every catalogue substitution site with an allele graded "Assoc w R" or "Assoc w R - Interim"
  (the grades the verdict calls resistant at, `pnca::RESISTANT_RANK_BELOW`; changes at sites
  graded only uncertain or not associated are in the site table), then the sites outside the
  stretch read. A note under its
  heading names the source: the WHO catalogue v2 as distributed in tbdb (Jody Phelan, author of
  TBProfiler, which the institute's immense pipeline uses), at the commit pinned in
  `tbprofiler/tbdb.toml` (`tb_data::tbdb_commit_short`).
- **`<file> alignment comparison.pdf`**: percent identity (lower left) and number of differences
  (upper right) between all rows.

Both headers name the sequencing primer, read from the file name (`primer_from_filename` in
[ab1_filename.rs](../tb-sequencing/src/ab1_filename.rs)): a known primer by its lab name and
direction, e.g. "TB-12w (reverse)", otherwise the text after the last `_` as written. A
direction the name doesn't give comes from the lab's primer table
(`res/sequences/references/tables/primers.tsv`, exported by `tb-refs` from `tb-refs/data/primers.tsv`).

The alignment PDF also shows where that primer binds. Its sequence from `primers.tsv` is
looked up on the coordinate reference, on either strand, allowing a fifth of its bases to
mismatch (IUPAC codes count as matches; `model::locate_primer`). The site is a teal arrow under
the read bar of the gene map and, when it lies within 150 bases of the read or inside the
amplicon, an arrow over its columns in the alignment, which is widened to include it (the read
row stays empty there), with the bound bases shaded on the reference. Arrows point to the
primer's 3' end: right for a primer binding as forward, left for one binding as reverse. The
heading gives the site (`Primer: TB-11 (forward), binds 145 to 164 (no mismatch)`) or says why
there is none: the primer isn't in `primers.tsv`, or it doesn't bind the reference shown.

Every gene's PDF also shows the whole PCR product the read comes from, both primers drawn the
same way (`model::locate_amplicon`, `Model::amplicon`), and the alignment window always spans
it, whether the read reaches the primers or not. The primer pairs come from the bundle's
`tables/amplicons.tsv` (`name`, `forward`, `reverse`, exported by `tb-refs` from
`tb-refs/data/amplicons.tsv`; drawing only, so not part of `REF_FINGERPRINT`); the
candidates of a gene are the amplicons its `REF_AMPLICON_*` references come from
(`model::amplicon_names`, plus erm41f/r and the erm(41) promoter pair). A candidate counts when
both primers bind the reference facing each other, at most 2,000 bases apart, and overlapping
the read; preferred is one with the sequencing primer, then one the read lies inside, then the
shortest (Xpert rpoB-F2 reads, whose products with rpoB-R and rpoB-R2 no primer tells apart,
get the shorter one the read fits). The heading names it after the primer
(`; amplicon hsp65_TB11_TB12w: 145 to 585 (441 bp)`). Every read is drawn as the analysis got it
(Q20-trimmed basecalls), not just the stretch its best hits aligned, so its ends next to the
primers show.

The H37Rv references (rpoB, hsp65 *groEL2*, rrs, rrl) hold all their genes' amplicons. Some
full-length ntm-db 16S references that NTM catalogue calls use are cut short (*M. abscessus*,
*M. avium*, *M. intracellulare*: no #261 / Bact-1525a site, *M. avium* also no Mbak283f); the
PDF pads such a reference with the overhang of the same species' GTDB amplicons, placed by
exact 25-base anchors (`model::with_amplicon_overhang`), numbering the gene from 1 and bases
before it from -1, with the catalogue sites shifted accordingly (`Coordinates::calls_offset`).

Where the coordinate reference stops at the gene and the primers bind outside it, pncA and
erm(41) PDFs use the whole amplicon as the reference: for pncA the H37Rv
pncA-Ber amplicon (from `pncA_Ber.fasta`, `pnca::PNCA_AMPLICON_H37RV`), for erm(41) the
*M. abscessus* ATCC 19977 erm41f2/erm41r2 amplicon (from `erm41_f2_r2.fasta`,
`erm41::ERM41_AMPLICON_ABSCESSUS`; it also holds erm41f and erm41r; gene numbered from 1,
bases before it from -1). Both draw the whole read, not the stretch the analysis cuts it to
for the calls (pncA c.-50..c.561, erm(41) the gene). inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA need no such amplicon reference: <!-- complete: CdsGene -->
their flanks already hold the primers. They likewise draw the whole read, and their called region is
the promoter flank and the CDS, every position the catalogue numbers; the downstream flank of the
inhA reference is outside it.
The bold verdict line judges only that called region ("Called region read (-50 to 561,
611 bp) identical to M. tuberculosis H37Rv: wild type."); a plain line under it gives what the
read shows outside it, not judged (`Model::called`, `Model::outside_note`), since the read ends
there are often noisy. The closest row the read is judged against is also picked over the
called region only, since the erm(41) *bolletii* and *massiliense* rows are the gene alone.
The comparison PDF still compares the rows over the read's stretch only.

| Gene | Folder | Numbering and rows | Flagged positions |
|---|---|---|---|
| erm(41) | resistance | *M. abscessus* ATCC 19977 erm41f2/erm41r2 amplicon (gene from 1, upstream from -1); *bolletii*, *massiliense* (gene only) | 28, loss-of-function sites |
| pncA | resistance | H37Rv pncA-Ber amplicon (primer to primer, c. numbering; pncA the only feature) | calls that differ from wild type |
| inhA | resistance | H37Rv `inha_h37rv` (CDS + 1,000 bp promoter + 200 bp downstream, c. numbering; inhA the only feature) | calls that differ from wild type |
| katG | resistance | H37Rv `katg_h37rv` (CDS + 600 bp promoter, c. numbering; katG the only feature) | calls that differ from wild type |
| Rv0678 | resistance | H37Rv `rv0678_h37rv` (CDS + 200 bp upstream, c. numbering; Rv0678 the only feature) | calls that differ from wild type |
| atpE | resistance | H37Rv `atpe_h37rv` (CDS + 200 bp upstream, c. numbering; atpE the only feature) | calls that differ from wild type |
| ethA | resistance | H37Rv `etha_h37rv` (CDS + 200 bp upstream + 150 bp downstream, c. numbering; ethA the only feature) | calls that differ from wild type |
| ddn | resistance | H37Rv `ddn_h37rv` (CDS + 200 bp upstream + 300 bp downstream, c. numbering; ddn the only feature) | calls that differ from wild type |
| embB | resistance | H37Rv `embb_h37rv` (CDS only, c. numbering; embB the only feature) | calls that differ from wild type |
| gyrA | resistance | H37Rv `gyra_h37rv` (c. numbering; gyrA the only feature) | calls that differ from wild type |
| rpsL | resistance | H37Rv `rpsl_h37rv` (c. numbering; rpsL the only feature) | calls that differ from wild type |
| tlyA | resistance | H37Rv `tlya_h37rv` (c. numbering; tlyA the only feature) | calls that differ from wild type |
| Mtb rpoB | resistance | H37Rv | variants, V170F, I491F; RRDR marked |
| Mtb rrs, Mtb 23S | resistance | H37Rv | protocol positions and variants |
| NTM 23S | resistance | full-length reference of the calls; best species | *E. coli* 2058/2059, catalogue positions |
| NTM rpoB | identification | H37Rv; best species | none; RRDR marked |
| 16S | identification | full-length reference of the calls (padded to the primers where cut short); best species | *E. coli* 1406/1408/1409 and catalogue positions; 403 for *M. intracellulare* |
| 16S 3′ end | identification | as 16S; *M. marinum*, *M. ulcerans* | 1248, aminoglycoside positions |
| hsp65 | identification | H37Rv *groEL2*; best species (all of the *M. kansasii* complex) | none |

When no full-length catalogue reference matches, 23S and 16S are numbered on H37Rv. In the
identification genes, shaded bases differ from the read; otherwise from the reference.

**When.** After every scan of the AB1 scan directory, for each read within the report's maximum
age (60 days by default) that has no PDFs in its folder yet, into the folders of the two
settings ([CONFIGURATION.md](CONFIGURATION.md)); a group whose folder setting is empty is not
exported. A read counts as done when `<file> alignment.pdf` or `<file> alignment comparison.pdf`,
with or without a number, is in the folder or in any of its year subfolders, hand-made ones
included. So an empty folder is filled with all reads of the window, and a deleted pair is made
again at the next scan. The second scan directory is not exported automatically. Or any time: right-click `.ab1` files, **Export alignment
PDF**; without a configured folder the PDFs are saved next to the file. The right-click export
uses the file's record from the scan or preview cache, like the preview; only a file in neither
is aligned first, which takes a few minutes for a 16S read (its record then goes to the preview
cache). Both ways draw the same hits as the reports (identity ≥ 96 %).

**Where.** A subfolder of the current year is added unless the configured folder already ends in
a year. Existing files are never overwritten: a second right-click export gets ` (2)`, and two
exports of the same read at once each get their own pair. The automatic export never makes a
numbered copy. Poor reads, reads without a hit of at least
96 % and files whose name names no gene are skipped. The PDFs are not attached to the email.

## 5. ntfy push and email

Only when there are new Microsynth files: once the scans following them have finished, the app
sends a report. A scan without new files, including the one at launch, sends nothing
([report_outbox.rs](../tb-sequencing/src/report_outbox.rs)). Email
([email_notify.rs](../src/sequencing/email_notify.rs), feature `russh`) carries the two PDFs of
section 3 together with `ab1_susceptibility_report.pdf`, `ab1_sample_summary.pdf` and their `_2` counterparts (if
the second directory is configured) in one message. ntfy
([ntfy_notify.rs](../src/sequencing/ntfy_notify.rs)) gets one plain-text message with the rows of
the new-files report, readable on a phone; no PDFs. Details:
[NOTIFICATIONS.md](NOTIFICATIONS.md). A bare ntfy topic name goes to the public server `https://ntfy.sh`, where anyone who knows the topic
can read the report, so the app logs a warning. Set the full URL of a private server to avoid
that.

## 6. Why the reports are rewritten every time

They must reflect the current folder: files age out of the window, are deleted, or are
re-analysed after an `ANALYSIS_VERSION` change. Rewriting is cheap compared with alignment.

## 7. Sample summary

`ab1_sample_summary.csv` and `ab1_sample_summary.pdf` (`_2` for the second scan directory)
combine all reads of a sample ID into one identification
([sample_summary.rs](../tb-sequencing/src/sample_summary.rs)), following the lab's algorithm for
positive cultures (Arbeitshandbuch Mykobakteriologie, `ahb_32-50103-15`). They are written next to
the main CSV and PDF and list the samples that have a row in the main report, each from all of
its reads.

**Which reads go together.** The file name tells where a read was amplified from
(`ab1_filename::ab1_origin`):

| Tag | Origin | Handbook |
|---|---|---|
| `LC1`, `TB LC2`, … | a culture | 32.43522 (LightCycler, cultures) |
| `MTB`, `MTB1`, `Mtb E12` (16S only) | direct detection from the clinical material | 32.43325 (LightCycler, direct) |
| none | the refining genes (rpoB, erm(41), hsp65, 16S 3′ end, Mtb genes), untagged 16S | |
| `rep`, `rep1`, `wdh` | a repeat of the same extract | |

The number after `LC` is not used, since it doesn't reliably tell cultures apart. All culture
reads, untagged reads and refining reads of a sample form one **culture unit**. The direct
detection reads form a second unit.

**Which reads count.** Each read's species call is its **NCBI** call alone. GTDB is no fallback:
a read without an NCBI call contributes nothing, and a read whose NCBI and GTDB calls share no
taxon gets a flag ("NCBI (…) and GTDB (…) share no taxon - check the alignments"), so the two
sources check each other. Reads of the *M. tuberculosis* complex resistance assays (Mtb rpoB
regions, rrs Mtb, rrl Mtb, pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA) contribute no taxon: the complex is identified outside <!-- complete: CdsGene -->
sequencing ([PRIMERS.md](PRIMERS.md#identification-or-resistance-testing)). A sample of only
such reads has no identification. Where such a read's hits are not the complex, it is flagged
as a possible contamination ("MTBC resistance assay, but best match …").

**How calls are combined.** Each read's species call is a set of candidate taxa: a group label stands for every species of the group, a tie for each tied species. Reads
are combined by intersecting these sets:

1. Reads of one gene (forward/reverse, repeats, several cultures) that share no taxon make the
   sample **discordant** ("mixed culture, several cultures or contamination?").
2. As in the algorithm, the refining gene names the species within the group 16S gives: rpoB for
   the *M. chelonae/abscessus* and *M. fortuitum* complexes, hsp65 for the *M. kansasii*
   complex, the 16S 3′ end for *M. marinum/ulcerans*. A 16S species call is therefore widened to
   its group when a refining read is there, and a note says what 16S alone named.
3. erm(41) names the *M. abscessus* subspecies by its alignment only (the *massiliense*
   deletion). Position 28 is a susceptibility call and is not used here. If erm(41) and rpoB
   disagree on the subspecies, the sample is reported as *M. abscessus*, flagged ("Diskrepanz
   zw. erm(41)- und rpoB-Resultat").
4. Genes that share no taxon (e.g. 16S MAC, rpoB *M. abscessus*) make the sample discordant.
5. The *M. tuberculosis* complex species are widened to the complex for every gene, the
   resistance genes included: the complex is differentiated by GenoType MTBC (gyrB, handbook
   32.43502), outside this app, and pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA are sequenced for resistance <!-- complete: CdsGene -->
   only (32.43616, 32.43609, 32.43610, 32.43620, 32.43618). An identified
   complex always lists "differentiation (GenoType MTBC)" as the next step.

**Cultures for MTBC resistance testing.** A drug token directly before the culture tag
(`2023900052 INH LC14_Mbak14`, `RMP LC15`; `ab1_filename::mtbc_dst_drug`, INH and RMP) marks an
MGIT culture grown for isoniazid or rifampicin susceptibility testing of the *M. tuberculosis*
complex, so the sample is the complex by how the culture was set up. Every read of such a sample
whose call shares no taxon with the complex, drug-tagged or not, is a **contamination**: it is
kept out of the combination above, so it cannot make the sample discordant, and gets a flag of its
own ("… in a culture for MTBC resistance testing (INH, RMP): contamination"). The sample is
identified as the *M. tuberculosis* complex, with status **contaminated** if there was such a read
and **identified** otherwise; the tag decides even when no read is left with a call. A drug
elsewhere in the name (`katG ab INH 0.1`) is not this tag (that read is a katG read), and a read of
one of the resistance genes alone does not make a sample the complex.

A discordant sample gets flags and no identification: the app never picks a winner. Direct
detection identifies the sample only when there is no culture read with a call. Otherwise it is
compared with the culture and flagged if it differs.

These identifications are checked against the laboratory's own results by `just lab-id-test`
([JUSTFILE.md](JUSTFILE.md)).

**Flags and next steps.** Besides discordance, the summary flags a non-mycobacterial culture
read next to mycobacterial ones (possible contaminant), every read with a
[mixed trace](RESISTANCE.md#mixed-trace-whole-read-every-gene) (second peaks across the read: a
mixed culture or contamination; the call still counts), every read that
[stopped short](RESISTANCE.md#read-stopped-short-of-a-catalogue-site-the-catalogue-genes) of a
graded catalogue site of its own product (its gene went unjudged; the sites are named, so the
read can be repeated) and an identification as *M. celatum*,
the Genus+ control strain of the culture LightCycler run. For an identification that lacks the
algorithm's refining read, it lists the next step: rpoB (and erm(41) for *M. abscessus*), hsp65 +
photochromogenicity, 16S 3′ end + photochromogenicity, or GenoType MTBC.

**Columns** (CSV): `sample_id`, `status` (`identified`, `discordant`, `contaminated`, `no call`),
`identification`, `level` (subspecies, species, complex, genus), `cultures` and
`direct_detection` (genes and call of each unit), `flags`, `pending`, `notes`, `reads`,
`reads_without_call` (poor reads and reads without a species call), `files`. The PDF shows the
same in one row per sample, flagged rows in red. The PDF is in the app language (English or German,
`summary-*` texts in `i18n/`); the CSV stays English, like the main CSV. Both are rewritten after every scan; the PDF goes
along in the email after new Microsynth files (section 5), right after the main PDF of its
directory.
