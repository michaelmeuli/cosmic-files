# Preview panes

_Read against the code: not yet._

What the **Sequence analysis** page shows when you select an AB1 file or a TB-Profiler
`*.results.json` report. Open it with **View → Show sequence analysis** (Ctrl+S). Whether it is open is
kept across restarts (`show_sequence_analysis` in the config). The side drawer holds one page at
a time, so opening it closes **Show details** and the other way round. **Show details** gives the
standard file details for every file, AB1 files included. Preview windows in desktop mode still
show the sequencing views.

The pane code is in [item/sequencing.rs](../src/item/sequencing.rs); `App::sequence_view` in
[app.rs](../src/app.rs) chooses the pane. "Preview" and "pane" on this and the other pages mean
this page.

For how the verdicts are reached, see [RESISTANCE.md](RESISTANCE.md). For a review of the panes
against the lab's primers, see [PREVIEW_REVIEW.md](PREVIEW_REVIEW.md).

## 1. Which pane is shown

With exactly **one** file selected, the pane follows from the gene the file name gives (each
name gives at most one gene). The keywords are a summary;
[FILENAME_PARSING.md](FILENAME_PARSING.md) has the exact rules and their order.

| # | Pane | Selected by (file name) |
|---|---|---|
| 1 | erm(41) | `erm`, `erm41…`, `ermprom`, `ermf…` / `ermr…` |
| 2 | hsp65 | `hsp65`, `65kDa`, `TB-11`, `TB-12` |
| 3 | rpoB | `rpo…`, `TR1` / `TR2b`, `81bp`, `Tb176` |
| 4 | 16S | `Mbak…` |
| 5 | rrs Mtb | `#289`, `#261`, or `rrs…` with 289 / 261 |
| 6 | 16S 3′ end | `1098s`, `1525a`, other `rrs…` |
| 7 | rrl Mtb | `SP1` / `SP2` |
| 8 | rrl | `rrl…`, `MCLR` / `MCRL`, `clr` |
| 9 | pncA | `pncA…` |
| 10 | inhA | `inhA…`, `inhAprom…` |
| 11 | katG | `katG…` |
| 12 | Rv0678 | `Rv0678…` |
| 13 | atpE | `atpE…` |
| 14 | ethA | `ethA…` |
| 15 | ddn | `Rv3547…`, `ddn` |
| 16 | embB | `embB…` |
| 17 | gyrA | `gyrA…` with 174-f1/72-r2 |
| 18 | rpsL | `rpsL…` |
| 19 | tlyA | `tlyA…` |
| 20 | TBProfiler | a TBProfiler `*.results.json` report (by content, not name) |
| 21 | AB1 sample | a sample item of **Show as samples** ([§8](#8-ab1-samples)) |
| 22 | standard file details | everything else |

Only local files with the `.ab1` extension (any case) get a gene pane. Folders, and remote
(SFTP) or trashed `.ab1` files, get the standard details. Selecting several files shows the
multi-file details.

## 2. How a pane is loaded

1. A folder listing reads no AB1 files. Items get only the hits that are already in memory.
2. Selecting a file reads its chromatogram, lengths and quality on a worker thread.
3. If the file has no hits yet, they come from the memory cache, then the scan caches, then the
   preview cache. Only if all of these miss is the read aligned, also on a worker thread.

**The 96 % filter.** Caches keep only hits with identity ≥ 96 % (`MIN_SEQ_ID_IDENTITY`), the
top 10 per source plus the hits the calls need; the hit lists show at most 10. A read whose
hits are all lower shows "No alignment with ≥96% identity." The link **Show alignments below
96% identity** re-aligns the file and shows the unfiltered top 10 per source, and recomputes
the pane's calls from them. That result is not cached. Once it is loaded, a pane without
results still lists the hits (per database) below its explanation.

Details are in [CACHE.md](CACHE.md).

## 3. Common layout

A gene pane shows its results only if a hit of either reference source is at least 96 % identical
and the read is not
a **poor read**, the same check as the reports
([SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md#3-which-files-are-listed): for example fewer
than 100 bases after quality trimming, or a mean quality of the trimmed read below 20).
Otherwise it shows the read's length and quality and says why:

- `Poor read: <reason>.` when the read is too short, or is poor although a hit reaches 96 %;
- `Best alignment: <x>% identity, below the 96% minimum.` (followed by the poor-read reason,
  if any);
- `No alignment with ≥96% identity.` when no cached hit reaches it.

For a poor read the link reads **Show alignments anyway**: it aligns the read and lists the hits,
but the pane still makes no calls. A poor read also gets no susceptibility verdict in the file
list (so turning off **Show susceptible samples** never hides it), and a poor 16S read is not used for a sibling
read's species. Each hit link opens the pairwise alignment as a text file. Every identity is
shown with the number of reference bases the alignment covers, e.g. "99.0%, 790 bp" (in the
alignment file: "99.0% identity over 790 reference bases"). Identity is matches ÷ covered
bases, so a hit with a much shorter length than the others rests on only part of the read
([SHORT_REFERENCES.md](SHORT_REFERENCES.md)).

The heading of each pane is the lab's protocol number (without revision). In species panes, hits
appear in separate **NCBI database** and **GTDB database** sections; a source without hits is
left out. A species call whose best hit is below 96 % reads `no match >= 96%`, also after **Show
alignments below 96% identity**. The NTM rpoB pane shows this for a source with no cached hit.
Shorter alignments than 100 reference bases don't count for the call, 400 in the 16S pane
(`MIN_SPECIES_SPAN_16S`); if every hit is that short, it reads `no alignment >= 100 bp`
(`>= 400 bp` for 16S). For 16S, 16S 3′ end, rrs Mtb, rrl, rrl Mtb, pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA and erm(41), <!-- complete: CdsGene -->
hits covering less than 80 % of the longest hit's length don't count either, so the call can
name a hit further down the list than a shorter one with higher identity.

The reads of the *M. tuberculosis* complex resistance assays (Mtb rpoB regions, rrs Mtb, rrl
Mtb, pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA) name no species of their own: their species column in the CSV report reads `not used <!-- complete: CdsGene -->
for identification` (`NO_SPECIES_ASSAY`), since the complex is identified outside sequencing
([PRIMERS.md](PRIMERS.md#identification-or-resistance-testing)). They are scored for resistance
only. When none of the best tied hits is the complex at ≥ 96 %, the pane shows the warning "NOT
THE M. TUBERCULOSIS COMPLEX" under its heading (`Item::push_read_warnings`), before any
mixed-trace warning; the calls are still shown.

## 4. What each pane shows

| Pane | Species information | Gene-specific content | Verdict text |
|---|---|---|---|
| **erm(41)** | Identity to the three *M. abscessus* subspecies references | Position 28, loss-of-function SNPs, chromatogram around position 28 | Macrolide: susceptible or inducible resistance, with overrides |
| **hsp65** | 16S call of the same sample; NCBI and GTDB hits | none | none |
| **rpoB** | 16S call of the same sample; rpoB call per source; *M. chelonae* note when 16S and rpoB support it | Mtb regions only: WHO-catalogue sites | Mtb regions only: rifampicin |
| **16S** | Own 16S call per source; NCBI and GTDB hits | Position 403 (*M. intracellulare* subsp. *chimaera* T / subsp. *intracellulare* C) with its chromatogram, for reads that reach it; covered rrs aminoglycoside SNPs, between the two sections; if none is covered, a note that resistance is not assessed | none |
| **16S 3′ end** | 16S call of the same sample; *marinum* / *ulcerans* note | Position 1248, rrs SNPs, chromatogram, hits per source | none |
| **rrs Mtb** | Hits per source | WHO-catalogue bases at H37Rv 1401, 1402, 1403, 1483, 1484 | Aminoglycoside / capreomycin: resistant, or "no resistance mutation found" without a verdict |
| **rrl Mtb** | Hits per source | H37Rv rrl positions from the WHO catalogue and protocol 32.43604 | Linezolid: resistant (with the source), or "no resistance mutation found" without a verdict |
| **rrl** | 16S call of the same sample; hits per source | Catalogue SNPs, chromatogram around *E. coli* 2058/2059 | Macrolide, from 2058/2059 and catalogue SNPs |
| **pncA** | Best hit only | WHO-catalogue sites, the number of catalogue sites read, alignment link | Pyrazinamide: resistant; susceptible as "every graded pncA site wild type" |
| **inhA** | Identity of the best hit; hits per source | Catalogue findings, the number of catalogue sites read, alignment link | Isoniazid and ethionamide: resistant, or "no catalogued resistance mutation found" without a verdict |
| **katG** | Identity of the best hit; hits per source | Catalogue findings, the number of catalogue sites read, alignment link | Isoniazid: resistant, or "no catalogued resistance mutation found" without a verdict |
| **Rv0678** | Identity of the best hit; hits per source | the same | Bedaquiline and clofazimine: resistant; susceptible as "every graded Rv0678 site wild type"; else "no catalogued resistance mutation found" without a verdict |
| **atpE** | Identity of the best hit; hits per source | the same | Bedaquiline: resistant; susceptible as "every graded atpE site wild type"; else "no catalogued resistance mutation found" without a verdict |
| **ethA** | Identity of the best hit; hits per source | the same | Ethionamide: resistant, or "no catalogued resistance mutation found" without a verdict |
| **ddn** | Identity of the best hit; hits per source | the same | Delamanid and pretomanid: resistant; susceptible as "every graded ddn site wild type"; else "no catalogued resistance mutation found" without a verdict |
| **embB** | Identity of the best hit; hits per source | the same | Ethambutol: resistant, or "no catalogued resistance mutation found" without a verdict |
| **gyrA** | Identity of the best hit; hits per source | the same | Levofloxacin and moxifloxacin: resistant; susceptible as "every graded gyrA site wild type"; else "no catalogued resistance mutation found" without a verdict |
| **rpsL** | Identity of the best hit; hits per source | the same | Streptomycin: resistant; susceptible as "every graded rpsL site wild type"; else "no catalogued resistance mutation found" without a verdict |
| **tlyA** | Identity of the best hit; hits per source | the same | Capreomycin: resistant; susceptible as "every graded tlyA site wild type"; else "no catalogued resistance mutation found" without a verdict |
| **TBProfiler** | none | Database version, resistance variants by confidence, *E. coli* coordinates, buttons to open or download the result files | per variant |

Notes:

- **Same sample** means another file with the same lab number that is a 16S read. The pane looks
  in the current folder first, then in the 16S results of background scans
  (`SIXTEEN_S_HITS_CACHE`). Without such a file, the 16S lines read "No species identified".
- **16S 3′ end**: position 1248 separates *marinum* from *ulcerans* only. The pane names one of
  them only if the sample's 16S read points to that pair; otherwise it shows the base alone.
- **erm(41)**: for *massiliense* the pane leaves out the chromatogram, and the "position 28"
  heading is shown for *abscessus* and *bolletii* only.
- **Mtb panes** on a read whose best hit isn't in the *M. tuberculosis* complex show a species
  warning (`species_validated`).

## 5. Chromatogram views

The erm(41), rrl, 16S (position 403) and 16S 3′-end panes show the trace around their
diagnostic position. erm(41) and rrl find the window with the same exact anchors as the call, so
it is missing when an anchor isn't found. The two 16S windows (positions 403 and 1248) allow up to
two mismatches over both anchors, a mixed basecall that includes the anchor base counting as a
match (`find_base_between_anchors_tolerant` in `mod.rs`): real reads often have a mixed call or a
species variant inside an anchor. There the trace is shown even if the call (exact anchors) is
missing or "undetermined".
Window sizes are listed in
[SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md#chromatogram-display-windows). The view state
(`*_view_state_opt` in `Ab1Channels`) lets the pane zoom to the position.

## 6. Right-click entries for AB1 files

| Entry | Shown for | Does |
|---|---|---|
| **Export alignment PDF** | `.ab1` files | Writes the two [alignment PDFs](REPORTS.md#3-alignment-pdfs) per read. |
| **BLAST at NCBI** | only local `.ab1` files selected | Opens NCBI web BLAST (blastn, `core_nt`) in the browser, pre-filled with a multi-FASTA of the selected reads, each trimmed to Q20 (the full basecalls if no part reaches Q20). A short query goes in the URL; a long one through an auto-submitting page in the temp folder. The app itself sends nothing; the browser uploads the reads to NCBI. |

The BLAST code is in [blast.rs](../tb-sequencing/src/blast.rs).

## 7. File list options

In the **View** menu:

| Entry | Config field | Effect |
|---|---|---|
| Show sequence analysis | `show_sequence_analysis` | Opens the Sequence analysis page (above). |
| Show susceptible samples | `show_susceptible` (per tab, default on) | Off: hides files with a susceptible verdict. A file with a mixed-read warning stays visible, and a poor read never has a verdict. |
| TB Lab genes → Only show selected genes, and one entry per gene | `only_lab_genes`, `lab_genes` | Shows only folders and the `.ab1` files whose name gives one of the ticked genes; all other files are hidden. Not applied on the desktop. |
| Show as samples | `show_as_samples` | Groups the `.results.json`, `.results.csv` and `.results.docx` of one TB-Profiler sample into one item ([SSH.md](SSH.md#results)), and the `.ab1` reads of one lab number into one item ([§8](#8-ab1-samples)). |

## 8. AB1 samples

With **Show as samples** on, a local folder lists one item per lab number (TNR) instead of its
reads: every `.ab1` file whose name gives a lab number and a known gene
([FILENAME_PARSING.md](FILENAME_PARSING.md)) is grouped under the item named after the
normalised 10-digit number. Reads without a lab number or without a known gene stay listed
as files. The item takes the date and icon of its newest read. Grouping is per folder: reads
of the same sample in other folders are not included. Remote (SFTP) folders are not grouped.

Selecting a sample loads the records of **every read of its lab number in the scan
directory**, the reads the sample summary report uses, but without the report's age limit:
each scan records the AB1 files of every lab number while it walks the directory, before it
skips old files (`batch::sample_reads_in_scan`). Of the two scan directories, the one holding
the folder wins, else the one that knows the sample. Before the first scan, or for a sample
no scan has found, the pane falls back to the reads in this folder. A line at the top says
which reads it used. The records load on a worker thread, as a single read's pane does
([§2](#2-how-a-pane-is-loaded): scan caches, then the preview cache, aligning only on a miss).
Reads older than the report age are not in the scan cache, so the first look at an old
sample aligns them (and keeps them in the preview cache). The pane then shows:

- the **identification** of the sample, from the same algorithm and in the same words as the
  sample summary ([REPORTS.md](REPORTS.md#6-sample-summary)): status and identification with
  its level, the culture and direct-detection units, flags, next steps and notes. A status
  other than "identified", or any flag, is shown in red;
- **one entry per read**, by gene and file name: the file name (red for a poor read or a
  mixed-read warning), the species (NCBI and GTDB, or one name when both agree) and the
  verdict with its calls, worded as in the text of new Microsynth files;
- **Show files**, which searches the folder (and its subfolders) for the lab number as the
  reads write it, so the reads appear as files. Double-clicking the sample does the same.

For a sample within the report age the identification is therefore the report's. It differs
only when the sample also has reads older than the report age, which the report leaves out.
The read list and the identification can name reads outside this folder; the item itself
groups only this folder's reads.

With the TB Lab gene filter on, a sample stays listed while any of its reads has a selected
gene. Deleting a sample deletes all its reads, as deleting a TB-Profiler sample deletes its
result files.

The grouping is in [scan/ab1_samples.rs](../src/scan/ab1_samples.rs), the pane in
`Item::preview_ab1_sample` ([item/sequencing.rs](../src/item/sequencing.rs)).
