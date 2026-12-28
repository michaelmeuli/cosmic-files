# Documentation

This fork of the COSMIC file manager analyses the lab's mycobacterial Sanger reads (`.ab1`
files). The code is in [`tb-sequencing/src/`](../tb-sequencing/src/), and the preview panes are in
[`src/item/sequencing.rs`](../src/item/sequencing.rs) and appear on the **Sequence analysis** page
(View → Show sequence analysis). The pages here are about that module, except
[RELEASE.md](RELEASE.md), [LOGGING.md](LOGGING.md) and [JUSTFILE.md](JUSTFILE.md), which cover the whole app, and
[SSH.md](SSH.md), which covers remote servers and TB-Profiler jobs.

## Where to start

| You want to… | Read |
|---|---|
| Understand what the module does | [SEQUENCING.md](SEQUENCING.md) |
| Set it up, or find where a report was written | [CONFIGURATION.md](CONFIGURATION.md) |
| Read a preview pane | [PREVIEWS.md](PREVIEWS.md) |
| Know what the susceptibility report shows and when, or adjust it | [SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md) |
| Know the other outputs (rare mutations, alignment PDFs, email, ntfy) | [REPORTS.md](REPORTS.md) |
| Set up email or ntfy, or find out why a report was (not) sent | [NOTIFICATIONS.md](NOTIFICATIONS.md) |
| Interpret "Calls", "Susceptible" and the warnings in the PDF | [AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md) |
| Know how a resistance verdict is reached | [RESISTANCE.md](RESISTANCE.md) |
| Know which references a species call rests on | [REFERENCES.md](REFERENCES.md), [NCBI.md](NCBI.md) |
| Look up the paper behind a call, a position or a species label | [PAPERS.md](PAPERS.md) |
| Look up the lab protocol (SOP) behind an assay, or its revision | [sops.tsv](sops.tsv) |
| Check which primers the lab's Sanger reads used, and which protocol gives each sequence | [PRIMERS.md](PRIMERS.md) |
| Change a primer, primer pair or species group, or regenerate the GTDB references | [REFERENCES.md](REFERENCES.md#4-how-the-gtdb-references-are-built) (`tb-refs`) |
| Know why a short reference can't win a species call by high identity | [SHORT_REFERENCES.md](SHORT_REFERENCES.md) |
| Change the code | [SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md), then [MAINTENANCE.md](MAINTENANCE.md) |
| Find a `just` recipe, or which tests exist and how to run them | [JUSTFILE.md](JUSTFILE.md) |
| Run or write tests | [SEQUENCING_TESTING.md](SEQUENCING_TESTING.md) |
| Compare the identifications with the laboratory's own results (`just lab-id-test`) | [JUSTFILE.md](JUSTFILE.md) |
| Browse a server over SSH, or run TB-Profiler on a Slurm cluster | [SSH.md](SSH.md) |
| Publish a new Windows `.exe`, or keep it running on a PC | [RELEASE.md](RELEASE.md) |
| See the log, or keep it in a file | [LOGGING.md](LOGGING.md) |
| See what is being worked on, or write a ticket | [BOARD.md](../tickets/BOARD.md), [issue-tracker.md](agents/issue-tracker.md) |

## All pages

**Using the module**

- [SEQUENCING.md](SEQUENCING.md): overview. What happens to a read, the main ideas and the
  limits.
- [CONFIGURATION.md](CONFIGURATION.md): the settings, the files the module writes and where they
  go.
- [PREVIEWS.md](PREVIEWS.md): the Sequence analysis page: which pane a file gets and what each
  pane shows, the right-click entries (alignment PDF, BLAST) and the View-menu options.
- [SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md): the `ab1_susceptibility_report*` CSV and
  PDF: when they are written, what they list, and the settings and constants that change them.
- [AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md): the "Calls" and "Susceptible" columns for report readers,
  gene by gene, with the mixed-read warnings.
- [REPORTS.md](REPORTS.md): the rare-mutation list, the new-files PDFs, the per-read alignment PDFs, email and the ntfy push.
- [NOTIFICATIONS.md](NOTIFICATIONS.md): email and ntfy: configuration, when and why reports are
  sent, privacy and troubleshooting.
- [SSH.md](SSH.md): remote servers: connecting (keys, host keys, `~/.ssh/config`), browsing,
  downloading, and the TB-Profiler settings, jobs and results.

**Science and data**

- [RESISTANCE.md](RESISTANCE.md): resistance calls per gene and the combined verdict.
- [TBPROFILER.md](TBPROFILER.md): the embedded WHO catalogue (`tbprofiler/mutations.csv`), who
  reads it, and how it is pinned to the cluster's TB-Profiler (`tbdb.toml`, `just tbdb-check`).
- [REFERENCES.md](REFERENCES.md): the two reference sources (NCBI and GTDB), which target uses
  which, how species are named, and how `tb-refs` builds the GTDB references.
- [PAPERS.md](PAPERS.md): the published work behind the targets, numbering systems, resistance
  mechanisms and species labels, and where the paper PDFs are kept (not in git).
- [sops.tsv](sops.tsv): the index of the lab's own protocols (*Arbeitshandbücher*) that this
  repository follows: protocol number, revision, path, title, comparison family, and the
  documents and modules that follow each one. `just sop-check` reports when one of them has a
  newer revision or has gone ([JUSTFILE.md](JUSTFILE.md#lab-sops)).
- [SHORT_REFERENCES.md](SHORT_REFERENCES.md): why short references reach high identity and
  the safeguards against it.
- [NCBI.md](NCBI.md): background on the NCBI databases, type material and the build-time
  download.
- [FILENAME_PARSING.md](FILENAME_PARSING.md): how a file name gives the sample ID and the gene.
- [PRIMERS.md](PRIMERS.md): the primers of the routine Sanger reads: sequences, positions on the
  H37Rv 16S, the 16S amplicons, the handbook chapter of each, how often each name occurs in the
  lab-comparison reads, and how the app reads primer names. The primer table of all Sanger assays
  is the frozen [`tb-refs/data/PRIMERS.md`](../tb-refs/data/PRIMERS.md).

**Developers**

- [SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md): module map, per-file pipeline, alignment
  and key types.
- [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md): when files are downloaded, aligned, cached and
  reported.
- [CACHE.md](CACHE.md): the in-memory and SQLite caches.
- [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md): every threshold, sequence and fixed value,
  and what changes when you edit it.
- [MAINTENANCE.md](MAINTENANCE.md): checklists for common changes (new references, new gene,
  changed calls).
- [SEQUENCING_TESTING.md](SEQUENCING_TESTING.md): the automated tests, the live tests, the manual
  preview check with synthetic reads and CI.
- [JUSTFILE.md](JUSTFILE.md): every `just` recipe, and all tests of the workspace (per crate,
  the ignored ones, the snapshots) with the command that runs them.
- [RELEASE.md](RELEASE.md): releasing and running the app on Windows: API key, GitHub setup and
  workflows, tagging a release, automatic start.
- [LOGGING.md](LOGGING.md): log levels, `RUST_LOG`, writing the log to a file, and the limits of
  the current logging.

**Reviews**

- [PREVIEW_REVIEW.md](PREVIEW_REVIEW.md): review of the previews against the lab's primers
  (2026-11-27), with its findings and fixes.

## Glossary

| Term | Meaning here |
|---|---|
| **AB1** | The chromatogram file a capillary sequencer writes. It holds basecalls, quality values and the four trace channels. |
| **Read** | The basecalls of one AB1 file after quality trimming. |
| **Lab number** / `sample_id` | The sample's 10-digit number (`YYYYNNNNNN`), taken from the file name. It links the reads of one sample. |
| **Gene** / **target** | The amplicon a read comes from (`Ab1Gene`), chosen from the file name. It decides the references and the calls. |
| **Amplicon** | The PCR product between two primers. |
| **Reference pool** | All reference sequences a read of one gene is aligned against. |
| **NCBI** / **GTDB** source | The two reference sets, kept apart from start to end (`RefSource`). See [REFERENCES.md](REFERENCES.md). |
| **Hit** | One aligned reference (`SeqIdHit`), with its identity, alignment and any position calls. |
| **Identity** | Matches ÷ aligned reference span × 100. |
| **Species call** | The species named from one source's hits. |
| **Position call** / **anchor call** | The base at one diagnostic position, read between two fixed flanking sequences. |
| **Catalogue call** | A position from a mutation catalogue (WHO or ntm-db), read through the alignment. |
| **Verdict** | Susceptible, resistant, or none (undetermined), per gene and combined. |
| **NTM** | Non-tuberculous mycobacteria. |
| **Mtb** / **MTBC** | *M. tuberculosis* / the *M. tuberculosis* complex. |
| **`ANALYSIS_VERSION`** | Version number stored with each cached result. Raising it makes every file be re-analysed. |
