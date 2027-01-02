# Testing the sequencing module

_Read against the code: not yet._

How [`tb-sequencing/src/`](../tb-sequencing/src/) is tested: the automated Rust tests, the opt-in tests
against real servers, and the manual check of the preview panes with synthetic reads.

[TESTING.md](../TESTING.md) in the repository root is the manual checklist for the file manager
itself. It has no sequencing items.

| Level | What it checks | How it runs |
|---|---|---|
| [Automated tests](#2-run-the-automated-tests) | Parsing, alignment, calls, verdicts, reports, cache, sync helpers | `cargo test` |
| [Live tests](#6-live-tests-opt-in) | SMTP, Microsynth and the cluster's TB-Profiler with real credentials | By name, with `--ignored` |
| [Synthetic reads](#7-manual-preview-check-with-synthetic-reads) | What the preview panes show | Script, then by eye in the app |

## 1. Prerequisites

The tests embed the reference data at compile time, so they need everything a build needs:

| Requirement | Why |
|---|---|
| `NCBI_API_KEY` set | [tb-sequencing/build.rs](../tb-sequencing/build.rs) stops without it |
| ntm-db submodule checked out (`git submodule update --init`) | Reference sequences and `variants.csv` catalogues |
| Network, only if a `res/sequences/myco_*.fasta` file is missing or empty | The build downloads it again |

The `myco_*.fasta` files are committed, so every machine tests against the same NCBI references.
See [NCBI.md](NCBI.md#5-pitfalls).

## 2. Run the automated tests

```bash
cargo test -p tb-sequencing                    # the analysis crate
cargo test -p tb-sequencing -- pnca             # one module
cargo test -p tb-sequencing -- wildtype         # every test with "wildtype" in its name
cargo test -p cosmic-files -- sequencing        # the app side: preview, Microsynth, email, ntfy
just test                                       # both crates
```

The analysis lives in the workspace crate `tb-sequencing`; the app re-exports it as
`crate::sequencing`. Its tests build without the GUI. The `sequencing` filter on the app
selects the tests of [item/sequencing.rs](../src/item/sequencing.rs) (the preview side) and of
`src/sequencing/` (Microsynth download, email and ntfy).

The whole crate takes a few minutes to run after compiling. Some of its tests are ignored by
default; [section 6](#6-live-tests-opt-in) names every one of them.

## 3. How the tests are organised

All tests are unit tests in a `#[cfg(test)]` module at the end of the file they test, so they can
reach private functions. The module has no separate `tests/` directory and no committed `.ab1`
files.

| File | Covers |
|---|---|
| [lib.rs](../tb-sequencing/src/lib.rs) | ABIF parsing (including damaged headers), reverse complement, quality trimming, FASTA headers, reference pools, per-source truncation, cache filter, SNP reference choice, report and new-files text, PDF text helpers |
| [pnca.rs](../tb-sequencing/src/pnca.rs) | WHO catalogue parsing, codon and position mapping, substitutions, indels, mixed and unresolved basecalls, serde |
| [inha.rs](../tb-sequencing/src/inha.rs), [katg.rs](../tb-sequencing/src/katg.rs), [rv0678.rs](../tb-sequencing/src/rv0678.rs), [atpe.rs](../tb-sequencing/src/atpe.rs), [etha.rs](../tb-sequencing/src/etha.rs), [ddn.rs](../tb-sequencing/src/ddn.rs), [embb.rs](../tb-sequencing/src/embb.rs), [gyra.rs](../tb-sequencing/src/gyra.rs), [rpsl.rs](../tb-sequencing/src/rpsl.rs), [tlya.rs](../tb-sequencing/src/tlya.rs) | Catalogue frame against H37Rv, promoter and codon calls (inhA `c.-777C>T`, katG `p.Ser315Thr`, Rv0678 `p.Leu117Arg`, atpE `p.Asp28Gly`, ethA `p.Arg207Gly`, ddn `p.Leu49Pro`, gyrA `p.Asp94Gly`, rpsL `p.Lys43Arg` and `p.Lys88Arg`, tlyA `p.Asn236Lys`, on both strands), wild-type reads getting no verdict, unlisted changes reported without one, unlisted frameshifts and premature stops called as the catalogue's loss-of-function class where it grades one (not embB or gyrA, for which it grades none, so those are findings without a verdict; for rpsL it grades all three classes, but only "Uncertain significance", so a frameshift is reported and still gets no verdict; for tlyA it grades all three "Assoc w R", and nearly every graded row of that gene is such a frameshift or stop at a named codon), the contamination check |
| [batch.rs](../tb-sequencing/src/batch.rs) | Species naming from hits (complexes, *M. avium*, *M. intracellulare* and position 403), combined verdict, poor reads, report age filter, in-memory and disk cache preload, the trace check of a single-base indel end to end (synthetic AB1, both orientations, listed and unlisted gaps, gaps in runs of one base, a reverse pncA read reaching past its primers) |
| [rpob.rs](../tb-sequencing/src/rpob.rs) | Reference pools, H37Rv coordinates, RRDR codons and indels, susceptible only with full coverage, species flag |
| [rrs_mtb.rs](../tb-sequencing/src/rrs_mtb.rs) | Mtb rrs positions, both strands, mixed calls, deletions, interim and uncertain variants |
| [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs) | Linezolid alleles, protocol double mutations, insertions, deletions, uncovered sites |
| [rrs.rs](../tb-sequencing/src/rrs.rs) | Aminoglycoside SNP calls, coverage and deletions, catalogue integrity, position 403 |
| [disk_cache.rs](../tb-sequencing/src/disk_cache.rs) | Round trip, staleness, analysis version, pruning, corrupt file and damaged page, buffered writes, busy database, reading during a write |
| [microsynth.rs](../src/sequencing/microsynth.rs) | Login error detection, file filters, overwrite rules, zip extraction, pending list; one live test (ignored) |
| [hsp65.rs](../tb-sequencing/src/hsp65.rs) | Species identification, primer trimming, accessions, ties |
| [rrl.rs](../tb-sequencing/src/rrl.rs) | Positions 2058/2059, alignment fallback, mixed calls, display window |
| [kansasii_align_pdf.rs](../tb-sequencing/src/kansasii_align_pdf.rs) | Projection of hits onto the read, orientation, status, PDF build |
| [erm41.rs](../tb-sequencing/src/erm41.rs) | HGVS parsing, catalogue sites, loss of function, primer sites, ambiguous position 28 |
| [ab1_filename.rs](../tb-sequencing/src/ab1_filename.rs) | Lab numbers, gene dispatch, rpoB regions, real file names (`routine_corpus`) |
| [rrs3end.rs](../tb-sequencing/src/rrs3end.rs) | Position 1248 in both orientations, anchors, resistance SNPs |
| [indel_trace.rs](../tb-sequencing/src/indel_trace.rs) | Peak spacing of a supported gap and of a compression, a compression anywhere in a run of one base or spread over it, the local period under changing mobility, poor flanks of deletions and insertions, crammed insertions, runs at the read's ends, traces too short to judge |
| [report_outbox.rs](../tb-sequencing/src/report_outbox.rs) | What is sent: nothing without new files, which PDFs go along, the ntfy text |
| [email_notify.rs](../src/sequencing/email_notify.rs) | Configuration check, message and attachments, bad recipient; two live tests (ignored) |
| [blast.rs](../tb-sequencing/src/blast.rs) | BLAST URL and POST page, rejection of non-AB1 files |
| [tb_data.rs](../tb-sequencing/src/tb_data.rs) | Sample names of TB-Profiler results, reports 6.3.0 and 6.6.6 (`testdata/tbprofiler/`), commit matching, the pinned tbdb, every catalogue grade ranked, `filtered_mutations.csv` up to date, the cluster's grades equal to the embedded catalogue's |
| [ntfy_notify.rs](../src/sequencing/ntfy_notify.rs) | Warned rows, timeout of a silent server |
| [alignment_pdf/](../tb-sequencing/src/alignment_pdf/mod.rs) | Merging pairwise alignments, trace mapping, flagged sites per gene, year subfolders, no overwriting, concurrent exports; one test on real files (ignored) |
| [item/sequencing.rs](../src/item/sequencing.rs) | File reading, which files get a gene preview, 16S sibling lookup, verdict texts |
| [golden_calls.rs](../tb-sequencing/src/golden_calls.rs) | Golden snapshot: the calls for a fixed set of reads, against `testdata/golden_calls.txt` |
| [evidence.rs](../tb-sequencing/src/evidence.rs) | The curated notes of [EVIDENCE.md](EVIDENCE.md) and the generator that writes it: every graded drug has a row, every reference path is the one the code aligns to, every Fluent key exists, and the committed document matches |
| [docs_check.rs](../tb-sequencing/src/docs_check.rs) | The documentation's checkable claims: the constant values of [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md), the marked counts over the WHO catalogue, the lists marked complete, and the head line under each page's title ([README.md](README.md#how-these-pages-are-checked)) |

These files have no tests of their own: `bed.rs` and `serde_helpers.rs`. Count the current tests
with `cargo test -p tb-sequencing -- --list` (plus `cargo test -p cosmic-files -- sequencing --list`
for the app side).

## 4. Test data and techniques

**Reads are made from references.** Most call tests take an embedded reference (for example
H37Rv), cut out the amplicon, change bases and run the result through the analysis. Helpers such
as `amplicon`, `mutated`, `set_codon` and `edited` in the test modules do this. No patient data
is needed.

**Some tests build their input by hand.** Where only the logic after alignment matters, the test
constructs a `SeqIdHit`, a `GappedAlignment` or a call struct directly.

**Binary formats are generated in memory.** The `abif` helper in `mod.rs` writes a minimal AB1
file, also used by the preview's `read_ab1` test; `make_zip` in `microsynth.rs` writes a zip
archive. `damaged_abif_headers_do_not_panic` patches header fields to impossible values.

**Catalogues are checked against references.** Tests confirm that catalogue wild-type bases and
residues fit the reference they are applied to, and that rows that do not fit are skipped. These
catch a wrong coordinate frame after a catalogue or reference update.

**Files go to temporary directories.** Cache, CSV and sync tests write there, not to the user's
cache or report folders.

**Two snapshots guard the reference data.** `golden_calls.rs` runs a fixed set of reads through
the whole pipeline and compares the resulting CSV cells with a reviewed snapshot, so a reference
or catalogue change that moves a species call or a resistance call fails loudly; `mod.rs`'s
`references_lock_is_current` compares the checksums of every embedded reference file with
`res/sequences/references.lock`. Rewrite them with `just golden-calls` and `just references-lock`
after a reviewed change, and commit them with it. See
[REFERENCES.md](REFERENCES.md#3a-safeguards-against-unnoticed-reference-changes).
[EVIDENCE.md](EVIDENCE.md) is a third such snapshot: its provenance header carries
`REF_FINGERPRINT` and the lock's own digest, so a reference change moves it too
(`just evidence`).

## 5. Writing a new test

- Put it in the test module of the file you changed.
- Derive the read from an embedded reference, and assert the wild type before editing it, so a
  changed reference fails loudly.
- For a new call, cover what the existing modules cover where it applies: wild type, resistant
  allele, **both strands**, mixed basecall, `N` or unresolved codon, deletion, partial coverage
  (no susceptible verdict) and a serde round trip, because records are cached.
- Use `tempfile::tempdir()` for files.
- The in-memory caches are shared by all tests in one run. Use sample IDs and paths no other test
  uses.
- For a new file name rule, add a real name to `ab1_filename.rs`.

What else a change requires (`ANALYSIS_VERSION`, documentation) is in
[MAINTENANCE.md](MAINTENANCE.md).

## 6. Live tests (opt-in)
<!-- complete: IgnoredTests section -->

Every `#[ignore]`d test of the app and of `tb-sequencing` is named in this section; the tables
below are complete and checked against the sources by `tb-sequencing/src/docs_check.rs`, so no
count of them is kept here. They are ignored for one of three reasons: they contact a real server
(saved app configuration or environment variables, passwords from the OS keyring), they need real
AB1 files the repository does not carry, or they report a measurement instead of asserting
anything.

> **Run them by name.** `cargo test -- --ignored` without a name runs all of them, including the
> one that **sends a real email**.

| Test | Effect | Needs |
|---|---|---|
| `smtp_login_with_saved_config` | Logs in to the SMTP server; sends nothing | Email settings saved, SMTP password in keyring |
| `smtp_send_test_email` | Sends a `[TEST]` email to the configured recipients | Same |
| `microsynth_live` | Logs in, lists recent orders, downloads the newest zip and prints its entries | `MICROSYNTH_USER`, password in keyring, network |
| `lab_identification_matches_keim` | Compares the sample summary with the laboratory's `KEIM` and writes `lab_comparison.tsv`; never fails on a disagreement | The reads and the export in `TB_LAB_ID_TEST_DIR`; hours on the first run |
| `report_catalogue_verdicts_on_the_lab_set` | Counts per gene what the lab set's catalogue-gene reads are judged as and asserts that none is silent (no verdict, no cut-site warning, no finding); those genes' files only, so it needs neither a full scan nor a cache | The reads in `TB_LAB_ID_TEST_DIR` |
| `write_mismatch_fasta`, `print_read_hits` | The FASTA of the contradicting reads, and the hit list of single reads, for examining a difference | A finished `lab_comparison.tsv` / `TB_LAB_ID_READS` |

```bash
cargo test -p cosmic-files -- smtp_login --ignored --nocapture
cargo test -p cosmic-files -- smtp_send_test_email --ignored --nocapture
MICROSYNTH_USER=<user> cargo test -p cosmic-files -- microsynth_live --ignored --nocapture
```

In PowerShell, set the variable first: `$env:MICROSYNTH_USER = '<user>'`.

Two more, in [russh/client.rs](../src/russh/client.rs) (`tbdb_sync`), check over SSH that the
cluster's TB-Profiler uses the tbdb pinned in `tbprofiler/tbdb.toml`
([TBPROFILER.md](TBPROFILER.md)). They log in with the app's own SSH code (`~/.ssh/config`,
`known_hosts`, ssh-agent or an unencrypted key; no passphrase dialog) and change nothing on the
server:

| Test | Checks | Needs |
|---|---|---|
| `tbprofiler_live_container_db` | Reads the job script, runs `tb-profiler list_db` in its container, compares the tbdb commit | `TB_SSH_HOST`, `TB_SCRIPT` |
| `tbprofiler_live_results_db` | Reads the newest `.results.json` in `<TB_OUT_DIR>/results` over SFTP, compares its `db_version.commit` | `TB_SSH_HOST`, `TB_OUT_DIR` |

```powershell
$env:TB_SSH_HOST = 'cluster.s3it.uzh.ch'
$env:TB_OUT_DIR = '/shares/sander.imm.uzh/MM/PRJEB57919/out'
$env:TB_SCRIPT = '/shares/sander.imm.uzh/MM/PRJEB57919/scripts/tbprofiler.sh'
just tbdb-check
```

Two more contact nothing and assert nothing. They are ignored because one needs files the
repository does not carry and the other is a measurement whose numbers a reference change is
allowed to move:

| Test | Effect | Needs |
|---|---|---|
| `export_real_files` ([alignment_pdf/tests.rs](../tb-sequencing/src/alignment_pdf/tests.rs)) | Exports the alignment PDFs of every `.ab1` file of `ALIGNMENT_AB1_DIR` whose name holds one of the comma-separated `ALIGNMENT_AB1_FILTER` parts, into `ALIGNMENT_OUT_DIR`, for looking at | Real AB1 files |
| `report_cut_site_counts_by_read_length` ([catalogue_cds.rs](../tb-sequencing/src/catalogue_cds.rs)) | Prints how widely the `READ STOPPED SHORT` warning fires, for reads cut to a share of each gene's widest product; reported, not asserted, so a reference change that moves it shows up as output rather than as a failure (`tickets/read-trimming/06`) | Nothing |

Use PowerShell (or `MSYS_NO_PATHCONV=1`) on Windows: Git Bash rewrites `/shares/…` values into
Windows paths.

`microsynth_live` writes nothing to disk unless `MICROSYNTH_SYNC_DIR` is set. With it, the test
also syncs twice into that folder, which downloads real files. `MICROSYNTH_MAX_AGE` sets the age
limit in days (default 30).

## 7. Manual preview check with synthetic reads

The automated tests do not draw the preview panes. To check them,
[make_synthetic_ab1_cases.py](../scripts/make_synthetic_ab1_cases.py) writes reads for the gene
previews and their mutation outcomes, plus fallback cases (unalignable, short, low identity,
unrecognised name). The previews include the *M. tuberculosis* 23S (SP1 F) and rrs (#289) calls
and the 16S position 403 reads. With the current references, no real 16S read gives
*M. intracellulare* subsp. *intracellulare*: every *M. intracellulare* 16S reference, NCBI or
GTDB, is identical to an *M. paraintracellulare* one, so a C403 read ties and gets the MAC label.

```bash
uv run --no-project python scripts/make_synthetic_ab1_cases.py [--out DIR]
```

- The default folder is `target/synthetic_ab1`. **All `.ab1` files already in the output folder
  are deleted first.**
- On 2026-12-11 it wrote 114 case reads and 70 same-sample 16S reads.
- Reads have quality 50 everywhere and ideal peaks, so they do not exercise quality trimming or
  noisy chromatograms the way real reads do.
- The data are artificial. Never mix them into a folder of patient reads.

Then:

1. Run the app (`just run`) and open the output folder.
2. Open `MANIFEST.tsv` from the same folder. For each file it lists the gene, the case, the
   expected top hit, verdict (`S`, `R`, `-` for none; some rows have `*`) and call text, and in
   `pane` what to look at.
3. Select each file and compare the preview with its row.

Nothing compares the manifest with the analysis automatically.

The `short_read` row is a poor read (under 100 bases): no result in the pane, and a `POOR READ`
row in the report. The `low_identity` read has about 93 % identity, so the pane says no
alignment reaches 96 % and offers **Show alignments below 96% identity**.

For a single read from any FASTA entry, use
[make_synthetic_ab1.ps1](../scripts/make_synthetic_ab1.ps1) (example in its header). The file name
decides the gene, see [FILENAME_PARSING.md](FILENAME_PARSING.md).

## 8. Continuous integration

[ci.yml](../.github/workflows/ci.yml) runs on pushes to `tbprofiler` and `master` and on pull
requests, in two jobs:

| Job | Runner | Steps |
|---|---|---|
| `cosmic-files - latest` | Ubuntu | Checks out the submodules, then `cargo test` with no default features, with default features and with all features, then `cargo test -p tb-sequencing` (a path dependency, which the three commands above do not test) |
| `tb-refs - windows` | Windows | `cargo fmt --check -p tb-refs`, `cargo clippy -p tb-refs --all-features --all-targets -- -D warnings`, then `cargo test -p tb-refs` with default and with all features. No submodules, and the generator's network tests (`--ignored`) are not run. |

- The repository secret `NCBI_API_KEY` must be set: `tb-sequencing/build.rs` requires it even when every
  reference file is committed. Pull requests from forks do not receive secrets, so their build
  stops.
- CI tests against the committed `res/sequences/myco_*.fasta` and `ntmdb_*.fasta` files; nothing
  is cached or downloaded. A fetch step that would download a missing file panics there instead
  (`tb-sequencing/build.rs::guard_ncbi_fetch`), so CI can never build against whatever NCBI serves that day;
  restore the file or refetch it locally.
- For the app and `tb-sequencing`, `just check` (clippy) and `cargo fmt` are local steps that the
  workflow does not run; only `tb-refs` is linted and format-checked in CI.

## 9. Not covered

What a **claim** of the analysis lacks — a gene × drug without a call test, a call checked on the
forward strand only, an assay with no golden case — is not listed here any more. It is a cell of
that claim's own row in [EVIDENCE.md](EVIDENCE.md), where a reader holding a gene or a drug will
find it, and the document is generated from the code, so the absences cannot go stale. This list
keeps only what no claim's row can carry:

- Drawing of the preview panes and the chromatogram.
- Most of the scan scheduling in `app.rs` (see [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md)).
  `app.rs` tests the scan slot (queued rerun, stalled scan), for example
  `second_request_queues_one_rerun`. The `sequencing` filter does not select these tests;
  `just test` does.
- Network transfer, keyring and SMTP delivery, except through the live tests.
- The layout of the generated PDFs.
- Code coverage is not measured.

The one absence that is both claim-level and project-wide is stated at the top of
[EVIDENCE.md](EVIDENCE.md) instead of here: no resistance call has ever been checked against a real
read whose result was known from another method.
