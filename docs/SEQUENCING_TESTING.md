# Testing the sequencing module

How [`src/sequencing/`](../src/sequencing/) is tested: the automated Rust tests, the opt-in tests
against real servers, and the manual check of the preview panes with synthetic reads.

[TESTING.md](../TESTING.md) in the repository root is the manual checklist for the file manager
itself. It has no sequencing items.

| Level | What it checks | How it runs |
|---|---|---|
| [Automated tests](#2-run-the-automated-tests) | Parsing, alignment, calls, verdicts, reports, cache, sync helpers | `cargo test` |
| [Live tests](#6-live-tests-opt-in) | SMTP and Microsynth with real credentials | By name, with `--ignored` |
| [Synthetic reads](#7-manual-preview-check-with-synthetic-reads) | What the preview panes show | Script, then by eye in the app |

## 1. Prerequisites

The tests embed the reference data at compile time, so they need everything a build needs:

| Requirement | Why |
|---|---|
| `NCBI_API_KEY` set | [build.rs](../build.rs) stops without it |
| ntm-db submodule checked out (`git submodule update --init`) | Reference sequences and `variants.csv` catalogues |
| Network, if a `res/sequences/myco_*.fasta` file is missing or empty | These files are gitignored and downloaded by the build |

A failed download only prints a build warning. Because the `myco_*.fasta` files are not committed,
two machines can test against different NCBI references, depending on when each downloaded them.
See [NCBI.md](NCBI.md#5-pitfalls).

## 2. Run the automated tests

```bash
cargo test -p cosmic-files -- sequencing        # the module and its preview tests
cargo test -p cosmic-files -- sequencing::pnca  # one module
cargo test -p cosmic-files -- wildtype          # every test with "wildtype" in its name
just test                                       # the whole crate
```

The `sequencing` filter matches test paths, so it also selects the tests of
[item/sequencing.rs](../src/item/sequencing.rs) (the preview side).

Result on 2026-11-30 (Windows, default features), for the whole crate: **230 passed, 0 failed,
3 ignored**, with a test run time of about 3 minutes after compiling.

## 3. How the tests are organised

All tests are unit tests in a `#[cfg(test)]` module at the end of the file they test, so they can
reach private functions. The module has no separate `tests/` directory and no committed `.ab1`
files.

| File | Tests | Covers |
|---|---:|---|
| [mod.rs](../src/sequencing/mod.rs) | 27 | ABIF parsing (including damaged headers), reverse complement, end trimming, FASTA headers, reference pools, per-source truncation, SNP reference choice, PDF text helpers |
| [pnca.rs](../src/sequencing/pnca.rs) | 26 | WHO catalogue parsing, codon and position mapping, substitutions, indels, mixed and unresolved basecalls, serde |
| [batch.rs](../src/sequencing/batch.rs) | 19 | Species naming from hits, combined verdict, report age filter, rare-mutation CSV, in-memory and disk cache preload |
| [rpob.rs](../src/sequencing/rpob.rs) | 18 | Reference pools, H37Rv coordinates, RRDR codons and indels, susceptible only with full coverage, species flag |
| [rrs_mtb.rs](../src/sequencing/rrs_mtb.rs) | 15 | Mtb rrs positions, both strands, mixed calls, deletions, interim and uncertain variants |
| [rrl_mtb.rs](../src/sequencing/rrl_mtb.rs) | 13 | Linezolid alleles, protocol double mutations, insertions, deletions, uncovered sites |
| [disk_cache.rs](../src/sequencing/disk_cache.rs) | 12 | Round trip, staleness, analysis version, pruning, corrupt file and damaged page, buffered writes, busy database, reading during a write |
| [hsp65.rs](../src/sequencing/hsp65.rs) | 8 | Species identification, primer trimming, accessions, ties |
| [microsynth.rs](../src/sequencing/microsynth.rs) | 8 (1 ignored) | Login error detection, file filters, overwrite rules, zip extraction |
| [rrs.rs](../src/sequencing/rrs.rs) | 7 | Aminoglycoside SNP calls, coverage and deletions, catalogue integrity |
| [rrl.rs](../src/sequencing/rrl.rs) | 6 | Positions 2058/2059, alignment fallback, mixed calls, display window |
| [ab1_filename.rs](../src/sequencing/ab1_filename.rs) | 5 | Lab numbers, gene dispatch, rpoB regions, real file names (`routine_corpus`) |
| [email_notify.rs](../src/sequencing/email_notify.rs) | 5 (2 ignored) | Configuration check, message and attachments, bad recipient |
| [erm41.rs](../src/sequencing/erm41.rs) | 5 | HGVS parsing, catalogue sites, loss of function, primer sites, ambiguous position 28 |
| [kansasii_align_pdf.rs](../src/sequencing/kansasii_align_pdf.rs) | 5 | Projection of hits onto the read, orientation, status, PDF build |
| [rrs3end.rs](../src/sequencing/rrs3end.rs) | 5 | Position 1248 in both orientations, anchors, resistance SNPs |
| [item/sequencing.rs](../src/item/sequencing.rs) | 8 | File reading, which files get a gene preview, 16S sibling lookup, verdict texts |

These files have no tests of their own: `bed.rs`, `serde_helpers.rs` and `tb_data.rs`.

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

Three tests are `#[ignore]`d because they contact real servers. They use the saved app
configuration or environment variables, and passwords from the OS keyring.

> **Run them by name.** `cargo test -- --ignored` without a name runs all three, including the
> one that **sends a real email**.

| Test | Effect | Needs |
|---|---|---|
| `smtp_login_with_saved_config` | Logs in to the SMTP server; sends nothing | Email settings saved, SMTP password in keyring |
| `smtp_send_test_email` | Sends a `[TEST]` email to the configured recipients | Same |
| `microsynth_live` | Logs in, lists recent orders, downloads the newest zip and prints its entries | `MICROSYNTH_USER`, password in keyring, network |

```bash
cargo test -p cosmic-files -- smtp_login --ignored --nocapture
cargo test -p cosmic-files -- smtp_send_test_email --ignored --nocapture
MICROSYNTH_USER=<user> cargo test -p cosmic-files -- microsynth_live --ignored --nocapture
```

In PowerShell, set the variable first: `$env:MICROSYNTH_USER = '<user>'`.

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

The script's `short_read` and `low_identity` rows describe app behaviour that may be out of date:
`low_identity` mentions a 98 % threshold, while the app uses 96 % (`MIN_SEQ_ID_IDENTITY`). The
read it generates has about 96 % identity by construction, so it may not show the "below 96%"
button.

For a single read from any FASTA entry, use
[make_synthetic_ab1.ps1](../scripts/make_synthetic_ab1.ps1) (example in its header). The file name
decides the gene, see [FILENAME_PARSING.md](FILENAME_PARSING.md).

## 8. Continuous integration

[ci.yml](../.github/workflows/ci.yml) runs on pushes to `tbprofiler` and `master` and on pull
requests. On Ubuntu it checks out the submodules and runs `cargo test` with no default features,
default features and all features.

- The repository secret `NCBI_API_KEY` must be set. Pull requests from forks do not receive
  secrets, so their build cannot download the references unless they are already cached.
- The downloaded `myco_*.fasta` files are cached, keyed on `build.rs` and `sequences.toml`. CI
  therefore tests against the references of the day the cache was filled. Delete the cache in
  GitHub to download them again.
- `just check` (clippy) and `cargo fmt` are separate local steps; the workflow runs neither.

## 9. Not covered

- Drawing of the preview panes and the chromatogram.
- Most of the scan scheduling in `app.rs` (see [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md)).
  `app.rs` tests the scan slot (queued rerun, stalled scan), for example
  `second_request_queues_one_rerun`. The `sequencing` filter does not select these tests;
  `just test` does.
- Network transfer, keyring and SMTP delivery, except through the live tests.
- The layout of the generated PDFs.
- Validation against real reads with known results.
- Code coverage is not measured.
