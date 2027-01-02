# The justfile and the tests

_Read against the code: not yet._

What each recipe in the [`justfile`](../justfile) does, and which tests exist across the
workspace and how to run them. For how the sequencing tests are written and what they cover in
detail, see [SEQUENCING_TESTING.md](SEQUENCING_TESTING.md).

Install [`just`](https://github.com/casey/just) (`cargo install just`, `winget install
Casey.Just`) and run `just --list` for the recipes with their one-line comments. On Windows,
recipes run under PowerShell (`set windows-shell` at the top of the justfile); the recipes marked
*Unix* below use shell syntax PowerShell does not have.

Every build and test needs `NCBI_API_KEY` set and the ntm-db submodule checked out
(`git submodule update --init`); see [SEQUENCING_TESTING.md](SEQUENCING_TESTING.md#1-prerequisites).

## 1. Recipes

Arguments after the recipe name (`*args`) are passed on to cargo, e.g.
`just test -- pnca` or `just build-debug --features wgpu`.

### Build and run

| Recipe | Does | Notes |
|---|---|---|
| `just` / `just build-release` | `cargo build --release` of the app, the applet and the thumbnailer | Default recipe |
| `just build-debug` | The same with the debug profile | |
| `just build-vendored` | Release build from `vendor.tar`, offline | Needs `just vendor` first; *Unix* |
| `just run` | Release build, then runs `tb-explorer` with `RUST_LOG=cosmic_files=debug` and full backtraces | *Unix*; on Windows set `$env:RUST_LOG` and run `target\release\tb-explorer.exe` ([LOGGING.md](LOGGING.md)) |
| `just dev` | `cargo fmt`, then `just run` | *Unix* |
| `just clean` | `cargo clean` | |

### Lint and format

| Recipe | Does |
|---|---|
| `just check` | `cargo clippy -p cosmic-files -p tb-sequencing --all-features` with `clippy::pedantic` warnings |
| `just check-json` | The same with `--message-format=json` (for editors) |
| `cargo fmt` | Formatting (no recipe; `just dev` runs it) |

CI does not run clippy or `cargo fmt --check` for the app and `tb-sequencing`, so run them before
committing. `tb-refs` is linted in CI with `-D warnings`.

### Tests

| Recipe | Runs |
|---|---|
| `just test` | `cargo test -p cosmic-files -p tb-sequencing`: every non-ignored test of the app and the analysis crate |
| `just golden-calls` | Rewrites `tb-sequencing/src/testdata/golden_calls.txt` (`UPDATE_GOLDEN_CALLS=1`, release build) |
| `just evidence` | Rewrites [EVIDENCE.md](EVIDENCE.md), what each claim rests on (`UPDATE_EVIDENCE=1`); the curated notes are in `tb-sequencing/src/evidence.rs` |
| `just lab-id-test` | Ignored test `lab_identification_matches_keim`: sample summary vs the lab's identifications, report only; the written evaluation names samples and is kept outside the repository |
| `just catalogue-verdict-count` | Ignored test `report_catalogue_verdicts_on_the_lab_set`: what the lab set's catalogue-gene reads are judged as, per gene, and that none is silent ([RESISTANCE.md](RESISTANCE.md)); those genes' files only, so it needs no full scan |
| `just lab-id-fasta` | Ignored test `write_mismatch_fasta`: the contradicting samples' reads as one FASTA for NCBI BLAST |
| `just lab-id-hits "<file>;<file>"` | Ignored test `print_read_hits`: the hit list per source for single reads |
| `just tbdb-check` | Ignored `tbprofiler_live*` tests: over SSH, the cluster's TB-Profiler uses the pinned tbdb ([TBPROFILER.md](TBPROFILER.md)) |

`just test` does **not** include `tb-refs`; run `cargo test -p tb-refs` for it.

The lab-comparison recipes read their inputs from environment variables:

| Variable | Meaning | Default |
|---|---|---|
| `TB_LAB_ID_TEST_DIR` | Folder with the lab's CSV export and a `sequences/` folder of reads | `D:\cosmic-myc\id-test` |
| `TB_LAB_ID_TEST_OUT` | Where `lab_comparison.tsv`, the disk cache and `mismatch_reads.fasta` go | `target/lab-id-test` |
| `TB_LAB_ID_READS` | Set by `just lab-id-hits` from its argument | |

The first `lab-id-test` run analyses every read and can take hours; later runs use the disk cache
in `TB_LAB_ID_TEST_OUT`.

### Reference data

These change committed data. Review `git diff` after each and commit the result with the change
that caused it ([MAINTENANCE.md](MAINTENANCE.md), [REFERENCES.md](REFERENCES.md)).

| Recipe | Does |
|---|---|
| `just refetch-sequences` | Rebuilds with `REFETCH_SEQUENCES=1`: deletes and downloads again every `res/sequences/myco_*.fasta` and the `sequences.toml` `[[genome]]` outputs |
| `just references-lock` | Rebuilds with `UPDATE_REFERENCES_LOCK=1`: rewrites `res/sequences/references.lock` (checksums and entry counts of the embedded references) |
| `just golden-calls` | Rewrites the golden calls snapshot (see above); bump `ANALYSIS_VERSION` if calls moved |
| `just evidence` | Rewrites [EVIDENCE.md](EVIDENCE.md) (see above): its provenance header carries `REF_FINGERPRINT` and the `references.lock` digest, so a reference change moves it too |
| `just refs [subcommand] [args]` | Runs the `tb-refs` CLI: `check`, `update-gtdb`, `species-groups`, `amplicons` (downloads ~1,800 genomes), `export`, or `all` (default). Use `--dry-run` with `export` and `update-gtdb` first |
| `just tbdb-pin <commit>` | Pins the WHO catalogue to a tbdb commit: runs the `tbdbpin` example (downloads `mutations.csv`, rewrites `tbprofiler/tbdb.toml`), then `tbassocwr` (`filtered_mutations.csv`) |

Usual order after a reference change: `just refs export` (or `just refetch-sequences`) → review →
`just references-lock` → `just golden-calls` → `just evidence` → `just test`.

### Tickets

| Recipe | Does |
|---|---|
| `just board` | Compiles `scripts/board.rs` with `rustc` and rewrites `tickets/BOARD.md`; fails when a ticket has a mistake ([issue-tracker.md](agents/issue-tracker.md)) |
| `just board-test` | The tests of that script; `just test` does not include them |

### Lab SOPs

[sops.tsv](sops.tsv) indexes every lab protocol (SOP) the repository follows, with the revision its
document carries. The handbooks sit on a share reachable from lab PCs only, so this check is local,
like `just tbdb-check`: neither `just test` nor CI runs it.

| Recipe | Does |
|---|---|
| `just sop-check` | Compiles `scripts/sop_check.rs` with `rustc` and holds `docs/sops.tsv` against the share: fails, naming the row, when a document is gone or a newer revision sits beside it |
| `just sop-check-test` | The tests of that script; `just test` does not include them |

| Variable | Meaning | Default |
|---|---|---|
| `TB_SOP_DIR` | The handbooks' root; point it at a copy of the share to check off a lab PC | `X:\Diagnostik\Arbeitshandbuecher` |

A row whose `revision` is `-` (the `NZM <n>` research protocols and `32.54007`) carries no revision
in its file name, so only its existence is checked. The revision a document carries is read from its
file name's `-N` suffix; 32.50107 (*Dokumentation*) is the SOP that sets how the lab numbers its
revisions. `tb-refs/tests/sops.rs` holds each row's `revision` to its `path`, so a mismatch
`just sop-check` reports is the share's, not a typo in the index.

### Profiling (Linux)

| Recipe | Does |
|---|---|
| `just flamegraph` | `cargo flamegraph` of the release binary, opens `flamegraph.svg` (needs `cargo-flamegraph`) |
| `just heaptrack` | Heap profile with `cargo heaptrack` and the `release-with-debug` profile, opens `heaptrack_gui` |

### Packaging (Linux)

| Recipe | Does |
|---|---|
| `just install` | Installs the binaries, desktop file, metainfo, thumbnailer and icons under `rootdir`/`prefix` (default `/usr`) |
| `just install-applet` | Installs only the applet |
| `just uninstall` | Removes the installed binaries and thumbnailer file |
| `just vendor` / `just vendor-extract` | Packs the dependencies into `vendor.tar` / unpacks them |
| `just clean-vendor` / `just clean-dist` | Removes the vendored files / that plus `cargo clean` |

Windows releases are built by the `release-windows.yml` workflow, not by a recipe
([RELEASE.md](RELEASE.md)).

## 2. The tests

### By crate

| Crate | Command | What is tested |
|---|---|---|
| `tb-sequencing` | `cargo test -p tb-sequencing` | The AB1 analysis: parsing, alignment, species and resistance calls per gene, reports, caches, alignment PDFs, the golden calls and the references lock. No GUI build. Table per file in [SEQUENCING_TESTING.md §3](SEQUENCING_TESTING.md#3-how-the-tests-are-organised) |
| `cosmic-files` (app) | `cargo test -p cosmic-files` | File manager: `tab.rs` (sorting, selection, locations), `mime_app.rs`, `config.rs`, `localize.rs`, `thumbnailer.rs`, `app.rs`, `russh/`; sequencing side: `item/sequencing.rs` (preview), `sequencing/microsynth.rs`, `email_notify.rs`, `ntfy_notify.rs` |
| `tb-refs` | `cargo test -p tb-refs` | The reference generator, offline: input files (`tests/data.rs`), species groups, export; outputs compared byte for byte with `tb-refs/tests/golden/`. Also the SOP index (`tests/sops.rs`): every `source_file` of `primers.tsv` is a row of [`docs/sops.tsv`](sops.tsv), and each row's revision is the one its file name carries. `--all-features` also builds the `fetch`/`cli` code |

Filter by name: `cargo test -p tb-sequencing -- pnca`, `cargo test -p cosmic-files -- sequencing`.
List without running: append `-- --list`.

A plain `cargo test` at the root tests only the app package; use `just test` or `-p`.

### Ignored tests (run by name)

These need real servers, credentials or the lab's files and are skipped by default. **Never run
`cargo test -- --ignored` without a name filter**: it would include the test that sends a real
email.

| Test | Crate | How to run | Needs |
|---|---|---|---|
| `lab_identification_matches_keim` | tb-sequencing | `just lab-id-test` | `TB_LAB_ID_TEST_DIR` |
| `report_catalogue_verdicts_on_the_lab_set` | tb-sequencing | `just catalogue-verdict-count` | `TB_LAB_ID_TEST_DIR` |
| `write_mismatch_fasta` | tb-sequencing | `just lab-id-fasta` | A finished `lab_comparison.tsv` |
| `print_read_hits` | tb-sequencing | `just lab-id-hits "<file>"` | The lab's reads |
| `export_real_files` | tb-sequencing | `cargo test -p tb-sequencing -- export_real_files --ignored --nocapture` | `ALIGNMENT_AB1_DIR`, `ALIGNMENT_AB1_FILTER`, `ALIGNMENT_OUT_DIR` |
| `tbprofiler_live_container_db`, `tbprofiler_live_results_db` | app | `just tbdb-check` | `TB_SSH_HOST`, `TB_SCRIPT`, `TB_OUT_DIR`, SSH access |
| `smtp_login_with_saved_config` | app | `cargo test -p cosmic-files -- smtp_login --ignored --nocapture` | Saved email settings, SMTP password in keyring |
| `smtp_send_test_email` | app | `cargo test -p cosmic-files -- smtp_send_test_email --ignored --nocapture` | Same; **sends a real email** |
| `microsynth_live` | app | `cargo test -p cosmic-files -- microsynth_live --ignored --nocapture` | `MICROSYNTH_USER`, password in keyring, network |
| `selected_genomes_match_golden` | tb-refs | `cargo test -p tb-refs --features fetch -- --ignored` | Network (downloads 8 genomes from NCBI) |

Details and the PowerShell forms are in
[SEQUENCING_TESTING.md §6](SEQUENCING_TESTING.md#6-live-tests-opt-in).

### Snapshots that fail on purpose

Three tests fail when committed reference data change, so that every such change is reviewed:

| Test | Snapshot | Rewrite with |
|---|---|---|
| `references_lock_is_current` | `res/sequences/references.lock` | `just references-lock` |
| golden calls (`golden_calls.rs`) | `tb-sequencing/src/testdata/golden_calls.txt` | `just golden-calls` |
| `evidence_document_is_current` | [EVIDENCE.md](EVIDENCE.md) | `just evidence` |

Rewrite only after checking that the change is intended.

### Manual checks

- [TESTING.md](../TESTING.md): the file manager's manual QA checklist.
- Synthetic reads for checking the preview panes by eye:
  [SEQUENCING_TESTING.md §7](SEQUENCING_TESTING.md#7-manual-preview-check-with-synthetic-reads).

### CI

[ci.yml](../.github/workflows/ci.yml) runs the app's tests with no default features, default
features and all features, plus `cargo test -p tb-sequencing`, on Ubuntu; and fmt, clippy and the
offline tests of `tb-refs` on Windows. No ignored test runs in CI.
[docs.yml](../.github/workflows/docs.yml) publishes `cargo doc`. See
[SEQUENCING_TESTING.md §8](SEQUENCING_TESTING.md#8-continuous-integration).
