# The `tbprofiler/` folder and the WHO catalogue

<!-- read against the code: 2026-12-29 -->

`tbprofiler/` (at the workspace root) holds the WHO resistance catalogue the AB1 analysis embeds,
the commit it is pinned to, a derived list and working notes. The catalogue must be the one the
cluster's TB-Profiler uses, so that a sample's AB1 calls and its WGS results are graded against
the same catalogue version. §3 explains how the two are kept in sync.

| File | What it is | Read by |
|---|---|---|
| `mutations.csv` | Unchanged copy of [tbdb](https://github.com/jodyphelan/tbdb)'s `mutations.csv` (WHO catalogue v2 plus tbdb's own rows) at the pinned commit | The gene modules, at build time |
| `tbdb.toml` | The pin: full tbdb commit, its date, and the TB-Profiler release and container that ship it | `tb-sequencing/build.rs` (`TBDB_COMMIT`, `TBDB_DATE`) |
| `filtered_mutations.csv` | The "Assoc w R" rows of `mutations.csv`, for people | Nothing (written by `cargo run --example tbassocwr`; a test checks it is current) |
| `confidence.md` | Links to TB-Profiler, the WHO catalogue and its five confidence grades | Nothing |
| `transform.md` | Line-probe-assay mutations per drug in *E. coli*, H37Rv and HGVS notation | Nothing (worked out into `res/tb_ecoli_mapping.csv`) |
| `report.txt` | The lab's German LPA report text, with the HGVS names found for each band and the ones missing from the catalogue | Nothing (background for `res/tb_ecoli_mapping.csv`) |

The sample TB-Profiler reports that used to sit here are now test fixtures in
`tb-sequencing/src/testdata/tbprofiler/` (§4).

## 1. `mutations.csv`: the WHO catalogue

Columns: `Gene, Mutation, type, drug, original_mutation, confidence, source, comment`. About
48,300 rows come from `WHO catalogue v2` and about 1,000 from `tbdb` (literature). The
`confidence` values are the WHO grades, strongest first: `Assoc w R`, `Assoc w R - Interim`,
`Uncertain significance`, `Not assoc w R - Interim`, `Not assoc w R` (`confidence_rank` in
[tb_data.rs](../tb-sequencing/src/tb_data.rs)). Rows without a confidence are ignored.

All readers use `include_str!("../../tbprofiler/mutations.csv")`, so the file is compiled into
the binary and need not ship with the app:

| Module | Rows read | Used for |
|---|---|---|
| [pnca.rs](../tb-sequencing/src/pnca.rs) | `pncA` SNPs (per-position nt/aa maps) and specific indels | Pyrazinamide calls; the catalogue grid page of the pncA alignment PDF |
| [rpob.rs](../tb-sequencing/src/rpob.rs) | `rpoB` (`RPOB_RIF_SITES`, incl. the RRDR rule rows) | Rifampicin calls for the Mtb rpoB regions |
| [rrs_mtb.rs](../tb-sequencing/src/rrs_mtb.rs) | `rrs` | Aminoglycoside calls at H37Rv 1401/1402/1403/1483/1484 |
| [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs) | `rrl` | Linezolid calls |
| [tb-sequencing/build.rs](../tb-sequencing/build.rs) | Whole file (hash) | `REF_FINGERPRINT` and `res/sequences/references.lock`: a catalogue change re-analyses every cached AB1 file ([CACHE.md](CACHE.md)) |

The TB-Profiler results view (`*.results.json` from the cluster, see [SSH.md](SSH.md)) does not
grade anything itself: the reports carry each variant's grade from the tbdb TB-Profiler ran with.
The *E. coli* numbering it shows comes from `res/tb_ecoli_mapping.csv`.

## 2. The pin: `tbdb.toml`

```toml
commit = "0a909094bb3e9f48919d38b37028a0fb95dc26ad"
date = "2025-08-05"
tb_profiler = "6.6.6"
container = "quay.io/biocontainers/tb-profiler:6.6.6--pyhdfd78af_0"
```

`tb-sequencing/build.rs` (`export_tbdb_pin`) reads it and exports `TBDB_COMMIT` and `TBDB_DATE`.
A missing file or a commit that is not a full SHA fails the build. In code:

- `tb_data::TBDB_COMMIT` and `TBDB_DATE`; `tbdb_commit_short(n)` gives the short form, which
  the pncA PDF's catalogue note shows.
- `DbVersion::matches_embedded()` tells whether a TB-Profiler report was made with the pinned
  commit (`commits_match`: one commit is a prefix of the other, at least 7 digits; reports
  carry 8).

## 3. Keeping the cluster and the app in sync

**The cluster defines the version.** The Slurm job script (`TBConfig::script_path`, today
`…/PRJEB57919/scripts/tbprofiler.sh`) runs `tb-profiler profile` in an Apptainer image of the
TB-Profiler biocontainer (`container_path=…/singu/tb-profiler_6.6.6.sif`). That image ships a
built tbdb; `tb-profiler list_db` in it reports `tbdb 0a909094`. The app follows that commit.
It doesn't pin the cluster to a catalogue of its own, which would mean building a tbdb into a
shared folder and changing the job script.

Three things catch drift:

1. **Live check** (`just tbdb-check`): two `#[ignore]` tests in
   [russh/client.rs](../src/russh/client.rs) (`tbdb_sync`) log in to the cluster with the app's
   SSH code. One reads the job script, runs `tb-profiler list_db` in its container and compares
   the tbdb commit with the pin. The other reads the newest `<out_dir>/results/*.results.json`
   over SFTP and compares its `pipeline.db_version.commit`. Run it after any change to the job
   script or container (how: [SEQUENCING_TESTING.md](SEQUENCING_TESTING.md#6-live-tests-opt-in)).
2. **In the app**: a report whose commit isn't the pinned one shows a red line under
   `DB: tbdb (…)` (`seq-tbdb-mismatch`), and `read_remote_json` logs a warning once per file.
3. **Offline tests** (`cargo test -p tb-sequencing`, in CI): the cluster's 6.6.6 report must
   match the pin, and every variant in it must have the same grade in `mutations.csv`.

When the cluster gets a new container, follow
[MAINTENANCE.md](MAINTENANCE.md#update-the-who-catalogue-tbdb-mutationscsv): `just tbdb-check`
names the new commit, `just tbdb-pin <commit>` (example `tbdbpin`) downloads that commit's
`mutations.csv`, rewrites `tbdb.toml` and regenerates `filtered_mutations.csv`, then review the
diff and run the tests.

History: until 2026-12-16 the app embedded tbdb `618cf0f` (2026-03-11), 10 commits newer than the
cluster's `0a909094`. The only difference in the catalogue was two rpoB rule rows,
`disruptive_inframe_{deletion,insertion}_c.1276_1356` ("Assoc w R - Interim"). 0a909094 has the
`conservative_inframe_*` rows with the same grade, so no AB1 call changed.

## 4. Test fixtures

`tb-sequencing/src/testdata/tbprofiler/` holds TB-Profiler reports of the public ENA run
ERR10610040 (lineage 2, rpoB S450L, rpsL K88R, inhA c.-777C>T, embB M306V):

- `ERR10610040.6.3.0.results.json` (and a `.short` copy for reading): TB-Profiler 6.3.0, tbdb
  `72ef6fa`. It has no `tb-profiler-version` field, which `DbVersion` therefore defaults.
- `ERR10610040.6.6.6.results.json`: the same sample run on the cluster with TB-Profiler 6.6.6,
  tbdb `0a909094`, schema 2.0.0.

The tests in `tb_data.rs` parse both, check the commit handling, and compare the 6.6.6 grades
with `mutations.csv`.
