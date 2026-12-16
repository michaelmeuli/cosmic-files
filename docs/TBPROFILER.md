# The `tbprofiler/` folder

`tbprofiler/` (at the workspace root) holds the WHO resistance catalogue the AB1 analysis embeds,
plus reference material collected while building the TB-Profiler integration. Only one file,
`mutations.csv`, is read by the program; the rest are notes, samples and a derived list.

| File | Size | What it is | Used by the program? |
|---|---|---|---|
| `mutations.csv` | 49,330 rows | Unchanged copy of [tbdb](https://github.com/jodyphelan/tbdb)'s `mutations.csv` at commit `618cf0f` (WHO catalogue v2 + tbdb's own rows) | **Yes**, embedded at build time |
| `filtered_mutations.csv` | 281 rows | The `confidence = Assoc w R` rows of `mutations.csv` | No (written by `examples/tbassocwr.rs`) |
| `ERR10610040.results.json` | 3,725 lines | A full TB-Profiler 6.3.0 report (tbdb `72ef6fa`, lineage 2, East-Asian) | No (sample of the format `tb_data.rs` reads) |
| `ERR10610040.results.short.json` | | The same report cut down for reading | No |
| `confidence.md` | | Links to TB-Profiler, the WHO catalogue and its five confidence grades | No |
| `transform.md` | | Line-probe-assay mutations per drug in *E. coli*, H37Rv and HGVS notation | No (worked out into `res/tb_ecoli_mapping.csv`) |
| `report.txt` | | The lab's German LPA report text (GenoType strips), with the HGVS names found for each band and the ones missing from the catalogue | No (background for `res/tb_ecoli_mapping.csv`) |

## 1. `mutations.csv` — the WHO catalogue

Columns: `Gene, Mutation, type, drug, original_mutation, confidence, source, comment`.
48,334 rows come from `WHO catalogue v2`, 996 from `tbdb` (literature). The `confidence` values
are the WHO grades, strongest first: `Assoc w R`, `Assoc w R - Interim`, `Uncertain significance`,
`Not assoc w R - Interim`, `Not assoc w R`. Rows without a confidence are ignored.

### Who reads it

All readers use `include_str!("../../tbprofiler/mutations.csv")`, so the file is compiled into
the binary; nothing reads it at run time and it need not ship with the app.

| Module | Rows read | Used for |
|---|---|---|
| [pnca.rs](../tb-sequencing/src/pnca.rs) | `pncA` SNPs (per-position nt/aa maps) and specific indels | Pyrazinamide calls; the catalogue grid page of the pncA alignment PDF |
| [rpob.rs](../tb-sequencing/src/rpob.rs) | `rpoB` (`RPOB_RIF_SITES`, incl. the RRDR rule rows) | Rifampicin calls for the Mtb rpoB regions |
| [rrs_mtb.rs](../tb-sequencing/src/rrs_mtb.rs) | `rrs` | Aminoglycoside calls at H37Rv 1401/1402/1403/1483/1484 |
| [rrl_mtb.rs](../tb-sequencing/src/rrl_mtb.rs) | `rrl` | Linezolid calls |
| [tb-sequencing/build.rs](../tb-sequencing/build.rs) | whole file (hash) | Part of `REF_FINGERPRINT`, so a catalogue change re-analyses every cached AB1 file ([CACHE.md](CACHE.md)) |

`pnca::CATALOGUE_TBDB_COMMIT` (`"618cf0f"`) names the commit on the pncA PDF and must be updated
with the file.

### Not used for TB-Profiler results

The TB-Profiler JSON view (`tb_data.rs`, `*.results.json` from the SSH/Slurm jobs, see
[SSH.md](SSH.md)) does **not** use this file: those reports already carry each variant's
confidence from the tbdb version TB-Profiler ran with. The *E. coli* numbering shown there comes
from `res/tb_ecoli_mapping.csv`, not from `tbprofiler/`.

### Updating it

Follow [MAINTENANCE.md](MAINTENANCE.md#update-the-who-catalogue-tbdb-mutationscsv): download the
file of a tbdb commit over ours (never edit by hand), review the `pncA`/`rpoB`/`rrs`/`rrl` diff,
check the confidence grades with `cargo run --example tbgetconfidencetypes`, regenerate
`filtered_mutations.csv`, run the tests, bump `ANALYSIS_VERSION` if a call can change, and update
`CATALOGUE_TBDB_COMMIT` and [RESISTANCE.md](RESISTANCE.md#2-per-gene).

## 2. The other files

- **`filtered_mutations.csv`** — produced by `cargo run --example tbassocwr`. A quick list of the
  281 "Assoc w R" rows for people, not code. It matches the current `mutations.csv` (checked
  2026-12-16).
- **`ERR10610040.results*.json`** — a real TB-Profiler report used when writing the `TbProfilerResult`
  types in `tb_data.rs`. Note that it was made with tbdb `72ef6fa` (July 2024), older than the
  embedded catalogue. No test loads it.
- **`confidence.md`, `transform.md`, `report.txt`** — working notes from mapping the lab's
  line-probe-assay report to HGVS names; their outcome is `res/tb_ecoli_mapping.csv`.

## 3. Summary

The app (more exactly the `tb-sequencing` crate) uses `tbprofiler/mutations.csv`: removing or
changing it changes the pncA, Mtb rpoB, Mtb rrs and Mtb rrl resistance calls and invalidates the
disk cache. Everything else in the folder is documentation, sample data or a derived list and can
be changed without affecting the build.
