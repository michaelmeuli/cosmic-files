# TB Explorer

A file manager for the laboratory's mycobacterial Sanger reads: a fork of
[cosmic-files](https://github.com/pop-os/cosmic-files), System76's COSMIC file manager, with an
AB1 analysis module added. Executable `tb-explorer`, app ID `io.github.michaelmeuli.TbExplorer`.

Select an `.ab1` file and the **Sequence analysis** page identifies the species and calls
macrolide, aminoglycoside, rifampicin, pyrazinamide and linezolid resistance from the
chromatogram. A scan of the whole folder writes a susceptibility report (CSV and PDF), one
identification per sample, per-read alignment PDFs, and an email when new files arrive. The file
manager itself keeps its tabs, SSH/SFTP browsing and file operations, and can run TB-Profiler
jobs on a Slurm cluster.

## Documentation

**[docs/README.md](docs/README.md) is the index** — what the module does, how to configure it,
how to read each report, which references a call rests on, and how to change the code. The pages
most people want first:

| | |
|---|---|
| What happens to a read | [docs/SEQUENCING.md](docs/SEQUENCING.md) |
| Settings and output files | [docs/CONFIGURATION.md](docs/CONFIGURATION.md) |
| Reading the report columns | [docs/AB1_REPORT_CALLS.md](docs/AB1_REPORT_CALLS.md) |
| How a resistance verdict is reached | [docs/RESISTANCE.md](docs/RESISTANCE.md) |
| Where the references come from | [docs/REFERENCES.md](docs/REFERENCES.md), [docs/NCBI.md](docs/NCBI.md) |
| Remote servers and TB-Profiler jobs | [docs/SSH.md](docs/SSH.md) |
| Releasing the Windows `.exe` | [docs/RELEASE.md](docs/RELEASE.md) |

Code documentation: `cargo doc --document-private-items --open`.

## Build and run

Clone with submodules (`res/sequences/ntm-db` is one) and set `NCBI_API_KEY`: `build.rs`
requires it even though the reference files are committed and a normal build downloads nothing —
see [docs/NCBI.md](docs/NCBI.md).

```bash
just build-release   # or: just build-debug
just run             # release build, with debug logging
just test            # cosmic-files + tb-sequencing
just check           # clippy, all features
```

`just run` needs a Unix shell (it sets the environment with `env`); on Windows, in PowerShell
on branch `tbprofiler`:

```powershell
$env:RUST_LOG="info"; cargo run
```

SSH connections need a key pair; password and keyboard-interactive login are not supported
([docs/SSH.md](docs/SSH.md)).

## Where the data come from

The reference sequences and the mutation catalogues are not written by hand. How each file is
built, queried and curated is in [docs/NCBI.md](docs/NCBI.md) (the NCBI fetches),
[docs/REFERENCES.md](docs/REFERENCES.md) (the GTDB amplicons, the species groups and the
`cosmic-refs` generator) and [docs/TBPROFILER.md](docs/TBPROFILER.md) (the WHO catalogue and how
it is pinned to the cluster's TB-Profiler). The published work behind every target, numbering
system and species label is listed in [docs/PAPERS.md](docs/PAPERS.md).

Upstream projects and data sources:

- [ntm-db](https://github.com/pathogen-profiler/ntm-db) — the NTM resistance catalogue
  (`variants.csv` per species) and the full-length reference genes, vendored as a submodule.
- [TB-Profiler](https://github.com/jodyphelan/TBProfiler) and
  [tbdb](https://github.com/jodyphelan/tbdb) — the *M. tuberculosis* catalogue, pinned to the
  commit of the cluster's container.
- [WHO catalogue of mutations in *Mycobacterium tuberculosis* complex, 2nd ed.](https://www.who.int/publications/i/item/9789240082410)
- [The INSDC `type_material` qualifier](https://pmc.ncbi.nlm.nih.gov/articles/PMC4383940/) — what
  ties a reference sequence to a type strain, and the filter the NCBI fetches use.
- [GTDB](https://gtdb.ecogenomic.org/) — the species representatives the amplicon references are
  cut from.
- [A web-accessible database of hsp65 sequences from *Mycobacterium* reference strains](https://europepmc.org/article/pmc/pmc3122750)
- [*Mycobacteroides abscessus* subsp. *bolletii* BD, WGS project](https://www.ncbi.nlm.nih.gov/nucleotide/AHAS00000000)
  — the IMM reference.

## TB-Profiler confidence values

The catalogue grades every variant; `tb_data::confidence_rank` orders them, and a read is called
resistant only by a grade ranking below `RESISTANT_RANK_BELOW` (2), i.e. "Assoc w R" or
"Assoc w R - Interim":

| Rank | Confidence |
|---|---|
| 0 | Assoc w R |
| 1 | Assoc w R - Interim |
| 2 | Uncertain significance |
| 3 | Not assoc w R - Interim |
| 4 | Not assoc w R |

`cargo run --example tbgetconfidencetypes` downloads the catalogue at the pinned commit and
lists the grades it actually uses.
