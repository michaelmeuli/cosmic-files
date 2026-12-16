# Maintenance checklists

Steps for the changes that come up most often. Each list names what is easy to forget.

## Always: cached results and tests

Cached results are not recomputed just because the code changed. **Raise `ANALYSIS_VERSION`**
([batch.rs](../tb-sequencing/src/batch.rs)) whenever an edit changes hits, species or calls, and add
a line for the new version to the history in its doc comment. That covers changes to:

- quality or alignment thresholds, anchors, primers;
- how pools are built;
- species groups, tie handling, species naming;
- verdict rules or catalogues;
- the file name parser, when only `sample_id` changes. A changed gene label invalidates a record
  by itself.

Changes to the embedded reference data alone need no bump: `tb-sequencing/build.rs` hashes it into
`REF_FINGERPRINT` (all of `res/sequences/*.fasta`, the `erm41`, `hsp65`, `pnca`, `references`,
`rpob`, `rrl`, `rrs` folders, the ntm-db `variants.csv` files and `tbprofiler/mutations.csv`),
and the disk cache drops records written with another fingerprint. Still add a history line to
`ANALYSIS_VERSION`'s doc comment when a reference change matters for the calls.

The first scan after the change re-aligns every file; expect it to take minutes.

Run the tests:

```bash
cargo test -p tb-sequencing                 # the analysis
cargo test -p cosmic-files -- sequencing    # the app side (preview, Microsynth, email)
```

The tests are inline in each module. They cover alignment, trimming, anchor calls, resistance
verdicts and real file names (`routine_corpus` in `ab1_filename.rs`).

When you change a value, also update [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md).

## Refresh the NCBI references

1. Make sure `NCBI_API_KEY` is set and the ntm-db submodule is checked out.
2. Run `just refetch-sequences` (a build with `REFETCH_SEQUENCES=1`): it deletes every
   `res/sequences/myco_*.fasta` and `sequences.toml` `[[genome]]` output, downloads them again
   and re-adds the `[[append]]` and ntm-db entries. To refresh a single file, delete it and
   rebuild instead; files are otherwise downloaded only when missing or empty.
3. Read the warnings. A failed bulk download stops the build (`git restore res/sequences`
   recovers); a failed single entry from `sequences.toml` only prints a
   `fetch_myco: failed to fetch` warning.
4. Compare the number of `>` lines with the committed file (`git diff --stat res/sequences/`).
5. Run the tests, review the diff and commit the new files. Cached results are re-analysed by
   themselves (`REF_FINGERPRINT`); no `ANALYSIS_VERSION` bump is needed.

Background and pitfalls: [NCBI.md](NCBI.md#5-pitfalls).

## Update the GTDB amplicons

1. `just refs export --dry-run` (see [REFERENCES.md](REFERENCES.md#updating-them)).
2. Run it without `--dry-run`.
3. Check `references/MANIFEST.txt` for the commit and inputs.
4. Rebuild, run the tests, review the diff, commit (`REF_FINGERPRINT` invalidates the cache).

Never edit or copy files in `res/sequences/references/` by hand. Primers, primer pairs and
species groups are edited in `cosmic-refs/data/`.

## Use another amplicon file for an existing gene

1. Make sure the file is in `references/` (`just refs export` writes it; a new primer pair goes
   into `cosmic-refs/data/amplicons.tsv` first, see [REFERENCES.md](REFERENCES.md#4-how-the-gtdb-references-are-built)).
2. Add it to the gene's `REF_AMPLICON_*` constant in [lib.rs](../tb-sequencing/src/lib.rs).
3. Update the tables in [REFERENCES.md](REFERENCES.md#2-which-target-uses-which-references) and
   [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md#6-embedded-reference-data).
4. Raise `ANALYSIS_VERSION`.

## Change the file name rules

1. Edit `ab1_filename.rs`. Check the rule order, since an earlier rule hides a later one.
2. Add real file names to its tests and run `cargo test -p cosmic-files -- ab1_filename`.
3. If only `sample_id` changes, raise `ANALYSIS_VERSION`.
4. Update [FILENAME_PARSING.md](FILENAME_PARSING.md) and the table in
   [PREVIEWS.md](PREVIEWS.md#1-which-pane-is-shown).

## Add a gene or assay

1. `Ab1Gene` variant and its `label()` in `ab1_filename.rs`, plus the file name rule.
2. A module `tb-sequencing/src/<gene>.rs` with `identify_sequence_<gene>`, its reference pool
   (`ref_pool`) and any calls. Keep NCBI and GTDB apart.
3. The `REF_*` constants in `mod.rs`.
4. The arm in `batch::align_ab1`, and the `species_call` rule if the naming differs.
5. If it has calls: a field in `SusceptibilityCalls` and `SeqIdHit`, its place in
   `susceptibility_from_hits`, the CSV columns (append them at the end, so column positions
   stay stable) and the PDF "Calls" text.
6. The `Item` predicate and the preview pane in [item/sequencing.rs](../src/item/sequencing.rs),
   and the branch in `App::sequence_view` ([app.rs](../src/app.rs)). The **TB Lab genes** menu
   lists every `Ab1Gene`, so check that its label reads well there.
7. Raise `ANALYSIS_VERSION`, add tests.
8. Update [SEQUENCING.md](SEQUENCING.md#2-genes-and-what-they-give), [PREVIEWS.md](PREVIEWS.md),
   [RESISTANCE.md](RESISTANCE.md), [REFERENCES.md](REFERENCES.md),
   [SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md), [REPORTS.md](REPORTS.md) and
   [SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md#1-module-map).

## Update the WHO catalogue (tbdb `mutations.csv`)

`tbprofiler/mutations.csv` is an unchanged copy of tbdb's `mutations.csv`, embedded at build time
by pnca.rs, rpob.rs, rrs_mtb.rs and rrl_mtb.rs. Never edit it by hand.

1. Pick the tbdb commit (full SHA from <https://github.com/jodyphelan/tbdb/commits>) and download
   its file over ours:

   ```bash
   curl -fsSL -o tbprofiler/mutations.csv \
     https://raw.githubusercontent.com/jodyphelan/tbdb/<sha>/mutations.csv
   ```

   For example `618cf0ff5f22886971bd437929d2c49defa6c7bf`, the current copy.
2. Review `git diff tbprofiler/mutations.csv`. Only the `pncA`, `rpoB`, `rrs` and `rrl` rows are
   read. Changes to the `comment` column don't matter. New kinds of rows (such as the rpoB rule
   rows `disruptive_inframe_{deletion,insertion}_c.1276_1356` in `618cf0f`) or new mutation
   notation may need parser work in the gene module: check that each new row is picked up.
3. Set `TBDB_COMMIT` in `examples/tbgetconfidencetypes.rs` and run
   `cargo run --example tbgetconfidencetypes`. Every confidence value it prints must be ranked in
   `confidence_rank` ([tb_data.rs](../tb-sequencing/src/tb_data.rs)).
4. Regenerate `tbprofiler/filtered_mutations.csv`: `cargo run --example tbassocwr`.
5. Run the sequencing tests (some rpob.rs tests read the catalogue directly).
6. Raise `ANALYSIS_VERSION` if any call can change. If none can (e.g. only comments changed, or
   a new row has the same grade as an existing one), leave it and say why in the commit message.
7. Update the commit and its date in [RESISTANCE.md](RESISTANCE.md#2-per-gene), and the short
   commit in `pnca::CATALOGUE_TBDB_COMMIT` (named on the pncA PDF's catalogue page).
8. Commit with the old and new tbdb commit and a per-gene summary of what changed.

## Change a resistance rule or catalogue

1. Edit the module (see [RESISTANCE.md](RESISTANCE.md) for which one).
2. If a `DESC_*` string or species name is involved: those are compared exactly, so check every
   use.
3. Raise `ANALYSIS_VERSION`, add a test with the new case.
4. Update [RESISTANCE.md](RESISTANCE.md).

## Change the cache layout

1. A change to the SQLite table layout needs a higher `SCHEMA_VERSION`
   ([disk_cache.rs](../tb-sequencing/src/disk_cache.rs)); a database with another version is
   recreated.
2. A change to the stored record (`SampleSusceptibilityRecord`, `SeqIdHit`) needs serde defaults
   for old rows, or a higher `ANALYSIS_VERSION`.
3. Update [CACHE.md](CACHE.md).
