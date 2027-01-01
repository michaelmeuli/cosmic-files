# What the test suite actually covers, per area

Status: done
Priority: high
Type: task

## Question

What do the 415 `tb-sequencing` tests and the 98 app tests actually cover, area by area, and what
do they leave untouched?

[SEQUENCING_TESTING.md](../../../docs/SEQUENCING_TESTING.md) §3 answers this per *file*, in prose
written by hand, and §9 lists what is not covered. Neither has been checked against the suite since
it grew, and both are the input every later ticket needs: ticket 02 cannot say what is verified per
gene without it, and ticket 03 cannot judge which claims are worth pinning.

This is a survey, not a decision. Produce the facts; the decisions hang off them.

- Enumerate the tests per module and what each asserts, closely enough to tell a *frame* test
  (the reference matches the catalogue) from a *call* test (a mutated read gets the right verdict)
  from a *plumbing* test (serde, caching, filename parsing).
- Name, per gene, which drugs have a call test and which have none.
- Say which tests run on reads cut from the reference sequences (all of them, as far as §9 claims)
  and which on anything else — the synthetic AB1 fixtures of `batch.rs` and `indel_trace.rs`, the
  golden-calls snapshot, the `tb-refs` golden outputs.
- List what §3 and §9 claim that the suite does not bear out, and what the suite covers that
  neither mentions.

## Answer

Surveyed 2026-12-27 against commit bec72e93. Test counts are exact, from
`cargo test -p <crate> --lib -- --list`; the classification into frame, call and plumbing comes from
reading the test bodies. Every per-category count below was taken by enumerating the tests of that
module, and each row's categories sum to the module's total.

### 1. How many tests there are

| Crate | Listed | Run by default | Ignored |
|---|---|---|---|
| `tb-sequencing` | 426 | 422 | 4 |
| `cosmic-files` | 103 | 98 | 5 |
| `tb-refs` | 81 | 81 | 0 (its network tests are a `fetch` feature, not `#[ignore]`) |

The ticket's "415 and 98" is now 426 and 98. The nine ignored tests are
`alignment_pdf::tests::export_real_files`, the three of `sample_summary::lab_comparison`, the two
`russh::client::tbdb_sync` SSH tests, `smtp_login_with_saved_config`, `smtp_send_test_email` and
`microsynth_live`.

Of the app's 103, the `sequencing` filter selects 30: 11 in `item/sequencing.rs` and 19 in
`src/sequencing/` (12 Microsynth, 5 email, 2 ntfy). `scan::ab1_samples` (1) and
`app::ab1_scan_slot_tests` (2) also belong to the analysis but the filter does not reach them.

### 2. Tests per module: frame, call, plumbing

Three kinds, as the ticket asks. A **frame** test checks that the reference and the catalogue agree
— the wild-type base or residue the catalogue names is the one the reference carries at the
position the code computes. A **call** test runs a read through the analysis and checks the
resulting calls and verdict. A **plumbing** test covers serde, caching, filenames, files and text.
Two further kinds do not fit those three and are counted apart: **pool** tests (which references are
in a gene's pool, and that GTDB amplicons carry no calls) and **identification** tests (species
naming), which for the identification genes are the whole point.

The eight catalogue-CDS genes, all sharing `catalogue_cds.rs`:

| Module | Tests | Frame | Call | Pool | Plumbing / text |
|---|---|---|---|---|---|
| `pnca.rs` | 31 | 7 | 14 | — | 10 |
| `rv0678.rs` | 11 | 2 | 8 | 1 | — |
| `inha.rs` | 10 | 1 | 7 | 1 | 1 |
| `katg.rs` | 9 | 1 | 6 | 2 | — |
| `ddn.rs` | 8 | 1 | 6 | 1 | — |
| `etha.rs` | 7 | 1 | 5 | 1 | — |
| `embb.rs` | 7 | 3 | 3 | 1 | — |
| `atpe.rs` | 6 | 1 | 4 | 1 | — |

pncA carries the engine's shared behaviour: HGVS labelling, codon translation, mixed and unresolved
basecalls, indel matching against the catalogue's own rows, serde of a stored call, and the
start-codon rules. The other seven test their own frame and a handful of their own calls and lean
on pncA for the rest. `embb.rs` is the only one that walks every graded catalogue row and asserts
each was placed (`every_resistance_row_placed`, 13 rows); the others assert one named site and a
lower bound on the map sizes (`CATALOGUE.aa.len() > 300`).

The remaining gene modules:

| Module | Tests | Frame | Call | Pool | Ident. | Other |
|---|---|---|---|---|---|---|
| `rpob.rs` | 22 | 4 | 10 | 4 | 2 | 2 text |
| `rrs_mtb.rs` | 16 | 3 | 11 | — | — | 2 |
| `rrl_mtb.rs` | 14 | 2 | 9 | — | — | 3 |
| `rrs.rs` | 13 | 2 | 6 | — | 4 | 1 label |
| `hsp65.rs` | 9 | — | — | 3 | 3 | 3 primer trimming |
| `rrl.rs` | 8 | 1 | 5 | — | — | 2 report/drawing |
| `erm41.rs` | 7 | 1 | 4 | — | — | 2 |
| `rrs3end.rs` | 6 | — | 1 | — | 3 | 2 drawing |

`hsp65.rs` has no call tests because hsp65 makes no calls; `rrs3end.rs` has one, since its
aminoglycoside calls are `rrs.rs`'s and are tested there.

Everything else is plumbing, identification or drawing:

| Module | Tests | What they are |
|---|---|---|
| `batch.rs` | 59 | 25 species naming (groups, ties, *M. avium*, position 403, rpoB MAC, genus-only, short and weak hits, the no-species assays), 9 the single-base gap trace end to end, 5 file and path helpers, 5 report filters and CSV cells, 3 poor reads, 3 read warnings, 3 cache preload and memory cache, 2 the combined verdict, 2 per-source truncation, 1 the scan index, 1 helper |
| `lib.rs` | 44 | 11 alignment end-trimming, 6 report and PDF text, 5 IUPAC scoring and identity, 3 reference pools and feeds, 3 FASTA headers, 3 the cache filter `retain_cacheable`, 3 best-SNP-hit choice, 2 ABIF parsing, 2 per-source truncation, 2 species groups, and one each for serde, hit sorting, the *E. coli* label and `references_lock_is_current` |
| `sample_summary.rs` | 18 + 7 | 18 the identification algorithm per sample (discordance, refining gene, MTBC resistance cultures, flags, PDF/CSV); 7 in `lab_comparison`, of which 3 are the ignored live ones and 4 parse the lab's own call strings |
| `alignment_pdf/` | 21 + 11 + 4 + 2 | `site_tests` 21 (which sites each gene flags, amplicon location, primer location), `tests` 11 (export paths, year subfolders, overwriting, concurrency, German), `msa` 4, `trace` 2 |
| `disk_cache.rs` | 14 | Round trip, staleness, version and fingerprint misses, pruning, corruption, concurrency |
| `indel_trace.rs` | 15 | Peak spacing: supported gaps, compressions, runs of one base, changing mobility, poor flanks, short traces |
| `ab1_filename.rs` | 12 | Lab numbers, gene dispatch, rpoB regions, primers, the real-name corpus |
| `tb_data.rs` | 8 | TB-Profiler JSON, the pinned tbdb, grade ranking, `filtered_mutations.csv` |
| `mixed_trace.rs` | 6 | The whole-read second-peak check: threshold, Q20 window, read ends, shoulders |
| `report_outbox.rs` | 6 | What a scan sends and attaches |
| `kansasii_align_pdf.rs` | 8 | Projection of hits onto the read, orientation, status, PDF build |
| `blast.rs` | 3 | URL, POST page, non-AB1 rejection |
| `localize.rs` | 3 | German completeness, `de-CH` fallback and ß |
| `golden_calls.rs` | 1 | The 36-case snapshot |

### 3. Per gene, which drugs have a call test

A drug is "asserted" only where a test checks that the drug's name appears in the call or the
statement.

| Gene | Drugs its calls can name | Asserted | Not asserted |
|---|---|---|---|
| pncA | pyrazinamide | pyrazinamide | — |
| inhA | isoniazid, ethionamide | both (`promoter_c_minus_777_t_is_resistant`) | — |
| katG | isoniazid | isoniazid | — |
| Rv0678 | bedaquiline, clofazimine | bedaquiline | **clofazimine** |
| atpE | bedaquiline | bedaquiline | — |
| ethA | ethionamide | ethionamide | — |
| ddn | delamanid, pretomanid | delamanid | **pretomanid** |
| embB | ethambutol | ethambutol | — |
| rpoB (Mtb) | rifampicin | rifampicin | — |
| rrs (Mtb) | amikacin, capreomycin, kanamycin | all three (`interim_drugs_are_marked`) | — |
| rrl (Mtb) | *none — see below* | n/a | n/a |
| rrs (NTM) | amikacin | amikacin | — |
| rrl (NTM) | macrolides | macrolides | — |
| erm(41) | *none — see below* | n/a | n/a |

Four facts behind that table:

- **rrl Mtb and erm(41) never name a drug.** For rrl Mtb, `linezolid` is a *selector*: `linezolid_rows`
  filters the catalogue by `drug == "linezolid"` and the call tag then reads
  `G2814T (WHO interim, protocol 32.43604)`. erm(41) reports position 28 and a susceptibility
  boolean. In both the drug is carried by the pane heading, not the call, so there is nothing for a
  test to assert — not a gap.
- **`clofazimine` and `pretomanid` appear nowhere in the test suite**, only in doc comments. Both
  are real output: the catalogue grades 57 clofazimine rows under Rv0678, and ddn's pretomanid
  grading comes **only** through the loss-of-function classes (`frameshift_variant`, `stop_gained`,
  `start_lost`), so a pretomanid call can only ever arise from a LoF call. ddn's two LoF tests do
  produce it and assert `"delamanid"`, passing over the pretomanid half of the same string.
- **rrs Mtb cannot report streptomycin.** The catalogue's streptomycin rows are at n.514, n.517 and
  n.878; the app calls only 1401, 1402, 1403, 1483 and 1484, so the 212 bp product never reaches
  them. The drug is in the catalogue but out of the assay.
- **ntm-db carries rows the app does not read.** Across its five `variants.csv` files: rpoB
  rifampicin (14 rows), folP1 dapsone (7), gyrA fluoroquinolones (4), erm(39) macrolides (1). Only
  rrl (45) and rrs (27) macrolide and amikacin rows and erm(41) are loaded, and only for
  *M. abscessus*, *M. avium* and *M. intracellulare* — the *M. fortuitum* and *M. leprae* files are
  not included at all. NTM rpoB reads therefore get a species call and no resistance call. gyrA is
  ticket mtbc-assays/04; the rest belong to misc/02.

**No reverse-strand call test exists for seven of the eight CDS genes.** Counting
`reverse_complement`/`is_reverse` in each test module: pncA 7, rpoB 6, rrs 9, rrl 7, rrs3end 6,
rrl_mtb 5, rrs_mtb 4, hsp65 4, erm41 2 — and inhA, katG, Rv0678, atpE, ethA, ddn, embB **0**. The
orientation choice is one shared code path (`catalogue_cds.rs:1530`), which pncA's tests exercise, so
the risk is confined to each gene's own frame under a reverse alignment. §5 nonetheless prescribes
"both strands" for every new call, so the seven genes added since pncA do not meet the document's
own rule.

### 4. What the tests actually run on

The ticket's premise is nearly right but not exactly: §4, not §9, is where the claim lives, and it
says "**Most** call tests take an embedded reference", which holds. Six provenances:

1. **Reads cut from the embedded references** — every call test of every gene module, plus the
   species-naming tests of `batch.rs` and `hsp65.rs`. Helpers `amplicon`, `product_read`,
   `core_read`, `mutated`, `set_codon`, `edited`, `read`. This is the bulk of the suite.
2. **Hand-built structs** — `SeqIdHit`, `GappedAlignment` or a call struct made directly, where only
   the logic after alignment matters: `test_is_susceptible_pnca`, the `truncate_per_source` and
   `retain_cacheable` tests, most of `sample_summary.rs`, the trim-alignment tests.
3. **Synthetic AB1 files** — seven constructions through the `abif` helper, no more: three in
   `lib.rs` (ABIF parsing, damaged headers), two in `batch.rs` (one a bare read for poor-read and
   scan tests, one with `PLOC` peak positions for the gap-trace check), two in
   `src/item/sequencing.rs` (`read_ab1`). The ticket names `indel_trace.rs` here, but that module
   builds `Ab1Channels` structs in memory (`even_trace`, `widen`) and never writes a file — synthetic
   *traces*, not synthetic AB1.
4. **The golden snapshot** — `testdata/golden_calls.txt`, 36 cases, reads cut from the committed
   references and run through `hits_for_read` → `record_from_hits` → `ab1_csv_row`. Every gene has
   at least one case; the resistance genes have a wild-type and a mutant case each. Not covered by
   any case: the rpoB 5′ and Xpert regions, and the inhA gene amplicon (only the promoter amplicon
   is there).
5. **Real third-party data** — `testdata/tbprofiler/*.json`, three TB-Profiler outputs for the public
   ENA run ERR10610040, versions 6.3.0 and 6.6.6. The only real instrument-derived data in the
   suite, and it is not AB1.
6. **Real AB1 files** — only the four ignored tests, which need a folder of lab reads that is not in
   the repository.

`tb-refs`'s 81 tests are a seventh kind and sit outside both crates: `tb-refs/tests/golden/` holds
the outputs of the last cosmic-seq run and four tests assert the crate reproduces them byte for byte
(`golden_export_reproduces_the_bundle`, `from_raw_matches_golden`,
`amplicon_order_matches_golden_coverage`, `golden_accessions_are_known_genomes`). They check the
*generator*, not any call.

So §9's "Validation against real reads with known results" is accurate and complete: no resistance
call anywhere is checked against a real read.

### 5. What §3 and §9 claim that the suite does not bear out

| Where | Claim | What is true |
|---|---|---|
| §2 | "Seven tests are ignored by default" | Nine: four in `tb-sequencing`, five in `cosmic-files`. §6's tables do list all nine; only the count is wrong. |
| §3 | "All tests are unit tests in a `#[cfg(test)]` module at the end of the file they test" | Four test modules are files of their own: `golden_calls.rs`, `alignment_pdf/site_tests.rs`, `alignment_pdf/tests.rs`, `sample_summary/lab_comparison.rs`. The companion claim, no `tests/` directory and no committed `.ab1` files, does hold. |
| §3 | "These files have no tests of their own: `bed.rs` and `serde_helpers.rs`" | Also `catalogue_cds.rs` — the engine eight genes share — and `alignment_pdf/`'s `canvas.rs`, `draw.rs` and `model.rs`, though `site_tests.rs` covers `model.rs` from outside. |
| §3 table | 25 rows, naming 30 source files | Missing: `sample_summary.rs` (25 tests, the largest after `batch.rs` and `lib.rs`), `mixed_trace.rs` (6), `localize.rs` (3), `scan/ab1_samples.rs` (1, app). |
| §3, `batch.rs` row | "Species naming from hits … combined verdict, poor reads, report age filter, rare-mutation CSV, in-memory and disk cache preload, the trace check" | Accurate as far as it goes; it omits the file and path helpers (`write_file_atomic*`, `remove_file_if_exists`, `missing_configured_directories_are_created`) and the scan index `scan_indexes_every_read_of_a_sample`. |
| §3, gene row | inhA/katG/Rv0678/atpE/ethA/ddn/embB "wild-type reads getting no verdict … unlisted frameshifts and premature stops called as the catalogue's loss-of-function class" | True of six; **embB has no loss-of-function class** (the catalogue grades none for this essential gene), so its frameshift is a finding without a verdict. The row reads as though all seven behave alike. |
| §6 | "Three tests are `#[ignore]`d because they contact real servers" | Three contact servers *for the sequencing side*; the two `tbdb_sync` SSH tests also contact a server and are ignored, making five. |
| §9 | Scan scheduling, drawing, network, PDF layout, real reads, coverage | All six hold. `second_request_queues_one_rerun` exists under `app::ab1_scan_slot_tests` exactly as described. |

### 6. What the suite covers that neither §3 nor §9 mentions

- **The sample-summary algorithm** (25 tests) — the per-sample identification the laboratory reads,
  including discordance, the refining gene, MTBC resistance cultures, contamination flags and the
  PDF/CSV. The single largest untestified area of the document.
- **The whole-read mixed-trace check** (`mixed_trace.rs`, 6) — threshold, Q20 window, read ends and
  the shoulder-versus-peak distinction.
- **Localisation as an invariant** — `every_text_has_a_german_translation`,
  `every_alignment_pdf_text_has_a_german_translation`, `de_ch_overrides_every_sharp_s`,
  `de_ch_falls_back_to_de`, plus per-module German assertions in `rpob.rs`, `rrs_mtb.rs`,
  `batch.rs`, `lib.rs` and `sample_summary.rs`. §3 mentions none of it.
- **The two reference snapshots as tests** — §4 describes them, but §3's table credits
  `golden_calls.rs` only; `references_lock_is_current` lives in `lib.rs`'s module.
- **`tb-refs`** (81 tests, including four golden-output tests) — outside the document's stated scope
  but part of what guards the reference data, and CI runs it.
- **Catalogue integrity against the cluster** — `tb_data.rs`'s
  `cluster_grades_equal_the_embedded_catalogue` and `filtered_mutations_are_the_assoc_w_r_rows` pin
  the pinned catalogue against TB-Profiler's own, which §3's row understates as "commit matching".

### 7. Gaps worth a ticket of their own

Not created here; three of them may be absorbed by ticket 03.

1. **Reverse-strand call tests for inhA, katG, Rv0678, atpE, ethA, ddn, embB** — §5 prescribes them
   and none exists. Seven small tests.
2. **A clofazimine and a pretomanid assertion** — both drugs are reportable output that no test
   names. Two assertions added to tests that already produce the strings.
3. **Golden cases for the rpoB 5′ and Xpert regions and the inhA gene amplicon** — three amplicons
   the snapshot does not reach.
