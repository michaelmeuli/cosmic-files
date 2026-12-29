# Sequencing internals: how `tb-sequencing/src/` works

<!-- read against the code: 2026-12-29 -->

A developer's map of the AB1 analysis, the workspace crate `tb-sequencing` (no GUI dependency; the app
re-exports it as `crate::sequencing`, and keeps the Microsynth download, email and ntfy in
`src/sequencing/`): which file does what, how one file is analysed, how the
alignment works and which types carry the results. Topics with their own page are only
summarised here:

| Topic | Page |
|---|---|
| File name → sample ID and gene | [FILENAME_PARSING.md](FILENAME_PARSING.md) |
| References and species naming | [REFERENCES.md](REFERENCES.md) |
| Resistance calls and verdicts | [RESISTANCE.md](RESISTANCE.md) |
| Timers, sync, scans | [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md) |
| Caches | [CACHE.md](CACHE.md) |
| Reports | [SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md), [REPORTS.md](REPORTS.md) |
| Constants | [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md) |
| Common changes | [MAINTENANCE.md](MAINTENANCE.md) |

All reference sequences and mutation catalogues are compiled into the binary with
`include_str!`, so analysis needs no network access or external tools. The networked parts are
the optional Microsynth download, the ntfy push and the email (and "BLAST at NCBI", which only
opens the browser).

---

## 1. Module map

| File | Role |
|---|---|
| [`lib.rs`](../tb-sequencing/src/lib.rs) | Shared core: AB1 parsing (`abif_entries`, `parse_ab1_sequence`, `parse_ab1_quality`, `Ab1Channels::from_bytes`), quality trimming (`trim_to_min_quality`), primer trimming (`trim_start_end`), `reverse_complement`, alignment (`align_to_ref`, `base_at_ref_pos`), FASTA parsing, reference pools (`ref_pool`, `retain_cacheable`), species groups, the embedded reference FASTAs, the key types (`SeqIdHit`, `SeqData`, `SusceptibilityCalls`) and the report PDFs (`build_report_pdf`, `build_new_files_report_pdf`). |
| [`ab1_filename.rs`](../tb-sequencing/src/ab1_filename.rs) | `parse_ab1_filename`: lab number → `sample_id`, marker keywords → `Ab1Gene`. |
| [`batch.rs`](../tb-sequencing/src/batch.rs) | Directory scan (`scan_ab1_directory`), per-file pipeline (`align_ab1`, `analyse_ab1_file`), species calls, combined verdict (`susceptibility_from_hits`), in-memory caches, preview analysis (`analyse_ab1_for_preview`, `analyse_ab1_all_hits`), startup preload, CSV export (`write_ab1_csv`, `write_rare_mutations_csv`), `ANALYSIS_VERSION`. |
| [`disk_cache.rs`](../tb-sequencing/src/disk_cache.rs) | SQLite cache of analysed files (`DiskCache`): upserts, buffered writes, pruning. |
| [`serde_helpers.rs`](../tb-sequencing/src/serde_helpers.rs) | Serde adapters for the cached records (`BTreeMap<u8, _>`, `Option<SystemTime>`, alignment bytes as strings). |
| [`erm41.rs`](../tb-sequencing/src/erm41.rs) | erm(41), *M. abscessus* complex: subspecies ID, position 28 and loss-of-function SNPs. |
| [`rrl.rs`](../tb-sequencing/src/rrl.rs) | 23S rRNA, NTM: species ID, macrolide calls at 2058/2059 and catalogue SNPs. |
| [`rrl_mtb.rs`](../tb-sequencing/src/rrl_mtb.rs) | 23S rRNA, *M. tuberculosis* complex (SP1/SP2): linezolid calls on H37Rv rrl. |
| [`rrs.rs`](../tb-sequencing/src/rrs.rs) | 16S rRNA, 5′ part: species ID and aminoglycoside SNPs. |
| [`rrs3end.rs`](../tb-sequencing/src/rrs3end.rs) | 16S rRNA, 3′ end: position 1248 (*M. marinum* / *M. ulcerans*) and the same SNPs as `rrs.rs`. |
| [`rrs_mtb.rs`](../tb-sequencing/src/rrs_mtb.rs) | rrs, *M. tuberculosis* complex (#289/#261): WHO-catalogue calls on H37Rv rrs. |
| [`hsp65.rs`](../tb-sequencing/src/hsp65.rs) | hsp65/groEL2: primer trimming and species ID. |
| [`rpob.rs`](../tb-sequencing/src/rpob.rs) | rpoB: `RpoBRegion`, species ID per region, rifampicin calls for the Mtb regions. |
| [`pnca.rs`](../tb-sequencing/src/pnca.rs) | pncA, *M. tuberculosis* complex: pyrazinamide calls from the WHO catalogue. |
| [`catalogue_cds.rs`](../tb-sequencing/src/catalogue_cds.rs) | The WHO-catalogue engine the coding genes share: catalogue parsing, HGVS naming, `CdsSnpCall`, call loops and verdicts for the eleven catalogue genes, and the loss-of-function classes. `site_readings` is its one walk over a gene's catalogue sites, which the calls, the coverage count and the cut-site warning are each a fold over. |
| [`codon.rs`](../tb-sequencing/src/codon.rs) | The genetic code and reading a codon out of an alignment: `translate_codon`, `translate_read_codon` (mixed basecalls), `codon_at_ref_pos`. Gene-agnostic, used by `catalogue_cds.rs` and by `rpob.rs`, which calls with an engine of its own. |
| [`inha.rs`](../tb-sequencing/src/inha.rs) | inhA and the fabG1 promoter, *M. tuberculosis* complex: isoniazid and ethionamide calls. |
| [`katg.rs`](../tb-sequencing/src/katg.rs) | katG, *M. tuberculosis* complex: isoniazid calls. |
| [`rv0678.rs`](../tb-sequencing/src/rv0678.rs) | Rv0678 / mmpR5, *M. tuberculosis* complex: bedaquiline and clofazimine calls. |
| [`atpe.rs`](../tb-sequencing/src/atpe.rs) | atpE, *M. tuberculosis* complex: bedaquiline calls. |
| [`etha.rs`](../tb-sequencing/src/etha.rs) | ethA, *M. tuberculosis* complex: ethionamide calls. |
| [`ddn.rs`](../tb-sequencing/src/ddn.rs) | ddn (Rv3547), *M. tuberculosis* complex: delamanid and pretomanid calls. |
| [`embb.rs`](../tb-sequencing/src/embb.rs) | embB, *M. tuberculosis* complex: ethambutol calls. |
| [`gyra.rs`](../tb-sequencing/src/gyra.rs) | gyrA, *M. tuberculosis* complex: fluoroquinolone calls. |
| [`rpsl.rs`](../tb-sequencing/src/rpsl.rs) | rpsL, *M. tuberculosis* complex: streptomycin calls. |
| [`tlya.rs`](../tb-sequencing/src/tlya.rs) | tlyA, *M. tuberculosis* complex: capreomycin calls. |
| [`indel_trace.rs`](../tb-sequencing/src/indel_trace.rs) | Whether the chromatogram supports a single-base indel, from the spacing of the peaks around it ([RESISTANCE.md](RESISTANCE.md#a-single-base-indel-must-be-supported-by-the-trace)). |
| [`tb_data.rs`](../tb-sequencing/src/tb_data.rs) | TBProfiler `*.results.json` types, `confidence_rank`, TB → *E. coli* coordinate map. |
| [`bed.rs`](../tb-sequencing/src/bed.rs) | Parser for 5-column subspecies barcode BED files. |
| [`kansasii_align_pdf.rs`](../tb-sequencing/src/kansasii_align_pdf.rs) | *M. kansasii* complex alignment PDF for the new-files email. |
| [`alignment_pdf/`](../tb-sequencing/src/alignment_pdf/mod.rs) | Per-read alignment and comparison PDFs ([REPORTS.md](REPORTS.md#4-alignment-pdfs)): `model.rs` picks the coordinate reference and sites per gene, `msa.rs` merges the pairwise alignments, `trace.rs` maps the AB1 traces onto the read, `draw.rs` draws (`canvas.rs` is shared with `kansasii_align_pdf.rs`), `mod.rs` exports. |
| [`blast.rs`](../tb-sequencing/src/blast.rs) | "BLAST at NCBI" context-menu entry: builds the Q20-trimmed multi-FASTA and opens NCBI web BLAST in the browser. No network I/O of its own. |
| [`microsynth.rs`](../src/sequencing/microsynth.rs) | *(feature `russh`)* SFTP download of AB1 archives from Microsynth. |
| [`email_notify.rs`](../src/sequencing/email_notify.rs) | *(feature `russh`)* SMTP email of the report PDFs. |
| [`ntfy_notify.rs`](../src/sequencing/ntfy_notify.rs) | Sends the new-files report as a text message to an ntfy topic. |
| [`report_outbox.rs`](../tb-sequencing/src/report_outbox.rs) | Collects the PDFs of one round of scans and builds what is sent. |

Outside the module, [`item/sequencing.rs`](../src/item/sequencing.rs) holds the preview panes and
the `Item` predicates (`is_erm41`, `rpob_region`, …), and [`app.rs`](../src/app.rs) the timers,
messages, report writing and the Sequence analysis page (`ContextPage::SequenceAnalysis`,
`App::sequence_view`).

```mermaid
graph LR
    app["app.rs<br/>(Messages, timers, reports)"] --> batch
    app --> microsynth
    app --> notify["ntfy_notify · email_notify"]
    app --> pdf["mod.rs PDFs · kansasii_align_pdf"]
    tab["tab.rs / item/sequencing.rs<br/>(file list, preview)"] --> batch

    batch --> fname[ab1_filename]
    batch --> dc[disk_cache]
    batch --> core["mod.rs core<br/>AB1 parse · trim · align_to_ref"]
    batch --> genes["gene modules<br/>erm41 · rrl · rrl_mtb · rrs · rrs3end<br/>rrs_mtb · hsp65 · rpob<br/>pnca · inha · katg · rv0678<br/>atpe · etha · ddn"]
    genes --> core
    genes --> tb_data

    microsynth -. "writes .ab1 files into<br/>ab1_scan_path" .-> batch
```

---

## 2. Where analysis is started

| Caller | Function | When |
|---|---|---|
| Background scan | `scan_ab1_directory` | At launch per scan directory, and after a Microsynth poll that downloaded files. Serves cache hits first, then aligns misses on `SCAN_POOL`. |
| Preview | `analyse_ab1_for_preview` | A selected file without hits in memory or in any cache. |
| Preview button | `analyse_ab1_all_hits` | "Show alignments below 96% identity". Not cached. |
| Startup | `preload_disk_cache` | Loads current scan-cache rows into memory; no alignment. |

All of them run off the UI thread. The UI thread only reads caches. See
[SCAN_SCHEDULING.md](SCAN_SCHEDULING.md) and [CACHE.md](CACHE.md).

---

## 3. Per-file analysis (`batch::analyse_ab1_file`)

```mermaid
flowchart TD
    F[".ab1 file"] --> P1["parse_ab1_sequence()<br/>PBAS basecalls"]
    F --> P2["parse_ab1_quality()<br/>PCON Phred scores"]
    P1 & P2 --> TQ["trim_to_min_quality(seq, qual, 20)"]
    F --> FN["parse_ab1_filename()<br/>→ sample_id, Option&lt;Ab1Gene&gt;"]

    TQ & FN --> D{"Ab1Gene"}
    D -- Erm41 --> E["erm41::identify_sequence_erm41"]
    D -- Hsp65 --> H["hsp65::identify_sequence_hsp65"]
    D -- "RpoB(region)" --> RP["rpob::identify_sequence_rpob"]
    D -- Rrs16S --> S16["rrs::identify_sequence_16s"]
    D -- Rrs3End --> S3["rrs3end::identify_sequence_16s3end"]
    D -- RrsMtb --> SM["rrs_mtb::identify_sequence_rrs_mtb"]
    D -- Rrl --> RL["rrl::identify_sequence_rrl_ntm"]
    D -- RrlMtb --> RLM["rrl_mtb::identify_sequence_rrl_mtb"]
    D -- PncA --> PN["pnca::identify_sequence_pnca"]
    D -- InhA --> IN["inha::identify_sequence_inha"]
    D -- KatG --> KG["katg::identify_sequence_katg"]
    D -- Rv0678 --> RV["rv0678::identify_sequence_rv0678"]
    D -- AtpE --> AT["atpe::identify_sequence_atpe"]
    D -- EthA --> EA["etha::identify_sequence_etha"]
    D -- Ddn --> DD["ddn::identify_sequence_ddn"]
    D -- None --> X["no hits"]

    E & H & RP & S16 & S3 & SM & RL & RLM & PN & IN & KG & RV & AT & EA & DD --> HITS["Vec&lt;SeqIdHit&gt;<br/>sorted by identity, top 10 per source<br/>+ hits the calls need"]
    HITS --> SP["species_call per source<br/>(species, species_gtdb)"]
    HITS --> SUS["susceptibility_from_hits<br/>→ SusceptibilityCalls + verdict"]
    SP & SUS & FN --> REC["SampleSusceptibilityRecord"]
    REC --> CACHE["retain_cacheable: hits ≥ 96 %<br/>→ AB1_SEQ_CACHE, disk cache<br/>(16S also SIXTEEN_S_HITS_CACHE)"]
```

- `align_ab1` does the steps up to the hit list; `analyse_ab1_file` adds species, calls and the
  record.
- The gene label and the analysis always agree, because both come from the same `Ab1Gene`.
- A file that matches no keyword still gets a record, with no hits, species or calls.
- A damaged `.ab1` is skipped: `abif_entries` checks every count, size and offset it reads.
- If no quality window passes, the untrimmed read is used.
- Species and calls are computed from the cut hit list before the identity filter; only the
  stored hits are limited to ≥ 96 %. rrs Mtb, rrl and rrl Mtb species come from all hits.

---

## 4. Alignment core

Every `identify_sequence_*` function follows the same pattern:

```mermaid
flowchart LR
    Q["trimmed read<br/>(primer trim for<br/>erm41, hsp65, pncA)"] --> FW["align_to_ref(read, ref)"]
    Q --> RC["reverse_complement"] --> RV["align_to_ref(rc, ref)"]
    FW & RV --> B{"higher identity"}
    B --> SNP["gene-specific calls<br/>via base_at_ref_pos()"]
    SNP --> HIT["SeqIdHit"]
    HIT --> SORT["repeat for every reference<br/>→ sort by identity, descending"]
```

### `align_to_ref(query, reference) → GappedAlignment`

- rust-bio `pairwise::Aligner` in **semiglobal** mode: the whole read is placed inside the
  reference, and end gaps on the reference are free.
- Scoring: match **+1**, mismatch **−1**, gap open **−5**, gap extend **−1**; case-insensitive.
- **Identity = matches ÷ reference span × 100.** Deletions in the read therefore lower it.
- Returns `gapped_query` and `gapped_ref` (same length, `-` marks gaps) and `ref_start`, the
  0-based start on the reference.

### IUPAC-aware alignment (optional)

Off by default, the app setting `iupac_alignment` (`set_iupac_alignment`, a process-wide switch
that `align_to_ref` reads). By default any two different bytes are a mismatch, so a read's mixed
basecall (`R` against `A`) and a reference's own ambiguity code (`Y` against a read's `C`) both
cost a full mismatch; 419 of 2,206 NCBI 16S references carry such codes.

- Agreement of two bases (`base_agreement`): the Jaccard index of the bases their codes stand
  for, `|Q ∩ R| ÷ |Q ∪ R|`. A/A = 1, R/A = ½, K/B = ⅔, disjoint = 0; `N` agrees with nothing.
- Scoring (`Scoring::IUPAC`): the standard scores × 12 (match +12, mismatch −12, gap open −60,
  gap extend −12), and a pair that agrees by *f* scores `12 · (2f − 1)`. Reads and references
  without codes align exactly as by default.
- Identity: the agreements summed ÷ reference span × 100, so a column of R against A counts
  half a match and a read full of mixed calls cannot reach 100 % (`GappedAlignment::iupac`).
- The alignment PDFs align IUPAC-aware too (`Scoring::with_current_iupac`), and the preview's
  pairwise listing marks a partly agreeing column with `:`.
- Site calls are unchanged: they read the read's base at the site and already handle mixed
  basecalls (`iupac_bases`, `listed_alt`).

### No alignment end trimming

An alignment's ends are **not** trimmed, and `identity` is computed over every column the read
reaches. Until `ANALYSIS_VERSION` 95 `trim_alignment_ends` cut low-identity ends by a sliding
window of match rate, with a stricter rule for the 5′-part 16S. Because identity is matches over
the surviving span, that cut the stretch in which a reference disagrees *out of the denominator*
as well, so a reference wrong over one contiguous stretch gained the most — the boundary was a
property of the (read, reference) pair, not of the read. The read's own extent is decided once,
from quality alone (`trim_to_min_quality`, **usable extent** in [GLOSSARY.md](../GLOSSARY.md)).

A read running past its reference still aligns as pure-insertion columns. They carry no reference
base, so they are outside `ref_span`, outside `identity` and outside the difference count the
reports print beneath it (`AlignmentCounts::of`).

### `base_at_ref_pos`

Maps a reference coordinate to the read base aligned there. All catalogue calls use it.
Positions outside the aligned region, or on a gap, give no call.

### Ranking

Hits are sorted by identity. On equal identity, every gene except erm(41), hsp65 and pncA puts
the longer alignment first (`sort_hits_by_identity`), so a full gene beats a short amplicon.
pncA lists all NCBI hits before the GTDB hits, since only the NCBI hits carry calls.
`truncate_per_source` keeps the top 10 per source, plus every hit tied with the best one of a
16S read, the hits the SNP calls come from (`best_snp_hit`) and, for a 3'-end read, the best
*M. marinum* / *M. ulcerans* hit above 99 %.

---

## 5. Gene modules at a glance

| Module | References (NCBI feeds + GTDB) | Calls |
|---|---|---|
| erm41 | three subspecies FASTAs; GTDB call = NCBI call | position 28, loss-of-function variants |
| rrl | `myco_rrl.fasta`, `ntmdb_rrl.fasta` + `23S_MCLR19F_MCLR21R` | 2058/2059, ntm-db SNPs |
| rrl_mtb | `myco_rrl.fasta`, `ntmdb_rrl.fasta` + `23S_SP1F_SP2Rmod`; calls on H37Rv rrl | linezolid (WHO, protocol) |
| rrs | `myco_rrs.fasta`, `ntmdb_rrs.fasta` + `16S_IMMF_IMMR2`, `16S_Mbak283f_*` | ntm-db SNPs |
| rrs3end | `myco_rrs.fasta`, `ntmdb_rrs.fasta` + `16S_Bact1098s_Bact1525a` | position 1248, ntm-db SNPs |
| rrs_mtb | `myco_rrs.fasta`, `ntmdb_rrs.fasta` + `rrs_289_261`; calls on H37Rv rrs | WHO catalogue |
| hsp65 | `myco_hsp65.fasta`, `ntmdb_hsp65.fasta` + `hsp65_TB11_TB12`, `hsp65_TB11_TB12w` | none |
| rpob | per region (see `RpoBRegion`); calls on H37Rv rpoB CDS | rifampicin, Mtb regions only |
| pnca | H37Rv, *M. bovis*, *M. canettii* + `pncA_Ber` (contamination check only) | WHO catalogue, indels |
| inha | H37Rv inhA (CDS + 1,000 bp promoter + 200 bp downstream) + `inhAprom_for_rev`, `inhA_for_rev` | WHO catalogue, indels |
| katg | H37Rv katG (CDS + 600 bp promoter) + `katG_core` | WHO catalogue, indels |
| rv0678 | H37Rv Rv0678 (CDS + 200 bp upstream) + the three Rv0678 amplicons | WHO catalogue, indels |
| atpe | H37Rv atpE (CDS + 200 bp upstream) + `atpE_F_R` | WHO catalogue, indels |
| etha | H37Rv ethA (CDS + 200 bp upstream + 150 bp downstream) + `ethA_f1_r1`, `ethA_f2_r2` | WHO catalogue, indels, loss of function |
| ddn | H37Rv ddn (CDS + 200 bp upstream + 300 bp downstream) + `ddn_Rv3547_F_R` | WHO catalogue, indels, loss of function |
| embb | H37Rv embB (CDS only) + `embB_1f_1r`, `embB_2f_2r` | WHO catalogue, indels |
| gyra | H37Rv gyrA (400 bp flank + CDS) + `gyrA_174f1_72r2` | WHO catalogue, indels |
| rpsl | H37Rv rpsL (300 bp flank + CDS + 200 bp downstream) + `rpsL_S13_S16` | WHO catalogue, indels |
| tlya | H37Rv tlyA (300 bp flank + CDS + 300 bp downstream) + the five `tlyA_*` amplicons | WHO catalogue, indels |

Details: [REFERENCES.md](REFERENCES.md#2-which-target-uses-which-references) and
[RESISTANCE.md](RESISTANCE.md#2-per-gene).

Reference pools and catalogues are `LazyLock` statics, parsed on first use (`RRS_REFS`,
`RRL_REFS`, `HSP65_REFS`, `RPOB_REFS_*`, the coding genes' `CATALOGUE`, …; full list in
[SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md#11-lazily-parsed-statics)).

---

## 6. Key types

```mermaid
classDiagram
    class SampleSusceptibilityRecord {
        sample_id: String
        gene: Option~String~
        file_name / file_path
        file_created: Option~SystemTime~
        species / identity  (NCBI)
        species_gtdb / identity_gtdb
        is_susceptible: Option~bool~
        susceptibility_calls: SusceptibilityCalls
        seq_id_hits: Vec~SeqIdHit~ (≥96%, top 10 per source + needed)
        analysis_version: u32
    }
    class SusceptibilityCalls {
        erm41
        rrl
        rrs
        rrs3end
        rrs_mtb
        rrl_mtb
        pnca
        rpob
        inha
        katg
        rv0678
        atpe
        etha
        ddn
    }
    class SeqIdHit {
        accession / description
        source: RefSource (Ncbi or Gtdb)
        identity: f32
        is_reverse: bool
        aligned_query / aligned_ref / ref_start
        *_snp_calls (one Vec per gene)
        erm41_position_28_opt
        rrl_position_2058_2059_opt
        rrs3end_position_1248_opt
    }
    class GappedAlignment {
        identity: f32
        gapped_query / gapped_ref: Vec~u8~
        ref_start: usize
    }
    class SeqData {
        read_opt: Option~Ab1Read~
        seq_id_hits: Vec~SeqIdHit~
        more_hits: MoreHits
    }
    class Ab1Read {
        chromatogram_opt: Option~Ab1Channels~
        length / trimmed_length
        trimmed_avg_quality_opt
    }
    class Ab1Channels {
        channels: [Vec~i16~; 4]
        bases / peak_locs / base_order
        *_view_state_opt
    }
    SampleSusceptibilityRecord --> SusceptibilityCalls
    SampleSusceptibilityRecord --> "0..20" SeqIdHit
    SeqData --> Ab1Read
    Ab1Read --> Ab1Channels
    SeqData --> "*" SeqIdHit
    GappedAlignment ..> SeqIdHit : copied into
```

- **`SampleSusceptibilityRecord`** ([batch.rs](../tb-sequencing/src/batch.rs)): one per file; the
  scan result, the cached row and the source of every report.
- **`SeqIdHit`**: one aligned reference with its alignment and the calls made on it.
- **`SusceptibilityCalls`**: the evidence and verdict per gene; its `Display` is the report's
  "Calls" text.
- **`SeqData`**: what a file-list item holds. A folder listing fills only its hits; `read_opt`
  (traces, lengths, quality) is read on a worker thread when the file is first previewed.
  `more_hits` tracks the "below 96 %" request.
- **`Ab1Gene`** / **`RpoBRegion`**: the parsed gene, see
  [FILENAME_PARSING.md](FILENAME_PARSING.md#types-produced).

---

## 7. Tests

```bash
cargo test -p tb-sequencing                 # the analysis
cargo test -p cosmic-files -- sequencing    # the app side (preview, Microsynth, email)
```

The tests live inline in each module and cover alignment, trimming, anchor calls, resistance
verdicts, file names and the CSV output.
