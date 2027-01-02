# The sequencing module: overview

_Read against the code: 2027-01-01, at commit b4427663._

This fork of cosmic-files analyses the lab's Sanger reads (`.ab1` files). For each read it
names the closest species and, for some genes, predicts drug resistance. Results appear on the
**Sequence analysis** page next to the file list (View → Show sequence analysis) and in CSV and
PDF reports, which a background scan rewrites
at launch and when new files arrive from Microsynth.

This page gives the big picture. For an index of all pages, see [README.md](README.md).

## 1. What happens to a read

```mermaid
flowchart LR
    F[".ab1 file"] --> N["file name<br/>→ sample ID, gene"]
    F --> T["basecalls<br/>quality trim (Q20)"]
    N & T --> A["align to the gene's references<br/>(forward and reverse complement)"]
    NCBI[("NCBI references")] --> A
    GTDB[("GTDB amplicons")] --> A
    A --> H["hits per source,<br/>sorted by identity"]
    H --> S["species call<br/>per source"]
    H --> C["resistance calls<br/>(some genes)"]
    S & C --> P["preview pane"]
    S & C --> R["CSV and PDF reports"]
```

1. **The file name selects the analysis.** `parse_ab1_filename` reads the lab number and the
   gene from the name. A name without a known gene or primer keyword gets no analysis. See
   [FILENAME_PARSING.md](FILENAME_PARSING.md).
2. **Low-quality ends are trimmed** to Phred 20 by Mott's trailing sum: each end moves inward to
   where the next 20 bases are, on balance, at least Phred 20 and the first 5 all are.
3. **The read is aligned** to every reference of its gene, on both strands, with a semiglobal
   alignment. The alignment's ends are not trimmed, so identity covers every column the read
   reaches. See [SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md#4-alignment-core).
4. **Hits are ranked** per reference source (NCBI and GTDB), and the top 10 of each are kept (more where a call needs them).
5. **Each source gives its own species call.** For 16S, species tied within half a mismatch are
   named by their complex. Reads of the *M. tuberculosis* complex resistance assays (the Mtb rpoB
   regions, rrs Mtb, rrl Mtb and the WHO-catalogue genes) name no species: their hits only check
   that the read looks like the complex. The NTM 23S (MCLR) read names none either, its assay
   running on an isolate already identified. See [REFERENCES.md](REFERENCES.md).
6. **Resistance calls** read diagnostic positions out of the alignment. The first gene with a
   verdict gives the combined verdict. See [RESISTANCE.md](RESISTANCE.md).

## 2. Genes and what they give

| Gene (file name) | Species ID | Resistance call |
|---|---|---|
| 16S rRNA, 5′ part (Mbak) | yes; tied species by their complex, the genus alone from 96 to 99 % | aminoglycosides (rrs catalogue SNPs, where covered) |
| 16S rRNA, 3′ end (Bact-1098s / 1525a) | only *M. marinum* / *M. ulcerans*, else "not diagnostic" | aminoglycosides (rrs catalogue SNPs) |
| rrs, *M. tuberculosis* complex (#289 / #261) | hits only | aminoglycosides / capreomycin (WHO catalogue); resistant or undetermined |
| 23S rRNA, NTM (MCLR) | hits only | macrolides (2058/2059 and catalogue SNPs) |
| 23S rRNA, *M. tuberculosis* complex (SP1 / SP2) | hits only | linezolid (WHO catalogue and protocol); resistant or undetermined |
| hsp65 | yes | none |
| rpoB, NTM region | yes | none |
| rpoB, Mtb regions (RRDR, 5′, Xpert) | hits only | rifampicin (WHO catalogue) |
| erm(41) | *M. abscessus* subspecies | inducible macrolide resistance |
| pncA | hits only | pyrazinamide (WHO catalogue) |
| inhA and the fabG1 promoter (inhAprom, inhA) | hits only | isoniazid and ethionamide (WHO catalogue); resistant or undetermined |
| katG (katG_core) | hits only | isoniazid (WHO catalogue); resistant or undetermined |
| Rv0678 / mmpR5 (Rv0678-F4/-R1) | hits only | bedaquiline and clofazimine (WHO catalogue) |
| atpE (atpE Forward/Reverse) | hits only | bedaquiline (WHO catalogue) |
| ethA (ethAf1/r1, ethAf2/r2) | hits only | ethionamide (WHO catalogue); resistant or undetermined |
| ddn / Rv3547 (Rv3547_F/_R) | hits only | delamanid and pretomanid (WHO catalogue) |
| embB (embB-1f_mod2/-1r, embB-2f/-2r) | hits only | ethambutol (WHO catalogue); resistant or undetermined |
| gyrA (gyrA 174-f1/72-r2) | hits only | levofloxacin and moxifloxacin (WHO catalogue) |
| rpsL (S13/S16) | hits only | streptomycin (WHO catalogue) |
| tlyA (tlyAF3/tlyAR3, Mtb_tlyA pairs) | hits only | capreomycin (WHO catalogue) |

"Hits only": the read is aligned and its hits are shown, but it names no species (the species
reads "not used for identification"). These assays are run once the *M. tuberculosis* complex is
known from outside sequencing. Their hits only check for contamination: when no complex hit of at
least 96 % is among the best tied hits, the read carries a warning naming what it matched instead.
The resistance calls stand either way. "Resistant or undetermined" marks the assays a wild-type read
gets no susceptible verdict from: the two rRNA ones by their own rule, and inhA, katG, ethA and embB
because one PCR product of theirs never reaches all their graded catalogue sites
([RESISTANCE.md](RESISTANCE.md#which-genes-can-answer-susceptible)). Every other catalogue gene can
say that all its graded sites were read as wild type — a statement about the gene, not about the drug
([ADR 0004](adr/0004-a-verdict-is-about-the-gene.md)). The NTM 23S (MCLR) read is the exception: it runs on an
isolate already identified, and its hits are checked against nothing, since its pool holds the NTM
and no one organism is expected.

## 3. Key ideas

- **References are compiled into the binary.** Analysis needs no network. NCBI is contacted only
  while the program is built; the GTDB amplicons are committed files.
- **Two reference sources, never merged.** NCBI and GTDB each give a species call. They can
  disagree, and both are shown. Resistance calls need the NCBI full-length references.
- **One identity threshold, 96 %** (`MIN_SEQ_ID_IDENTITY`). Reports list a read only if its
  best hit reaches it (they also list poor reads, without results, and reads that don't look like
  the *M. tuberculosis* complex their assay is for), and the preview calls a read only if some
  hit reaches it. The caches store only hits that reach it, plus the weaker hits the calls rest
  on. The record's species and calls are computed before that filter.
- **Identity** is matches ÷ aligned reference span × 100, so deletions in the read lower it.
- **Alignment is slow, so results are cached.** A background scan aligns new and changed files
  and stores them in SQLite. The file list only reads caches; the preview aligns a file no cache
  holds, and keeps the result in a cache of its own. See [CACHE.md](CACHE.md).
- **The scan and the preview share the same functions.** A pane's verdict and the report's
  verdict come from `susceptibility_from_hits`, so they agree.

## 4. When things run

- **At launch**: cached results are loaded, then the first sync or scan starts.
- **Every 15 minutes** with Microsynth sync on: a poll, which scans (both directories) only when
  it downloaded something. There is no other periodic scan.
- **On selecting a file**: the preview reads its chromatogram and, if no cached hits exist,
  aligns it.

Details: [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md).

## 5. Limits

- A **species call** means "the most similar reference". It is only as good as the references
  and their labels. See [NCBI.md](NCBI.md) on type material.
- A **wild-type** result on a partly covered region gives no verdict, not "susceptible".
- Calls on position anchors need an exact match of both flanks. A single basecall error in a
  flank gives no call at that position. For 23S 2058/2059 the catalogue calls, read through the
  alignment, then decide.
- The file name decides the analysis. A misnamed file gets the wrong references or none.
- Findings of the 2026-11 review are listed in [PREVIEW_REVIEW.md](PREVIEW_REVIEW.md). Its
  fixes have not yet been checked with real reads.
