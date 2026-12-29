# The laboratory's own sequencing verdicts, or the finding that there are none

Status: ready-for-human
Priority: high
Type: task

## Question

Does a retrievable, per-sample record of the laboratory's **own** resistance verdicts from Sanger
sequencing exist, and can an export of it be obtained? Everything else on this map waits on the
answer, and a negative answer stops the effort
([map.md](../map.md), charting decision of 2026-12-29).

Charting established where it is **not**:

- The strain-collection export (`IMM_Stammsammlung_vom_15-12-2026.csv`, 11,929 rows) carries
  phenotypic DST in `MERKMALE`, which this map rules out as the truth. Of all its rows, six mention
  a gene-level sequencing verdict at all, as incidental free text (`pncA: WT`,
  `katG coreR463L = low Level R`, `rpoB-Gen mit stummer Mutation`). Its columns are `ID`, `LNR`,
  `TNR`, `KEIM`, `KEIMNR`, `STUDIE`, `BOX_NR`, `RACK_NR`, `REGAL`, `KÜHLER`, `BOX_POSITION`,
  `MERKMALE`, `BESCHREIBUNG`, `WORKGROUP`, `ISOLAT` — no verdict column.
- The laboratory's sequencing folder (`Sequenzen MOL Routine`, year and date folders under
  `Kultur` / `Eub` / `klinisch`) holds **no** `.xlsx`, `.xls`, `.docx`, `.doc`, `.pdf`, `.csv` or
  `.txt` file anywhere in the 2026 tree — sequence files only. No verdict is recorded beside the
  reads.

So the source, if it exists, is somewhere a person has to ask for. Only the ticket's owner can do
that; an agent cannot.

## Done when

- [ ] It is established whether the LIMS holds, per sample, the resistance result **derived from
      sequencing**, as distinct from the phenotypic DST in `MERKMALE`.
- [ ] If it does: an export keyed by `TNR` is obtained, and the ticket records its format, which
      drugs and genes it names, its verdict vocabulary (resistant / susceptible / wild type / a
      named mutation / something else), whether the gene or protocol number travels with the
      result, and how many of its samples also have reads in the corpus.
- [ ] If it does not: the signed-out reports (Befunde) are checked for the same thing, and whether
      they can be retrieved in bulk rather than one at a time.
- [ ] If neither yields a source, that is written here as the answer, and the map is closed with it.
- [ ] The export, if obtained, is stored outside the repository — it is lab data
      ([lab-data](../../lab-data/epic.md)) — and only its path and shape are recorded here.

## Comments

2026-12-29: Opened while charting. The gate for the whole map: with no fallback to phenotype,
nothing downstream can even be specified until this resolves.
