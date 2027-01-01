# Which SOPs the code follows without citing them

Status: done
Priority: normal
Type: research

## Question

Which SOPs in `X:\Diagnostik\Arbeitshandbuecher` does this repository follow without naming them?

[primers.tsv](../../../tb-refs/data/primers.tsv) cites 38 SOP files through its `source_file`
column, but only SOPs that hold primers. Others shape the code too and are cited nowhere. Candidates:

- the lab's algorithm for positive cultures, which
  [sample_summary.rs](../../../tb-sequencing/src/sample_summary.rs) implements (probably under
  `Mykobakteriologie Arbeitshandbuch\I Allgemeines_Algorithmen`);
- the lab-number and file-naming rules behind
  [FILENAME_PARSING.md](../../../docs/FILENAME_PARSING.md) and `ab1_filename.rs`;
- report wording, interpretation and release rules the PDFs follow;
- anything the documentation describes as "the lab's" rule without a source.

For each one found: its protocol number, revision, path under `Arbeitshandbuecher` and title, and
which documents and modules follow it. Also list documentation claims about lab procedure that
match **no** SOP, since those are either uncited sources or folklore.

Search the documentation and code for "lab", "Labor", "algorithm" and protocol numbers, then the
SOP tree. Do not open `Ablage Patientendaten`. Quoted SOP text goes in the private notes (see the
map's Notes), never here.

## Answer

Surveyed 2026-12-28 against commit 7695d69f. Read with Word COM, read-only: the whole current
`Mykobakteriologie Arbeitshandbuch` tree was listed and 30 of its and the `Mol Arbeitshandbuch`'s
non-primer SOPs read in full, flowchart shapes included (the algorithms are drawn in text boxes
that `Content.Text` leaves out). `Archiv\` and `Ablage Patientendaten` were not opened. Excerpts
backing each finding are in the private SOP notes (`sop\<protocol>-<revision>.md`).

"Cited" below means the repo names the SOP somewhere; none of these has its path and revision in
`primers.tsv`, which is what 02 has to add. Paths are relative to `X:\Diagnostik\Arbeitshandbuecher`;
`MOL` stands for `Mol Arbeitshandbuch\Aktuelles Arbeitshandbuch MOL\32.43000-Routine` (and
`…MOL\32.45000-Organisation`, `…MOL\32.46000-Allgemeines` where marked), `MYK` for
`Mykobakteriologie Arbeitshandbuch`.

### 1. SOPs the code follows that `primers.tsv` doesn't cite

**Algorithms and reporting** (probably a family of their own, see section 4):

| Protocol | Rev. | Path, title | Followed by | Evidence | Cited? |
|---|---|---|---|---|---|
| 32.50103 | 15 (released 2026-03-06) | `MYK\I Allgemeines_Algorithmen\ahb_32-50103-15_algorithmus-positive-Kultur.docx`, *Algorithmus Identifizierung von positiven Kulturen* | the sample summary: which refining gene names the species in each 16S group, erm(41) with rpoB for *M. abscessus*, the erm(41)/rpoB discrepancy flag (its text is the flowchart box), the GenoType MTBC and "+ photochromogenicity" next steps; the *M. abscessus*/*M. chelonae* rpoB type-strain panel (same four accessions as the SOP's footnote b); the meaning of erm(41) T28/C28/deletion | `sample_summary.rs:1-3`, `:26-36`; `docs/REPORTS.md:215-216`, `:243-257`, `:285-288`; `CLAUDE.md:94`; `rpob.rs:796-805` (cites the papers only); `erm41.rs:4-8` | by file name in `sample_summary.rs` and `REPORTS.md`; not in `rpob.rs`/`erm41.rs` |
| 32.46005 | 6 | `…MOL\32.46000-Allgemeines\32.46005-6-SmartGene Datenanalyse.docx`, *SmartGene Datenanalyse* | the identity thresholds: species ≥ 99 %, genus below that down to 96 % | `batch.rs:731-736` ("the usual 16S convention", no source), `lib.rs:130-139`, `batch.rs:572` | no |
| 32.43110 | 8 | `MOL\32.43100-Algorithmen\32.43110-8-Kultur Mykobakterien LightCycler.docx`, *Kulturen Mykobakterien LightCycler* (algorithm) | Mbak14 as the culture 16S sequencing primer, *M. celatum* as the Genus control | `docs/PRIMERS.md:19`, `:85`, `:200`; `sample_summary.rs:60-63` | by number in `PRIMERS.md` |
| 32.43103 | 8 | `MOL\32.43100-Algorithmen\32.43103-8-MTB-Genus-positiv.docx`, *Direktnachweis Mykobakterien – MTB/Genus positiv* (algorithm) | the direct-detection reads (`MTB…` tag): Mbak14, re-amplification with 283/264 and 283/259 | `docs/PRIMERS.md:19`, `:200`; `batch.rs:741-746`; `sample_summary.rs:9-10` | by number in `PRIMERS.md` |
| 32.43522 | 1 | `MOL\32.43500-Sequenzierung und Identifizierung\32.43522-1-Mtb-Komplex NTM Kulturen Differenzierung (LC480-II).docx` | culture reads (`LC…` tag), the Genus+ control *M. celatum*, the MTB probe that settles the complex | `sample_summary.rs:9`, `:60-63`; `ab1_filename.rs:102`, `:237`; `batch.rs:911`; `docs/REPORTS.md:225`; `src/item/sequencing.rs:1316` | by number (and title in `item/sequencing.rs`); its 16S primers are in `primers.tsv` under 32.43304 |
| 32.51008 | 19 | `MYK\II Organisation\ahb_32-51008-19_qualitätskontrollen.docx`, *Qualitätskontrollen* | the Genus+ control strain *M. celatum* DSM 44243 | `sample_summary.rs:60-63` (cites 32.43522 only) | no |
| 32.50105 | 19 (released 2026-03-05) | `MYK\I Allgemeines_Algorithmen\ahb_32-50105-19_algorithmus-resistenztung NTM.docx`, *Algorithmus Resistenztestung NTM* | erm(41) report meaning (T28 inducible, C28 and deletion susceptible), erm(41) and rrl for *M. abscessus* | `erm41.rs:4-8`; `i18n/en/cosmic_files.ftl:460`; `tb-sequencing/i18n/en/tb_sequencing.ftl:112` | no |
| 32.50104 | 22 (released 2026-12-10) | `MYK\I Allgemeines_Algorithmen\ahb_32-50104-22_algorithmus-resistenztestung Mtbc.docx`, *Algorithmus Resistenztestung M. tbc-Komplex* | when MTBC resistance assays are run (pncA after phenotypic PZA resistance, Sanger after INH resistance) | `docs/PRIMERS.md:33`; `batch.rs:3478` | no |
| 32.43111 | 3 | `MOL\32.43100-Algorithmen\32.43111-3-Mtb-Komplex Mutationsnachweis.docx`, *Mtb-Komplex Mutationsnachweis* (algorithm) | "MTBC assays run on request once the complex is known" | `docs/PRIMERS.md:33`, `:201` | by number |
| 32.43502 | 8 | `MOL\32.43500-Sequenzierung und Identifizierung\32.43502-8-Mtb-Komplex Kulturen Diff.docx`, *Mtb-Komplex Kulturen Differenzierung* (GenoType MTBC, gyrB) | widening every MTBC call to the complex, "differentiation (GenoType MTBC)" as next step | `sample_summary.rs:359-360`; `sample_summary/lab_comparison.rs:32`, `:90`; `batch.rs:552`; `docs/REPORTS.md:258-259` | by number |
| 32.55001 | 8 (released 2015-01-09) | `MYK\VI Molekularbiologie\ahb_32-55001-8_molekularb. Methoden.docx`, *Molekularbiologische Methoden – Allgemeiner Algorithmus* | as 32.43502; also maps slow growers to hsp65 and rapid growers to rpoB, which 32.50103 does by group instead | `docs/PRIMERS.md:36` | by number |
| 32.54007 | none in the file name | `MYK\V Kultur_Biochemie\ahb_32-54007_Bioline TB Ag MPT64.docx`, *Bioline TB Ag MPT64* | settles the complex outside sequencing | `docs/PRIMERS.md:35`; `ab1_filename.rs:103`; `batch.rs:912` | by number |

**Lab numbers and file names:**

| Protocol | Rev. | Path, title | Followed by | Evidence | Cited? |
|---|---|---|---|---|---|
| 32.46026 | 3 | `…MOL\32.46000-Allgemeines\32.46026-3-Sequenzierung extern - ExoSAP.docx`, *Sequenzierung extern nach Aufreinigung mit ExoSAP* | the file-name structure (Microsynth sample name = lab number, primer name = primer), the Microsynth order and download, overnight sequencing | `docs/FILENAME_PARSING.md:39-48`; `src/sequencing/microsynth.rs:1-10`; `docs/PRIMERS.md:206` | by number in `PRIMERS.md` only, "no primer sequences" |
| 32.45006 | 5 | `…MOL\32.45000-Organisation\32.45006-5-MLab-EDV.docx`, *MLab-EDV* | the lab-number counter ranges of molecular diagnostics | `docs/FILENAME_PARSING.md:98-110` | no; the doc reads them "from the data" (section 2) |
| 32.52101 | 8 | `MYK\III Probenverarbeitung\ahb_32-52101-8_präanalytik.docx`, *Präanalytik* | what the tbc and tbe workstations are (primary clinical material; external cultures), plus NZM numbers for MDR/XDR and relatedness | `docs/FILENAME_PARSING.md:98` ("Known from the lab") | no |

**Already cited by file in `tb-refs/data/PRIMERS.md`, not in `primers.tsv`:** NZM 10 `10-rpoB für
M. marinum.doc` (no primer sequences; `ab1_filename.rs:798-807` gives these reads no rpoB region),
and NZM 7, 12 and 6, which no module follows.

**Related, not followed:** 32.56007 rev. 1 (`MYK\VII Resistenztestung\ahb_32-56007-gen-Resi-Berichterstattung.docx`,
report texts of the line probe assay, *E. coli* numbering) covers the AID strips, not Sanger. The
*E. coli* names in rrl/rrs calls follow the catalogues, not this SOP. 32.43624-1 (GeneXpert
MTB/XDR) is named in `docs/PRIMERS.md:29` only as a cartridge test. 32.54202-6 (*Photochromogen*)
is the photochromogenicity step 32.50103 asks for, which the app only names as a next step.
32.50107-5 (*Dokumentation*) defines the revision numbering: `/N` in the footer, together with a
new release date. 03 needs that.

### 2. Documentation claims about lab procedure that match no SOP, or only in part

- **Lab-number ranges** (`docs/FILENAME_PARSING.md:98-110`): 32.45006-5 assigns 316001–321000 to
  molecular-diagnostics cultures, where the doc says "unknown (markers K, P)", and 120000–130999 to
  its clinical samples plus 131000–132999 to internal QC, where the doc says "bacteriology". The
  tbc 33x/34x, tbe 500 and 186xxx ranges are in no SOP read. 32.52101 says what tbc and tbe are but
  gives no ranges. Whether 186xxx is the NZM number is open.
- **Identity thresholds**: 32.46005-6 identifies a species at > 99 % *and* > 0.5 % ahead of the
  next species, and a genus at > 95 %. The code calls a species at ≥ 99 % with ties inside half a
  mismatch, has no 0.5 % gap rule, and uses 96 %, not 95 %, as its floor (`batch.rs:731-736`,
  `lib.rs:139`). This is a mismatch for a comparison ticket. Note the SOP's rule is for the
  manual SmartGene workflow.
- **File-name tags** `LC<n>` (culture), `MTB` (direct detection), `rep`/`wdh` (repeat), and the
  drug token `INH`/`RMP LC…` marking a DST culture (`docs/REPORTS.md:221-229`, `:263-275`;
  `ab1_filename.rs:304`): no SOP defines them. 32.46026 only says the sample name is the lab
  number. They come from the archive survey.
- **Direct-detection product**: `batch.rs:744` says `MTB…` reads are of the 566 bp IMM F/IMM R2
  product. 32.43103-8 also re-amplifies with 283/264 and 283/259 before Mbak14 sequencing, so
  these reads can be other products too.
- **erm(41) G28/A28 susceptible** (`erm41.rs:8`): 32.50103-15 and 32.50105-19 name only T28, C28
  and the *massiliense* deletion. G28/A28 come from the literature.
- **Alignment PDFs "as the lab files them"**, "the lab's hand-made files use the same names"
  (`alignment_pdf/mod.rs:1`, `:543`), and the *M. kansasii* alignment (a port of a script): no
  SOP describes these PDFs.
- **The lab's `KEIM` export** used by `just lab-id-test` (`docs/JUSTFILE.md:48`, `:59`;
  `sample_summary/lab_comparison.rs:5`): no SOP describes the export.
- **Flowchart detail not checked**: the arrows of 32.50103's drawing aren't readable as text. That
  the *M. fortuitum* group is refined by rpoB (`sample_summary.rs:28-30`) matches 32.46005's
  database list, but the drawing has to be checked by eye in 06 or the comparison ticket.

### 3. Problems found on the way (raise, not fixed here)

- **SOP text quoted in the repo**: `docs/PRIMERS.md:33` quotes a phrase of 32.43111, and the
  sample-summary flag text repeats a 32.50103 flowchart box word for word
  (`sample_summary.rs:33-34`, `docs/REPORTS.md:255`). The second is the app's own output and
  probably fine. The first goes against the map's rule.
- One security finding in an SOP; see the private notes. Raise with the lab.
- `MYK\III Probenverarbeitung\ahb_32-52106-16_Externe kulturen.docx` could not be opened (access
  denied). It may hold the tbe-number rules.

### 4. For the map's "Not yet specified" (comparison family)

The uncited SOPs make two groups that fit no existing family:

- **Identification algorithm and reporting**: 32.50103, 32.46005, 32.43110, 32.43103, 32.43522,
  32.51008, 32.55001, plus 32.50105 for erm(41) wording. This is the sample summary and the
  thresholds. It could join 06, but 06 lists only assay protocols, and 32.50103 alone is a full
  session (flowchart, footnotes, reference accessions).
- **Lab numbers and file names**: 32.45006, 32.52101, 32.46026. These are small and concern only
  `FILENAME_PARSING.md` and `ab1_filename.rs`. One short ticket.

32.50104 and 32.43111 (when MTBC assays run) belong with the MTBC resistance family (05).
