# What the laboratory's verification document asserts

Status: done
Priority: high
Type: grilling
Blocked by: 01

## Question

What does `docs/VERIFICATION.md` say, and what does "verified" mean in it?

The laboratory reader asks: for this gene and this drug, what does the app claim, on what evidence,
and what has been checked? No current document answers that end to end.
[RESISTANCE.md](../../../docs/RESISTANCE.md) comes closest but is written for whoever edits the
code, and organises by mechanism rather than by gene × drug.

Open points:

- The unit of a row. Gene × drug (pncA × pyrazinamide, Rv0678 × bedaquiline *and* clofazimine), or
  gene × assay, since a gene may be read by more than one primer pair and some products cover only
  part of the gene (katG codons 291–523, the two inhA products)?
- What each row states: the catalogue version and tbdb commit, the reference frame, which positions
  are called, which verdicts are possible (several genes are resistant-or-undetermined only, never
  susceptible), what the tests check, and what is unchecked.
- How to word "verified" without overclaiming. Every resistance call today rests on synthetic reads;
  calling that "verified" would mislead exactly the reader this document is for. What word carries
  the right weight — and what does the document say where the honest answer is "not checked against
  a real read"?
- Whether the known limits belong in it: the mixed-trace warning's calibration, the single-base
  indel trace check, the 96 % identity floor, the species assays that deliberately name no species.
- Whether it is generated from the code (the gene specs, the catalogue, the Fluent keys already hold
  much of it) or written and audited by hand.

## Answer

Settled 2026-12-29 by a grilling session over five rounds. The document is **`docs/EVIDENCE.md`**,
not `VERIFICATION.md`; writing it is [05](05-write-evidence-document.md), and the three gaps it
makes visible are [06](06-reverse-strand-call-tests.md), [07](07-clofazimine-and-pretomanid.md)
and [08](08-golden-cases-for-three-amplicons.md).

### 1. Which reader, and which document this is not

The laboratory reader of this document is the person who has to **sign the method off** against the
accredited handbook, not the person reading today's report. That boundary is what keeps it apart
from the pages that already exist:

| Document | Answers |
|---|---|
| [AB1_REPORT_CALLS.md](../../../docs/AB1_REPORT_CALLS.md) | What does this cell of the report mean? |
| [RESISTANCE.md](../../../docs/RESISTANCE.md) | How does the code reach this verdict? |
| `EVIDENCE.md` | May I rely on this call, and on what grounds? |

`EVIDENCE.md` carries claim, provenance and evidence, and **never re-explains a call or a rule**. It
links to the other two instead.

### 2. No verified/unverified predicate

Every resistance call rests on reads cut from the references with mutations planted by hand. A
"Verified ✓" column would mislead exactly this reader, and in a laboratory *validation* carries a
regulatory meaning this suite does not meet. So the document has **no predicate at all**. Each row
states what was checked and what it ran on, from two closed sets:

- **Check**: `frame` (the reference carries the catalogue's wild-type base or residue at the
  position the code computes) · `call` (a sequence carrying a graded allele produced the expected
  finding, verdict and drug name) · `naming` (a sequence of a known reference produced the expected
  species name) · `none`. A row may carry several; the absences are the point.
- **Material**: `constructed read` (cut from an embedded reference, mutation planted by hand) ·
  `constructed trace` (`Ab1Channels` built in memory, no file) · `synthetic AB1` (written through
  the `abif` helper — seven exist in the whole suite) · `hand-built result` (a `SeqIdHit` or call
  struct made directly, alignment skipped) · `real read`.

The banner above the table says outright that no resistance call has been checked against a real
read with a known result. Recorded as [ADR 0003](../../../docs/adr/0003-evidence-is-stated-not-asserted.md);
both vocabularies are in [GLOSSARY.md](../../../GLOSSARY.md).

`constructed read` is defined there as an **explicit exception** to `Read`, which `docs/README.md`
ties to an AB1 file: a constructed read never passes through one. The exception is written down
rather than letting the settled term quietly widen.

### 3. The unit of a row

**`Ab1Gene` × claim**, where the claim is a drug for the resistance assays and "species" for the
identification assays. Not gene × drug, and not gene × assay:

- `Ab1Gene` is the app's own dispatch unit (22 variants, rpoB in four regions), so the table cannot
  drift from the code.
- Gene × drug would collapse rpoB's three Mtb regions into one rifampicin row — and two of those
  three (5′, Xpert) have no golden case, which is the kind of fact the document exists to show.
- Gene × assay would split inhA into two rows the code treats as one gene with one catalogue frame.

About 30 rows: 4 identification (hsp65, NTM rpoB, 16S species, 16S 3′ species) and 26 resistance
(rrs Mtb three, inhA/Rv0678/ddn/gyrA two each, rpoB three regions, the rest one).

erm(41) and rrl Mtb name no drug in the call itself — `linezolid_rows` is a selector, erm(41)
reports position 28 and a boolean. Their rows' claim is the assay's drug, and the row says the drug
is carried by the pane heading, not the call string.

### 4. Both axes, not resistance alone

Identification is in scope, against the ticket's "gene and drug" wording, because the **contrast is
the document's single most useful fact**: `just lab-id-test` checks identification against 2,323
16S reads with a species call, 2,022 of them culture reads
([SHORT_REFERENCES.md](../../../docs/SHORT_REFERENCES.md)), with the laboratory's own `KEIM` as
ground truth. Resistance has none. Resistance-only would make the banner read as a project-wide
failing instead of one gap beside a well-evidenced neighbour, and would hide the only real-read
evidence the project has.

### 5. Strand is a cell of its own

`both` / `forward only` / `n/a`, curated. `SEQUENCING_TESTING.md` §5 prescribes both strands for
every new call and **seven of the eleven catalogue genes do not meet it**: inhA, katG, Rv0678, atpE,
ethA, ddn, embB. (Ticket 01's "seven of the eight" is now seven of eleven: `gyra.rs:271`,
`rpsl.rs:334` and `tlya.rs:317` each do call `call_read(&reverse_complement(&forward))`.) A reverse
read is routine laboratory output, so "checked on the forward strand only" is something the
signer-off must see, and a cell cannot be written vaguely the way prose can.

### 6. Generated facts, curated prose

Hand-authoring this table has already failed once: ticket 01's survey was **three genes stale within
hours** — gyrA, rpsL and tlyA landed on 2026-12-27, the same day as its commit `07c47657` — and
`catalogue_cds.rs`'s own module doc still names five genes and "the other four" when there are
eleven.

- The generator is a **test inside `tb-sequencing`**, on the `golden_calls` pattern
  (`just evidence`, `UPDATE_EVIDENCE=1`), not a `scripts/` script: it needs `Ab1Gene`, `GeneSpec`,
  `amplicon_spans` and the parsed `Catalogue`, and `scripts/board.rs` is a standalone
  `rustc --edition 2024` build with no crate access.
- The curated notes live in a new `tb-sequencing/src/evidence.rs`, keyed off an **exhaustive
  `match` on `Ab1Gene`**: a new assay is a compile error, a new drug without a note a test failure.
  `GeneSpec` cannot carry them — it is `pub(super)` and covers only the eleven `CdsGene`s.
- A committed `EVIDENCE.md` that no longer matches what the code would generate fails the test, so
  a twelfth catalogue gene cannot land without its row.

This is a concrete instance of the general question in [03](03-pinned-claims.md), which should
either generalise the mechanism or reject it.

### 7. Provenance

A **generated header block** for what every row shares — catalogue version, `TBDB_COMMIT` and its
date, `ANALYSIS_VERSION` (97), `REF_FINGERPRINT`, the `references.lock` digest — and a **per-row
cell** for the reference file and frame, which differ per gene.

Two values the generator cannot read are marked **curated** in that header rather than printed as
though they came from the build: the **ntm-db commit** (the app's `build.rs` sets `NTM_DB_COMMIT`,
invisible from inside `tb-sequencing`) and the **GTDB release** (`res/sequences/references/MANIFEST.txt`
names only the `tb-refs` commit and date). Marking them is itself a finding: `MANIFEST.txt` is
deliberately outside `REF_FINGERPRINT`, so the reference bundle's own provenance file is the one
artefact no test pins.

### 8. The known limits

One shared **"What limits every row"** section — the mixed-trace calibration, the single-base indel
trace support, the 96 % identity floor, the no-species assays — joined to the table by a short
per-row `limits` cell holding only the keys that bite on that row (`trace`, `96%`, `no-species`,
`mixed`, `cut-sites`). Generated where the code can tell (`is_mtbc_resistance_assay` gives
`no-species`; a `CdsGene` row always gets `trace` and `cut-sites`), curated where it cannot. A
limits section nobody joins to a row is the prose this epic exists to remove; repeating the limits
per row would bloat the table and repeating them inconsistently would be worse.

### 9. Layout

1. What this document is, who it is for, the real-read banner
2. Provenance (generated)
3. How to read a row (the two vocabularies, strand, limit keys)
4. **Identification claims**
5. **Resistance claims**, opened by the drug → rows index
6. What limits every row

Identification goes first because it is the only section with real-read evidence, so it sets the
standard the resistance section visibly fails to meet — the contrast lands by position, not by
argument. The drug index opens §5 rather than closing the document, because the signer-off arrives
holding a drug, not a gene, and bedaquiline answers to two assays while isoniazid answers to two
others.

Each section is a **five-column table** — assay | claim | check | strand | limits — followed by one
short paragraph per row carrying the reference file and frame, the Fluent key(s), the material and
the curated note. Eight facts across 30 rows will not fit a readable markdown table, and footnoting
the note would make the one piece of prose the hardest thing to reach. The split also keeps the
generated columns and the curated prose physically apart, which the generator needs anyway.

### 10. Language

**English**, like the rest of `docs/`. The reports are issued in `de`/`de-CH`, so each row names its
Fluent key(s): that gives a German reader the join from a report line to its row without translating
a generated document. This closes the map's open "Language" point for this document; the other
pages are untouched.

### 11. What changes around it

- `SEQUENCING_TESTING.md` §9 is split along the same reader boundary: its **claim-level** absences
  stop being a list and become row cells; its **non-claim** absences (scan scheduling, drawing,
  network, PDF layout) stay, with one line pointing at `EVIDENCE.md`. §3's per-file table stays —
  it serves the maintainer.
- `AB1_REPORT_CALLS.md` and `RESISTANCE.md` each gain one cross-reference line and lose nothing.
- `docs/README.md` gains a "Where to start" row and an entry under **Science and data**.

### 12. The gaps stay visible

The document is written against the suite **as it stands**, not after the cheap fixes. A vocabulary
never exercised on a bad answer has not been tested, and the epic's standing preference is that a
plainly written "not checked" beats prose implying assurance. The `forward only` and `no call check`
cells are the proof the vocabulary works; they are struck out by a later commit rather than never
written. Tickets [06](06-reverse-strand-call-tests.md), [07](07-clofazimine-and-pretomanid.md) and
[08](08-golden-cases-for-three-amplicons.md) close them.
