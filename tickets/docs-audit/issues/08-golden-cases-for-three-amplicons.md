# Golden cases for the rpoB 5′ and Xpert regions and the inhA gene amplicon

Status: done
Priority: low
Type: task

## Problem

`tb-sequencing/src/testdata/golden_calls.txt` holds 36 cases and reaches every gene, but three
amplicons are absent: the **rpoB 5′ region**, the **rpoB Xpert region**, and the **inhA gene
amplicon** (only the promoter amplicon has a case). A reference or catalogue change that moved a
call in any of the three would not fail the snapshot.

The rpoB regions matter most: they are separate `Ab1Gene` values with their own reference pools, and
`docs/EVIDENCE.md` gives each its own row, so two of the three rifampicin rows currently say the
snapshot does not reach them.

Found by [01](01-coverage-survey.md) §4.

## Done when

- [x] `golden_calls.rs` has a case for the rpoB 5′ region, one for the rpoB Xpert region and one for
      the inhA gene amplicon (as opposed to the promoter amplicon), each cut from the committed
      references
- [x] `just golden-calls` regenerates the snapshot and the diff is reviewed and committed with it
- [x] The three `docs/EVIDENCE.md` rows name the snapshot (regenerate with `just evidence`)
- [x] `just test` passes

## Comments

2026-12-29: six cases, wild type and mutant for each amplicon, all cut from the committed
references and placed by locating each product's own H37Rv entry in the GTDB amplicon bundle:

- **rpoB 5′** (Tb176-f/Tb176-r), CDS bases 276–640, with `p.Val170Phe` (GTC → TTC at codon 170),
  the one catalogued site the product reaches. The wild-type case carries **no verdict** — the
  product reaches no RRDR codon — which is the region's distinguishing behaviour and was pinned
  nowhere.
- **rpoB Xpert** (rpoB-F1/-R), CDS bases 1206–1397, with the same `p.Ser450Leu` as the RRDR case.
  The product spans the whole RRDR, so the wild-type case is **susceptible**: the region can be
  called susceptible, which `docs/EVIDENCE.md` had said only of the RRDR.
- **inhA gene** (inhA-for/-rev), `c.-84 .. c.960`, with `p.Ser94Ala` (TCG → GCG at codon 94). Its
  cell names ethionamide as well as isoniazid, so both inhA rows gained evidence.

No call moved, so `ANALYSIS_VERSION` is unchanged; the snapshot diff is 66 added lines and nothing
else. Three `EVIDENCE.md` rows were rewritten and the rpoB Xpert row's cells changed from
`frame` / `n/a` to `frame · call` / `forward only`; `Strand::NotApplicable` is now constructed by no
row and carries an `#[expect(dead_code)]` with that reason, like the `none` check value, §3 saying
so for both. The §5 opening and the RRDR note were corrected to name the Xpert product among the
claims that can be called susceptible.

Not done, and filed as [13](13-every-assay-has-a-golden-case.md): nothing *forces* a new assay to
have a golden case. Every `Ab1Gene` variant now has one, so a test asserting that would make this
gap non-recurring the way the exhaustive `match` in `evidence.rs` does for the notes.
