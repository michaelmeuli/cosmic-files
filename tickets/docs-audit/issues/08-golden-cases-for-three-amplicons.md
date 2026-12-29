# Golden cases for the rpoB 5′ and Xpert regions and the inhA gene amplicon

Status: ready-for-agent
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

- [ ] `golden_calls.rs` has a case for the rpoB 5′ region, one for the rpoB Xpert region and one for
      the inhA gene amplicon (as opposed to the promoter amplicon), each cut from the committed
      references
- [ ] `just golden-calls` regenerates the snapshot and the diff is reviewed and committed with it
- [ ] The three `docs/EVIDENCE.md` rows name the snapshot (regenerate with `just evidence`)
- [ ] `just test` passes
