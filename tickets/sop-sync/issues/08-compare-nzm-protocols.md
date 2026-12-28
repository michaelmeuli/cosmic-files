# Compare the NZM protocols outside the AHB with the code

Status: ready-for-agent
Priority: low
Type: task
Blocked by: 02, 04

## Question

Run 04's checklist over the scientific NZM protocols outside the Mol AHB that `primers.tsv` cites:
Rv3547 (delamanid), eis, gyrA *Mycobacterium*, panD, gidB, gyrA *M. chimaera*, *M. abscessus* gyrA,
erm(39) (*M. fortuitum* complex), rpoB from MTB-RIF GeneXpert, alternative embB, rpsA, folC. Also
NZM 10 (rpoB for *M. marinum*), which `primers.tsv` does not cite — it holds no primer sequences —
but which `rpob_region` in `ab1_filename.rs` follows, giving *M. marinum* rpoB reads no region
([02](02-sop-index.md)). Revisions and paths are in `docs/sops.tsv`; the erm(41) promoter protocol
is in 07.

Most of these assays have no gene module. For those, the comparison is the primer table only; say
so per SOP rather than skipping it.

## Answer
