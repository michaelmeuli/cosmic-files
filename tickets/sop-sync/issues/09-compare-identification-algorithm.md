# Compare the identification algorithm and reporting SOPs with the code

Status: ready-for-agent
Priority: high
Type: task
Blocked by: 02, 04

## Question

Run 04's checklist over the SOPs behind the sample summary and the identity thresholds, found by
[01](01-uncited-sops.md): the culture algorithm 32.50103, SmartGene data analysis 32.46005, the
LightCycler culture algorithm 32.43110, the MTB/Genus-positive direct-detection algorithm 32.43103,
culture differentiation 32.43522, quality controls 32.51008, the general molecular-biology algorithm
32.55001, and the NTM resistance algorithm 32.50105 for the erm(41) wording. Also the two SOPs that
settle the complex outside sequencing, which the sample summary and the filename rules follow:
GenoType MTBC 32.43502, by which every MTBC call is widened to the complex, and Bioline TB Ag MPT64
32.54007 ([02](02-sop-index.md) put both in this family). Revisions and paths are in
`docs/sops.tsv`.

Priority is high because 01 already found a mismatch that can move a species call: 32.46005 asks
for more than 99 % *and* a lead of more than 0.5 % over the next species, with a genus floor of
95 %; the code calls at 99 % with ties inside half a mismatch, has no lead rule, and its floor is
96 %. Also from 01: `MTB…` reads may come from the 283/264 and 283/259 re-amplifications, not only
the IMM F/IMM R2 product, and the flowchart's arrows (does rpoB refine the *M. fortuitum* group?)
have to be checked by eye.

32.50103 alone may fill a session; if so, split it off before starting and record the split on the
map.

## Answer
