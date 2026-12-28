# What a content comparison checks for one SOP

Status: ready-for-human
Priority: normal
Type: grilling
Blocked by: 01

## Question

What is the checklist a family's comparison ticket runs for each of its SOPs, and how is the result
recorded?

Open points:

- **What is compared.** Primer names and sequences against `primers.tsv`; the amplicon and its
  length; the positions or codons the SOP says the assay reads against what the gene module calls;
  mutations the SOP names (e.g. 32.43604's single and double mutations) against the code and the
  catalogue; interpretation and reporting rules against the preview, the PDFs and the sample
  summary. Which of these apply to every SOP, and which only to some?
- **Where a difference counts.** An SOP that names a mutation the WHO catalogue grades differently
  is not a mismatch under the map's authority rule (the catalogue owns grading), but should the
  documentation say so?
- **The record.** The comparison's revision, date and per-item result: in `docs/sops.tsv`, in the
  ticket's answer, in the private notes, or split between them.
- **Re-running.** When `just sop-check` reports a new revision, is the whole checklist rerun for that
  SOP, or only the items whose SOP sections changed?

## Answer
