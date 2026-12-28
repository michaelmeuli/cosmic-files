# Which SOPs the code follows without citing them

Status: in-progress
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
