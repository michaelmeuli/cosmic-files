# What the laboratory's verification document asserts

Status: ready-for-human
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
