# TB Explorer

A file manager that analyses AB1 capillary sequencing reads: it identifies mycobacterial species
and predicts drug resistance from the WHO catalogue and from ntm-db.

## Language

### Calls and verdicts

**Call**:
One observation at one site of one gene in one read — a base, a codon, or an indel — whether or not
the catalogue grades it.

**Finding**:
A call that carries a resistance grade, and so makes the read resistant.
_Avoid_: using "finding" for a call that carries no grade, or for any change the read shows.

**Verdict**:
A gene's one susceptibility answer for a read: resistant, susceptible, or none. Most genes can only
ever be resistant or none, because their read covers less than the drug's resistance rests on.
_Avoid_: result, call.

**Grade**:
The WHO catalogue's confidence label for an allele or a class, such as "Assoc w R". Only a grade
makes a call a finding.

### Loss of function

**Loss-of-function class**:
One of the three kinds of change the WHO catalogue grades for a whole gene instead of naming a
position: frameshift, premature stop, start loss.
_Avoid_: LOF.

**Loss-of-function variant**:
An individually listed variant that destroys a gene's product, as ntm-db lists them for erm(41).
These are rows at named positions, not a class.

**Start lost**:
A codon 1 that is no start codon. In mycobacteria `ATG`, `GTG` and `TTG` all start a protein, so a
change among them is not a start loss, whatever the reference's own start codon is.

**Alternative start codon**:
A `GTG` or `TTG` at codon 1. Reported, because it differs from the reference, but carrying no grade
and counting as wild type for the verdict.

### Indels

**Single-base indel**:
A called deletion or insertion of exactly one base — the one indel a basecaller produces often
enough by itself to be worth doubting, so the only one checked against the chromatogram.
_Avoid_: one-base gap, single-base gap, one-base indel.

**Gap**:
A column of an alignment where one side has no base. Reserved for the alignment; the called event is
a single-base indel.

**Trace support**:
What the chromatogram says about a single-base indel: whether the peak spacing around it fits a base
the template lacks, rather than one the basecaller missed or invented. An unsupported indel carries
no grade at all.

### Identity and span

**Usable extent**:
The stretch of a read between its quality-trimmed boundaries, and so the only part of it any
analysis sees. A property of the read alone, independent of any reference: one read has one usable
extent, whatever it is aligned to.
_Avoid_: Q20 window, trimmed read, read extent.

**Record length**:
The number of bases in a reference entry as the FASTA file holds it. A property of the reference
alone, independent of any read.
_Avoid_: reference length, short reference (for a record that is full length).

**Aligned span**:
The reference bases an alignment touches, before any end trimming.
_Avoid_: coverage.

**Scored span**:
The alignment columns that survive end trimming, and so the only ones identity is computed over.
Trimming is done per reference, so two hits of one read can have different scored spans.
_Avoid_: span, covered length, aligned length.
