# TB Explorer

A file manager that analyses AB1 capillary sequencing reads: it identifies mycobacterial species
and predicts drug resistance from the WHO catalogue and from ntm-db.

## Language

### Calls and verdicts

**Call**:
One observation at one site of one gene in one read — a base, a codon, or an indel — whether or not
the catalogue grades it. For the WHO-catalogue genes (pncA, katG, embB and the rest) a call is
always a difference from the reference; a site there read as wild type is a _site reading_, not a
call. The rRNA, erm(41) and rpoB calls still include sites read as wild type.

**Finding**:
A call that carries a resistance grade, and so makes the read resistant.
_Avoid_: using "finding" for a call that carries no grade, or for any change the read shows.

**Verdict**:
A gene's one susceptibility answer for a read: resistant, susceptible, or none. It is a statement
about that gene and not a prediction about the drug — susceptible means every site the pinned WHO
catalogue grades in the gene was read as wild type, and says nothing about the genes the assay did
not read ([ADR 0004](docs/adr/0004-a-verdict-is-about-the-gene.md)). A gene whose graded sites no
single PCR product holds can never answer susceptible, so which genes can is a property of the
pinned catalogue, not of the code.
_Avoid_: result, call, and wording a susceptible verdict as a prediction about the drug.

**Grade**:
The WHO catalogue's confidence label for an allele or a class, such as "Assoc w R". Only a grade
makes a call a finding.

**Site reading**:
What one read shows at one site the mutation catalogue lists: the allele it resolved there, or
nothing where it resolved none. Every listed site has a reading, whether the read reached it or
not, which is what tells "read as wild type" apart from "never read". A reading is not a call:
for every catalogue gene, pncA included, a call says the read differs from the reference, while a
reading also covers a site that agrees with it and one the read never got to.
_Avoid_: coverage, site coverage, covered site (see _Aligned span_).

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
The reference bases an alignment touches, and so the ones identity is computed over. Nothing trims
an alignment's ends, so every column the read reaches counts.
_Avoid_: coverage, span, covered length, aligned length, scored span.

### Evidence

**Frame check**:
Agreement between a gene's reference and the mutation catalogue: the wild-type base or residue the
catalogue names is the one the reference carries, at the position the code computes.
_Avoid_: coordinate test, reference test.

**Call check**:
Agreement between a sequence carrying a graded allele and the finding, verdict and drug name it
should produce.
_Avoid_: mutation test, verdict test.

**Naming check**:
Agreement between a sequence of a known reference and the species name it should produce.
_Avoid_: identification test, species test.

**Verdict comparison**:
Agreement between the verdict the app reaches on a read the laboratory produced and the
laboratory's own result for that sample. A comparison, not a check: it is reported, and a
disagreement is a finding to look into rather than a failure.
_Avoid_: verdict check, resistance check, validation.

**Constructed read**:
A sequence cut from an embedded reference and used where the analysis expects a read, with any
mutation planted by hand. Deliberately an exception to _read_, which elsewhere means the basecalls
of an AB1 file: a constructed read never passes through one.
_Avoid_: synthetic read, mock read, test read, in-silico read.

**Constructed trace**:
Chromatogram channels built in memory, with no file behind them.
_Avoid_: fake trace, mock trace.

**Synthetic AB1**:
An AB1 file written by the project itself rather than by a sequencer.
_Avoid_: generated AB1, fake AB1.

**Hand-built result**:
A hit or call made directly, where the step that would have produced it is skipped.
_Avoid_: stub, fixture, mock.

**Real read**:
The basecalls of an AB1 file a sequencer wrote. Reserved for instrument output, so that "checked on
a real read" can never be read of a constructed one.
_Avoid_: genuine read, true read, lab read.

### Documentation

**Generated document**:
A document a recipe writes from the code, with no hand-written facts in it. Its generator is its
check, and it carries a line in its head saying which recipe writes it and not to edit it.
_Avoid_: generated file, auto-generated doc, report.

**Audited document**:
A hand-written document whose claims are checked against the code and corrected in place, and which
carries one line in its head saying when its prose was last read against the code, or that it has
not been yet. A document is generated, audited or a historical record, never two of them.
_Avoid_: manual doc, hand-written doc, prose doc.

**Historical record**:
A hand-written document about work that is finished — a plan carried out, a review done — kept as
written and never brought in step with the code. It says so in its head.
_Avoid_: archive, old doc, legacy doc.

**Claim**:
A statement in a document that a reader could prove false from the repository: its code, tests,
data or generated output. A statement resting on a paper, an SOP or lab practice is not a claim in
this sense, however factual it sounds.
_Avoid_: assertion, fact, statement.
