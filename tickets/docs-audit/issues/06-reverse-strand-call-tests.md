# The strand column reports the orientation branch, not the gene's frame

Status: ready-for-agent
Priority: normal
Type: task

## Problem

[EVIDENCE.md](../../../docs/EVIDENCE.md) says its strand cell names "which strands a read carrying
this claim's own allele has been run on". For the catalogue-CDS genes a `both` cell does not
establish that, and cannot: the shared engine's `identify_sequence` reverse-complements the query
itself, aligns both orientations and keeps the better hit. A test that feeds
`reverse_complement(forward)` therefore has the engine compute the reverse complement of the reverse
complement, and `complement_base` is an involution on every code it maps (A/T, G/C, R/Y, K/M, B/V,
D/H, S, W) — so the bytes reaching the gene's catalogue frame, its codon arithmetic and its verdict
fold are **identical to the forward read's**. The only thing such a test can fail on is the
`rev.identity > fwd.identity` comparison, one strict inequality in shared code, for a reference of
700 to 3,300 bp aligned against its own reverse complement.

This was found the wrong way round. [01](01-coverage-survey.md) §3 counted the seven catalogue genes
with no reverse-strand call test and read the absence as a gap; the earlier version of this ticket
proposed seven assertions to close it. But of the four genes that do carry the test, pncA is the
only one whose cell is earned — it cuts at the primers before aligning, so its `query_start`
arithmetic really does differ by orientation, and `batch.rs` flips a synthetic AB1 whose traces are
not a byte-string reverse complement. gyrA, rpsL and tlyA use the same construction as the proposed
seven, so their `both` cells rest on the same tautology and **overclaim today**. The finding is not
that seven rows are missing a check; it is that the column means less than it reads for ten of the
eleven catalogue genes.

Writing the seven tests would buy ten `both` cells with an assertion that cannot fail. That is prose
implying more assurance than the tests give, on the page written for whoever signs the method off —
the failure this effort exists to remove. The map's standing preference ("a claim nobody can check
is worse than no claim") and
[ADR 0003](../../../docs/adr/0003-evidence-is-stated-not-asserted.md) ("the document reports, it does
not grade itself") both point the other way: fix the claim, not the test count.

[SEQUENCING_TESTING.md](../../../docs/SEQUENCING_TESTING.md) §5 is where the false obligation comes
from. It prescribes "both strands" for every new call without saying what that establishes for a
gene whose orientation is decided in the shared engine, and so generates work that cannot mean what
it says.

Where orientation is *not* free, and a reverse read establishes something: the single-base-gap trace
check, whose peak spacing a byte-string reverse complement cannot reach at all. That is
[47](47-reverse-trace-read.md), which needs this ticket's vocabulary first.

## Done when

- [ ] `EVIDENCE.md`'s strand vocabulary distinguishes a constructed read re-complemented by the
      shared engine from a read that is reverse in fact, and the new term has a `GLOSSARY.md` entry,
      since ADR 0003 closes the vocabularies
- [ ] The catalogue-CDS rows carry it: gyrA, rpsL and tlyA no longer read `both`, the seven rows no
      longer read `forward only` as though a missing test were the issue, and pncA keeps the
      stronger cell its primer-relative offsets and flipped synthetic AB1 have earned
- [ ] `SEQUENCING_TESTING.md` §5 says what "both strands" does and does not establish for a gene
      going through the shared engine, so it stops prescribing a check that cannot mean what it says
- [ ] `map.md`'s Decisions so far records the reframing, since the coverage survey's finding is
      quoted there as a fact the later tickets turn on
- [ ] `docs/EVIDENCE.md` regenerated with `just evidence` and committed
- [ ] `just test` passes

## Comments

2027-01-02: rewritten. The original ticket proposed reverse-strand call tests for inhA, katG,
Rv0678, atpE, ethA, ddn and embB; tracing the engine showed those tests cannot fail on anything
gene-specific, and that gyrA, rpsL and tlyA already claim `both` on that basis. No `ANALYSIS_VERSION`
bump either way: no call changes.
