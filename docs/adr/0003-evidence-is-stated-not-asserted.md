# Evidence is stated, not asserted

No document of this analysis says a call is verified. Not "verified", not "validated", not "tested" —
there is no predicate at all. Each claim the app makes states instead **what was checked** and **what
that check ran on**, and says "not checked" in plain words where that is the answer.

The reason is that every resistance call in this fork rests on reads cut from the embedded reference
sequences with the mutation planted by hand. The suite is large — 426 tests in `tb-sequencing` alone
— and it is thorough about the things it covers: that each gene's reference and the WHO catalogue
agree at the position the code computes, that a planted allele produces the right finding, the right
verdict and the right drug name. What it has never done is take an `.ab1` file off the sequencer
whose result is known from another method and check that the app agrees. For identification that
check exists and is large: `just lab-id-test` compares the per-sample identification with the
laboratory's own `KEIM` over thousands of reads. For resistance there is nothing.

A column headed "Verified" would be read by the one person it is written for — whoever has to sign
this method off against the accredited handbook — as the claim that it had been. In a diagnostic
laboratory *validation* names a specific thing, done against known material to a written protocol,
and this is not that. Nor would hedging help: "partially verified", "verified in silico" and
"verified by unit test" all invite the reader to collapse them back to "verified" at the moment they
most need not to.

So the predicate is replaced by two closed vocabularies, applied per claim:

- **what was checked** — the coordinate frame, the call, the species naming, or nothing;
- **what it ran on** — a constructed read, a constructed trace, a synthetic AB1 file, a hand-built
  result, or a real read.

A reader who sees `call, constructed read` knows exactly what stands behind the number, and that it
is not a real sample. A reader who sees `frame, constructed read` knows the position is right and
nobody has ever put a mutation through it. Neither reading requires trusting the document's own
judgement of its evidence, which is the point: the document reports, it does not grade itself.

## Consequences

The document this produces is `docs/EVIDENCE.md`, written by `docs-audit/05`, and it is harder to
read than a tick list would be — two cells instead of one, and a vocabulary to learn. That cost
is accepted. The alternative was a single column that would have been wrong in the only direction that matters.

The vocabularies are closed, so a new kind of evidence needs a new term and a glossary entry rather
than a free-text cell; `GLOSSARY.md` holds them. `constructed read` is deliberately an exception to
`Read`, which `docs/README.md` ties to an AB1 file — a constructed read never passes through one,
and saying so was better than letting the settled term widen in silence.

It also follows that the missing real-read check is stated at the top of `EVIDENCE.md` rather than in
a limits section at the bottom. Closing it needs held-out samples with known results and a way to
keep lab numbers out of a public repository; that is a destination of its own, and until it exists
the honest thing is to put it where it cannot be missed.

The rule generalises beyond that one document: wherever this repository is tempted to describe its
own assurance, it names the check and the material instead. `references.lock` and
`golden_calls.txt` already work this way — they say what is pinned, not that the data is right.
