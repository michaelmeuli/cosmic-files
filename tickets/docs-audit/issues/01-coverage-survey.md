# What the test suite actually covers, per area

Status: ready-for-agent
Priority: high
Type: task

## Question

What do the 415 `tb-sequencing` tests and the 98 app tests actually cover, area by area, and what
do they leave untouched?

[SEQUENCING_TESTING.md](../../../docs/SEQUENCING_TESTING.md) §3 answers this per *file*, in prose
written by hand, and §9 lists what is not covered. Neither has been checked against the suite since
it grew, and both are the input every later ticket needs: ticket 02 cannot say what is verified per
gene without it, and ticket 03 cannot judge which claims are worth pinning.

This is a survey, not a decision. Produce the facts; the decisions hang off them.

- Enumerate the tests per module and what each asserts, closely enough to tell a *frame* test
  (the reference matches the catalogue) from a *call* test (a mutated read gets the right verdict)
  from a *plumbing* test (serde, caching, filename parsing).
- Name, per gene, which drugs have a call test and which have none.
- Say which tests run on reads cut from the reference sequences (all of them, as far as §9 claims)
  and which on anything else — the synthetic AB1 fixtures of `batch.rs` and `indel_trace.rs`, the
  golden-calls snapshot, the `tb-refs` golden outputs.
- List what §3 and §9 claim that the suite does not bear out, and what the suite covers that
  neither mentions.

## Answer
