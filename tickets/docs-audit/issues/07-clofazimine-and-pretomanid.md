# Assert clofazimine and pretomanid, the two reportable drugs no test names

Status: ready-for-agent
Priority: normal
Type: task

## Problem

`clofazimine` and `pretomanid` appear nowhere in the test suite, only in doc comments — yet both are
reportable output:

- The catalogue grades 57 **clofazimine** rows under Rv0678. Rv0678's call tests assert
  `"bedaquiline"` and pass over the clofazimine half of the same string.
- **pretomanid** under ddn is graded *only* through the loss-of-function classes, so a pretomanid
  call can only ever arise from a loss-of-function call. ddn's two LoF tests do produce the string
  and assert `"delamanid"` alone.

Both are one assertion added to a test that already produces the drug name. Until then
`docs/EVIDENCE.md` reads `no call check` for two rows whose evidence is in fact one line away.

Found by [01](01-coverage-survey.md) §3.

## Done when

- [ ] An existing Rv0678 call test asserts `clofazimine` alongside `bedaquiline`
- [ ] An existing ddn loss-of-function test asserts `pretomanid` alongside `delamanid`
- [ ] The two `docs/EVIDENCE.md` rows read `call` (regenerate with `just evidence`)
- [ ] `just test` passes
