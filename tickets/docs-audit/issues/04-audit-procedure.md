# How a document is audited, and in what order

Status: ready-for-human
Priority: normal
Type: grilling

## Question

What does auditing one document consist of, and which documents go first?

The destination is that every claim in the fork's own documentation is checked against the code. For
that to be finishable rather than endless, "checked" needs a definition an agent can apply without
asking, and the 24 in-scope files need an order.

Open points:

- **What counts as a claim.** A sentence naming a function, constant, file or threshold is checkable.
  A sentence explaining why a rule exists is not, but may still be wrong. Where is the line?
- **What the audit does to a document.** Correct it in place; split anything that turns out to be two
  documents; delete what the code no longer does. Does an audited file carry a marker — the commit it
  was checked against, a date — or does the ticket record that instead?
- **Order.** Candidates for first: `SEQUENCING_TESTING.md` (ticket 01 rewrites it anyway),
  `RESISTANCE.md` (the biggest and most load-bearing), `SEQUENCING_INTERNALS.md` (the index the
  others hang off), or the smallest file (to settle the procedure cheaply before the big ones).
- **Size of a slice.** One document per session, or one area across several documents? `RESISTANCE.md`
  alone is 460 lines and cross-references five others, so per-file may not be the natural unit.
- **What to do with what the audit finds.** A wrong claim may mean the *code* is wrong, not the prose
  — today's session found the Rv0678 start-codon bug that way. Does such a find become a ticket on
  this map, a ticket on another epic, or a fix in place?

The inherited file-manager documents are out of scope (see the map); this ticket decides the wording
of the one-line note they carry.

## Answer
