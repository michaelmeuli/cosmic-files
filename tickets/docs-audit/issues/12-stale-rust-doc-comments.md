# The same claims rot in Rust doc comments

Status: ready-for-agent
Priority: normal
Type: task

## Problem

`tb-sequencing/src/catalogue_cds.rs` lines 1-18 still describe the catalogue engine as "shared by
`pnca`, `inha`, `katg`, `rv0678` and `atpe`" and speak of "the other four". There are eleven genes:
`gyra.rs`, `rpsl.rs` and `tlya.rs` landed on 2026-12-27 and the head of the module they share was
not touched. Every markdown document was kept in step that day; the doc comment was the one place
care missed.

[03](03-pinned-claims.md) pinned the markdown and noted that `docs_check` reaches none of this, and
that `cargo doc` will not catch it either — a doc comment can name five of eleven genes and build
cleanly. Out of scope there, so it is here.

## Done when

- [ ] The head of `catalogue_cds.rs` names all eleven genes, or names none and points at the
      `CdsGene` enum
- [ ] The module-level doc comments of the gene modules are read for the same kind of staleness and
      corrected
- [ ] A decision, recorded in this ticket, on whether `docs_check` should check a marked list inside
      a doc comment too — the `<!-- complete: CdsGene -->` marker has no equivalent in Rust, so this
      may be a `// complete: CdsGene` line or may be judged not worth it
- [ ] `just check` and `just test` pass
