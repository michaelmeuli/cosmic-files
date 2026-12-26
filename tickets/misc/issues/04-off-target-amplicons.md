# Drop off-target 16S 3'-end amplicons

Status: needs-triage
Priority: low

## Problem

Some GTDB entries in the 16S 3'-end pool have odd lengths and look like off-target products of the
in-silico PCR ([PREVIEW_REVIEW.md](../../../docs/PREVIEW_REVIEW.md), finding 9). They are not expected to
change a call. A limit on the product length in `tb-refs` would remove most of them.
