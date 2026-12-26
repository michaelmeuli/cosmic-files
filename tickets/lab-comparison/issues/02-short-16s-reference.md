# A short 16S reference can outscore full-length ones

Status: needs-triage
Priority: high

## Problem

One mismatch names *M. spongiae*: its record `NR_178462.1` covers only 400 of the read's 474 aligned
bases and wins at 99.50 % against 99.37 % for the full-length *M. chimaera* records. The rule that
prefers a clearly longer reference (`prefer_long_reference`,
[SHORT_REFERENCES.md](../../../docs/SHORT_REFERENCES.md)) applies to rpoB and hsp65 only.

## Decide

Extend that rule to 16S, or accept this case? `just lab-id-test` before and after shows what else moves.
