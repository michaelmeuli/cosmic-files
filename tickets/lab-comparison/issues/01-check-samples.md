# Check the open mismatches in the lab's records

Status: ready-for-human
Priority: normal

## Problem

Samples in the private `LAB_MISMATCHES.md` (folder: `CLAUDE.local.md`) that are not ticked. Their
reasons (contamination, plate transposition, short reference) are assumptions until the sample
history is checked, which only the lab can do.

## Done when

- [ ] Every sample is ticked, with the reason found.
- [ ] A cause that lies in the app has its own ticket.

## Comments

2027-01-02: One sample left. The count in the title was stale - it said 13 while only two were open.
One of those two was checked and ticked: hsp65 is ordered only on a *M. kansasii*/*gastri* 16S
(AHB 32.50103), so its two hsp65 reads say the laboratory's own 16S named the kansasii complex as
the app does, and the reported species is not an answer the ordered workup can produce. The app's
16S call is the correct one. The cause that lies in the app got its own ticket,
[07](07-refining-gene-scope.md), and the check also cleared a case that `read-trimming/03` had been
carrying as evidence. Details in the private notes (`lab-comparison-07.md`).
