# How several genes fold into one verdict per drug

Status: ready-for-human
Priority: normal
Type: grilling
Blocked by: 01

## Question

The comparison reports one row per sample per drug ([map.md](../map.md)). Isoniazid is read by two
genes — the fabG1/inhA promoter and katG — so a sample can hold two verdicts for one drug. How do
they combine, and what happens when they disagree or when one of them has no verdict?

The laboratory's phenotypic records distinguish **`INH R high level`** from **`INH R low level`**,
which is the katG / inhA-promoter split itself: a katG finding is the high-level mechanism, an
inhA-promoter finding the low-level one. Whether the laboratory's *sequencing* verdict preserves
that distinction is what [01](01-obtain-lab-verdicts.md) will say, and it decides whether this is a
two-valued comparison or a three-valued one.

What has to be settled:

- Whether the folded answer is the strongest verdict among the genes, or whether a drug read by
  several genes gets a compound answer that keeps which gene carried it.
- What a sample contributes when one gene is resistant and the other has no verdict — the usual
  case, since [GLOSSARY.md](../../../GLOSSARY.md) says most genes can only ever be resistant or
  none, so a wild-type read yields nothing rather than "susceptible".
- Whether the high-level / low-level distinction is scored, reported beside the verdict, or ignored.
- Whether a drug with no read at all for a sample is a row with an empty app side, or no row.

Streptomycin has the same shape in principle — rpsL and rrs both bear on it — but rrs Mtb is out of
this map's scope for want of ground truth, so for now only isoniazid has two genes in play.

## Comments

2026-12-29: Opened while charting. Blocked: the answer depends on the vocabulary of the laboratory's
own verdict, which 01 establishes.
