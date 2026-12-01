# AB1 susceptibility report: the "Calls" and "Susceptible" columns

How to read `ab1_susceptibility_report*.pdf`, written by the AB1 module of cosmic-files, and why the two reads of sample
2025500636 (*rrl*, forward and reverse) get different verdicts in `ab1_susceptibility_report_2.pdf`.

Hand-written on 2026-11-30 from the cosmic-files source (`src/sequencing/`, `ANALYSIS_VERSION` 46). The code decides;
the rules are documented in more detail in
[`RESISTANCE.md`](RESISTANCE.md) and
[`REPORTS.md`](REPORTS.md).

## 1. The two columns in general

### Susceptible

| PDF | CSV `overall_susceptible` | Meaning |
|---|---|---|
| `S` | `susceptible` | The rules of this assay were met for "susceptible". |
| `R` | `resistant` | A resistance call was found. |
| empty | empty | **No verdict.** This is not "susceptible". |

- The verdict is made **per file (per read)**. Forward and reverse reads of one sample are never merged or compared, so
  one sample can show `R` on one row and `S` on the next.
- It comes only from this read's amplicon and the positions listed below. `S` says nothing about other genes, other
  positions or other drugs.
- It is computed from the **called bases** of the AB1 file (and their alignment). Peak heights never change the verdict;
  they are read only for the *rrl* warning below. Quality trimming (Phred 20, 15-base window) cuts only the ends of a
  read; a low-quality base inside the read is used as called.
- Technically each gene has its own verdict, and the row shows the first one that is not empty, in the order erm(41),
  rrl, rrs, 16S 3′ end, rrs Mtb, rrl Mtb, pncA, rpoB. A file holds one amplicon, so normally only one gene contributes.

| Gene column | Can be `S` | Can be `R` | Can be empty |
|---|---|---|---|
| erm(41) | yes | yes | yes |
| rrl (NTM) | yes | yes | yes |
| 16S | **no** | yes | yes |
| 16S 3'-End | **no** | yes | yes |
| rrs Mtb | **no** | yes | yes |
| rrl Mtb | **no** | yes | yes |
| pncA | yes | yes | yes |
| rpoB RRDR, rpoB 5', rpoB Xpert | yes | yes | yes |
| rpoB (NTM), hsp65 | no | no | always |

Only reads with a gene recognised from the file name, at least 96 % identity to a reference (or a poor read), and
within the report's age limit are listed (the new-files PDF has no age limit).

### Poor reads

A read is poor if it has no basecalls, if no 15-base window reaches Phred 20, if fewer than 100 bp remain after quality
trimming, or if the mean quality of the trimmed read is below 20. Without quality scores only the length counts. This
applies to every gene.

A poor read is listed whatever its identity, so that a failed run shows, with **no species, no verdict and no calls**.
"Susceptible" reads `(!)` and "Calls" gives the reason in red, for example
`POOR READ: no part of the read reaches Phred 20. No species or calls.` The preview pane is not affected by this rule.

### Warnings: `(!)`

A row with a mixed-read warning is red: `S (!)`, `R (!)` or `(!)` under "Susceptible", and the text starting with
`WARNING` first under "Calls" (CSV column `warning`; the preview pane shows it in front of the verdict). **Check the
chromatogram** before using such a result. The verdict itself is not changed.

| Warning | Given for | When |
|---|---|---|
| `WARNING mixed read: resistance rests on a mixed basecall …` | rrl, 16S, 16S 3'-End, rrs Mtb, rrl Mtb, pncA, rpoB | `R`, and every resistance finding is a mixed call that also includes a susceptible allele |
| `WARNING possible mixed read: second peak …` | rrl (NTM) only | `S`, but the trace has a second peak at *E. coli* 2058 or 2059 (at least 25 % of the stronger signal) |
| `WARNING mixed read: erm(41) position 28 …` | erm(41) | empty verdict, position 28 mixed including T |

**No warning does not prove a pure population.** The second-peak check covers only *rrl* 2058/2059, needs at least one
flanking sequence to be found, and its 25 % limit was set on only six reads.

### Calls

The cell is a text list of what was found at the diagnostic positions. **Wild-type calls are left out**: a catalogue
site read as the reference base (`A2279A`, `G1403G`, `T28T`) and the position call `A2058/A2059 wildtype` are not
listed. An empty cell therefore means "nothing to list", which can also happen when no site was read at all; it is not a
susceptible verdict. The preview pane still shows every site. Reports written by older versions list wild-type calls too,
for example the `A2279A` and `A2058/A2059 wildtype` in section 3.

| Element | Meaning |
|---|---|
| `, ` | separates calls of one gene |
| ` \| ` | separates genes (normally not seen: one gene per file) |
| `A2279G` | reference (wild-type) base `A`, position `2279`, observed base `G` |
| `p.His57Asp` | protein change: wild-type amino acid, codon, observed amino acid |
| `c.-11A>G` | nucleotide change in gene coordinates; negative = upstream of the start codon |
| `E.coli: A2058G` | the same site in *E. coli* numbering |
| `(…)` | drugs, WHO confidence grade or source of a resistance call, or a note |
| `R`, `Y`, `M`, `K`, `S`, `W` (also `B`, `D`, `H`, `V`) | mixed basecall (IUPAC): R = A/G, Y = C/T, M = A/C, K = G/T, S = C/G, W = A/T, B/D/H/V = three bases |
| `?` | position not covered by the read (erm(41), rrs Mtb, rrl Mtb; other genes leave it out) |
| `del` | the read has a deletion there |
| `[catalogue not validated for this species]` | an Mtb catalogue was applied to a read whose best hit is not *M. tuberculosis* (complex); indicative only |

Two kinds of call exist, and one cell may contain both:

- **Position call** (words such as `Mutation 2058/2059`, `C28`, `A1248`): the base between two fixed flanking
  sequences in the read. The flanks must match exactly, on either strand; otherwise there is no position call.
- **Catalogue call** (`A2279G …`): a catalogued site read through the alignment to a reference, listed unless it is wild
  type.

Positions are those of the reference used (they differ between species), so compare sites by the *E. coli* name or the amino acid.

## 2. Per gene

Examples marked *(report)* are copied from existing reports (shortened where noted); the others show the format as the
code builds it.

### 2.1 erm(41): inducible macrolide resistance, *M. abscessus* complex

**Calls**: the position 28 call, then every loss-of-function (LOF) site that is not wild type.

| Text | Meaning |
|---|---|
| `C28`, `G28`, `A28` | non-inducible variant at position 28 |
| `T28` | inducible resistance variant |
| `Position 28 mixed, includes T` | mixed base with T, e.g. C/T (warning) |
| `Position 28 undetermined` | flanks found, but the base is `N` or a mixed base without T |
| `C19? (p.Arg7*: in primer, not testable)` | this LOF site lies in the forward primer |
| `T28C (p.Trp10Arg: loss of function)` | LOF change; the whole codon translates to the catalogued amino acid |
| `…(other change in the codon, not p.…)` | listed base, but the codon does not give the catalogued amino acid |

Example: `T28, C19? (p.Arg7*: in primer, not testable)` → `R`.

**Susceptible**

1. *M. abscessus* subsp. *massiliense* as top hit: always `S` (non-functional erm(41)), even if `T28` is printed.
2. Otherwise any LOF call: `S`, even with T at position 28.
3. Otherwise position 28: C/G/A = `S`, T = `R`.
4. Otherwise (mixed, undetermined or flanks not found): empty. Unlike *rrl*, a mixed base here gives **no** verdict;
   with T in the mix the row carries a warning.

### 2.2 rrl (23S rRNA), NTM: macrolides

**Calls**: the position call for *E. coli* 2058/2059 (unless wild type), then every covered catalogue site that is not
wild type.

| Position call | Meaning |
|---|---|
| `A2058/A2059 wildtype` | both bases called `A`; not printed in "Calls" (CSV column `rrl_position_2058_2059` only) |
| `Mutation 2058/2059` | a base or mix without A at either position |
| `Mutation 2058/2059 (mixed basecall)` | otherwise, a mixed base that includes A and a non-A base |
| `2058/2059 undetermined` | `N` at one position and no mutation at the other |
| (absent) | a flanking sequence did not match |

Catalogue sites (ntm-db) are *E. coli* 2057, 2058, 2059, 2069 and 2082. Their species numbering:

| *E. coli* | *M. abscessus* | *M. avium* | *M. intracellulare* |
|---|---|---|---|
| 2057 | 2269 | 2278 | 2265 |
| 2058 | 2270 | 2279 | 2266 |
| 2059 | 2271 | 2280 | 2267 |
| 2069 | 2281 | 2290 | 2277 |
| 2082 | 2293 | 2303 | 2289 |

Tag forms:

- resistance allele: `A2279C (macrolides, E.coli: A2058C)`
- mixed: `A2279R (mixed A/G; macrolides, E.coli: A2058G)`; the *E. coli* name shows the resistance allele in the mix

For other species there are no catalogue tags, only the position call.

Example: `Mutation 2058/2059, A2279R (mixed A/G; macrolides, E.coli: A2058G)` → `R`.

**Susceptible**

1. Any catalogue resistance allele, also within a mixed base: `R`.
2. Otherwise the position call: wildtype = `S`, mutation = `R`.
3. Otherwise, if the alignment shows wild type at both 2058 and 2059: `S`.
4. Otherwise: empty.

A resistance allele at 2057, 2069 or 2082 with wild-type 2058/2059 gives `R` and is also listed in
`rare_mutations*.csv`, where `rrl_position_2058_2059` reads `A2058/A2059 wildtype`.

**Species columns**: the complex of the tied top hits (for example `M. avium complex (MAC)` or
`M. chelonae/abscessus complex`, without a subspecies), `Mycobacterium sp.` if the tie spans several complexes, and the
tied species only when none belongs to a complex.

### 2.3 16S (rrs, 5′ part): aminoglycosides

**Calls**: covered catalogue sites that are not wild type (*E. coli* 1406, 1408, 1409; species numbering, for example
1373/1375/1376 in *M. abscessus*). Resistance: `A1375G (amikacin, E.coli: A1408G)`. Mixed:
`A1375R (mixed A/G; amikacin, E.coli: A1408G)`. Deletion: `A1375del`. Uncovered sites are left out too, so the cell is
empty both for wild-type reads and for reads that do not reach the sites (the usual 5′ identification read).

**Susceptible**: `R` if a resistance allele is read, otherwise empty. Never `S`.

### 2.4 16S 3'-End

**Calls**: position 1248, then the same aminoglycoside sites and tag forms as in 2.3.

| Text | Meaning |
|---|---|
| `A1248` | *M. marinum* type (*report*) |
| `G1248` | *M. ulcerans* type |
| `C1248`, `T1248` | another base |
| `Position 1248 undetermined` | flanks found, `N` or mixed base between them |

Position 1248 is a **species marker, not a resistance call**. It names a species only if the rest of the evidence points
to *marinum*/*ulcerans*; otherwise the species columns say `not diagnostic (top: M. …)`.

**Susceptible**: `R` if an aminoglycoside resistance allele is read, otherwise empty. Never `S`.

### 2.5 rrs Mtb: aminoglycosides and capreomycin, *M. tuberculosis* complex

**Calls**: the five H37Rv sites 1401, 1402, 1403, 1483, 1484 (*E. coli* 1408, 1409, 1410, 1490, 1491) are listed unless
wild type; other catalogued alleles follow only if present.

- not covered: `C1483?`; deleted: `A1401del (E.coli: A1408del)`
- resistance: `A1401G (<drugs>, E.coli: A1408G)`; a drug graded only interim is followed by `(interim)`
- mixed: `A1401R (mixed A/G; <drugs>, E.coli: A1408G)`
- elsewhere: `C1445T (uncertain significance)`, without an *E. coli* name

Example: `C1483?, G1484?, C1328T (uncertain significance), C1445T (uncertain significance)` → empty.

**Species columns**: the amplicon does not separate species, so they are named as for 16S: the complex of the tied top
hits (for example `M. tuberculosis complex`), `Mycobacterium sp.` if the tie spans several complexes, and the tied
species only when none belongs to a complex. A perfect *M. tuberculosis* read reads `Mycobacterium sp.`: its amplicon is
identical to that of the *M. kansasii* complex and some other species. So `Mycobacterium sp.` does not speak against
*M. tuberculosis*.

**Susceptible**: `R` for a WHO-associated resistance allele (also within a mixed base), otherwise empty. Never `S`, even
if all five sites are wild type. "Uncertain significance" alleles do not change the verdict.

### 2.6 rrl Mtb: linezolid, *M. tuberculosis* complex

**Calls**: eleven H37Rv sites are listed unless wild type: 2270, 2293, 2299, 2689, 2737, 2741, 2742, 2743, 2746, 2810, 2814
(*E. coli* 2032, 2055, 2061, 2451, 2499, 2503, 2504, 2505, 2508, 2572, 2576); other catalogued alleles follow if
present.

- not covered: `G2814?`; deleted: `G2814del (E.coli: G2576del)`
- resistance: `G2814T (WHO interim, protocol 32.43604; E.coli: G2576T)`; the source is named instead of the drug
- mixed: `G2814K (mixed G/T; WHO interim, protocol 32.43604; E.coli: G2576T)`
- one half of a double mutation: `… (part of a double mutation in protocol 32.43604; …)`
- the insertion appears as a prefix: `n.2269_2270insT (…)`, also on a wild-type base

**Susceptible**: `R` for a WHO allele, a single mutation named in the protocol, the insertion, or **both** halves of a
protocol double mutation (G2270A + C2737A, or G2293A + A2810T). A single half is not enough unless it is itself a
listed resistance allele. Otherwise empty; never `S`. No macrolide statement is made.

**Species columns**: named by complex as for rrl (NTM), section 2.2.

### 2.7 pncA: pyrazinamide, *M. tuberculosis* complex

**Calls**: **only changes**. A wild-type read has an empty cell. Each entry is the site followed by its note.

| Example | Meaning |
|---|---|
| `c.195C>T (pyrazinamide, Not assoc w R)` | catalogued, not associated with resistance *(report)* |
| `p.His57Asp (pyrazinamide, Assoc w R)` | catalogued amino-acid change |
| `c.-11A>G (pyrazinamide, Assoc w R)` | catalogued promoter change |
| `p.His57Asp/His Asp/His (mixed; pyrazinamide, …)` | mixed codon (the alleles are repeated after the site) |
| `… (mutation, untested)` | change not in the catalogue |
| `… premature stop (check read)`, `… frameshift (check read)` | probable read error or unlisted change |
| `… in-frame indel (not assessed)`, `… promoter indel (not assessed)` | unlisted indel |
| `… unresolved codon (check read)`, `… (unresolved base, check read)` | `N` or unclear base |

The CSV writes the same entries as `site: note`, separated by `;`.

**Susceptible**

- `R`: a catalogued allele or indel graded "Assoc w R" or "Assoc w R - Interim", also within a mixed base.
- `S`: **every** catalogue site covered and wild type or "Not assoc w R (- Interim)", with no unlisted indel and no
  unlisted amino-acid or promoter change (synonymous changes are allowed). So `S` with an empty cell is normal.
- empty: anything else (incomplete coverage, uncatalogued or uncertain change, unclear base). An empty cell with an
  empty verdict can simply mean incomplete coverage.

### 2.8 rpoB, Mtb regions (rpoB RRDR, rpoB 5', rpoB Xpert): rifampicin

**Calls**: **only changes** (RRDR codons 426–452, V170F, I491F and RRDR indels).

| Example | Meaning |
|---|---|
| `p.Ser450Leu (rifampicin, Assoc w R)` | catalogued resistance change |
| `p.… (rifampicin, …, RRDR rule)` | any other missense change in codons 426–452 |
| `p.Ser450Leu/Ser Leu/Ser (mixed; rifampicin, …)` | mixed codon |
| `c.…del (rifampicin, …, in-frame RRDR indel)` | in-frame indel in the RRDR |
| `… (mutation, untested)`, `… (mixed, untested)` | not graded |
| `… stop codon (check read)`, `… frameshift (check read)`, `… unresolved codon (check read)` | check the trace |

`[catalogue not validated for this species]` is added when the best hit is not *M. tuberculosis*, even if there is no
change to list.

**Susceptible**

- `R`: a resistance allele graded interim or higher, any missense change in the RRDR, or an in-frame RRDR indel.
- `S`: all 27 RRDR codons covered and wild type (synonymous changes allowed) and nothing unclear.
- empty: RRDR incompletely covered (for example a 5′-region read), frameshift, stop, or an ungraded change elsewhere.

### 2.9 rpoB (NTM, primers 2573f/3337r) and hsp65

Species identification only. **Calls** and **Susceptible** are always empty.

## 3. Sample 2025500636: why the forward and reverse read disagree

The table shows the verdicts of the report that raised the question (`ANALYSIS_VERSION` 44). Since version 46 they are
unchanged but marked: 19 F is `R (!)` with the position call `Mutation 2058/2059 (mixed basecall)`, and 21 R is `S (!)`
with the second-peak warning.

| | `2025500636 CLR_MCLR 19 F.ab1` | `2025500636 CLR_MCLR 21 R.ab1` |
|---|---|---|
| Susceptible | `R` | `S` |
| Position call | `Mutation 2058/2059` | `A2058/A2059 wildtype` |
| *E. coli* 2058 (*M. avium* 2279) | `A2279R (mixed A/G; …)` | `A2279A (E.coli: A2058A)` |
| Other catalogue sites (2057, 2059, 2069, 2082) | wild type | wild type |

**Both traces show two peaks at position 2058. The basecaller recorded both bases for the forward read, but only one
for the reverse read.**

Values read from the two AB1 files (basecaller KB 1.4.1.8; analysed trace channels at the called peak). The reverse read
shows the opposite strand, so its C is G on the forward strand and its T is A.

| | Forward read | Reverse read |
|---|---|---|
| Base position in the file's basecalls | 101 | 682 |
| Called base | `R` (A/G) | `T` (= A on the forward strand) |
| Quality (Phred) of that base | 25 | **14** |
| Signal for A (forward strand) | 646 | 271 (as T; peak maximum 275) |
| Signal for G (forward strand) | 669 | **457** (as C) |
| For scale: signal at the neighbouring position 2059 | 992 (A) | 1413 (T = A) |

- **Forward read**: A and G are almost equally high, the basecaller writes `R`. cosmic-files counts a mixed base that
  contains a non-A base as resistance: `R`.
- **Reverse read**: the G signal (seen as C) is *higher* than the A signal (seen as T), yet the file's basecall is `T`,
  with a low quality of 14. cosmic-files takes only that letter, turns it into `A`, and finds A2058/A2059: `S`. The file
  does not say why the basecaller chose the lower peak. The low quality does not remove the base, because trimming only
  cuts read ends, and the exact flanking sequences around it are intact.

**Interpretation.** The `S` of the reverse read is an artefact of its basecall and should not be taken as evidence of
susceptibility. Both traces are consistent with a **mixed population (A and G at *E. coli* 2058, heteroresistance)**,
that is with the forward read's `R` (A2058G, macrolides). Peak heights in Sanger traces do not measure the proportion of
the two variants reliably (here about 1:1 in one direction and about 1:1.7 in the other). Inspect both chromatograms and
confirm according to the laboratory's procedure (repeat sequencing and/or phenotypic testing) before reporting.

**General consequence.** A mixed position can be reported as `S` if the basecaller writes a single base. cosmic-files
flags this for *rrl* 2058/2059 (see "Warnings" above), but not for other sites or genes. Still check the trace when the
two directions disagree.
