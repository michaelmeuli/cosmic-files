# AB1 susceptibility report: the "Calls" and "Susceptible" columns

_Read against the code: not yet._

How to read `ab1_susceptibility_report*.pdf`, written by the AB1 module of cosmic-files.

- When the report is written, which files it lists and how to adjust it:
  [SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md).
- The rules behind the verdicts: [RESISTANCE.md](RESISTANCE.md).
- What each of these calls rests on, gene by gene and drug by drug — the catalogue it is read
  against, what has been checked and on what, and where the answer is "not checked":
  [EVIDENCE.md](EVIDENCE.md).

Written from the source in `tb-sequencing/src/`. Where this page and the code differ, the code decides.

## 1. The two columns in general

In the species columns of every gene, a hit outside the family Mycobacteriaceae is named by genus
alone, e.g. `Corynebacterium sp.`; tied genera are all listed, joined by `/`
([REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name)).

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
  rrl, rrs, 16S 3′ end, rrs Mtb, rrl Mtb, pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA, rpoB. A file holds one amplicon, so normally only one gene contributes. <!-- complete: CdsGene -->

| Gene column | Can be `S` | Can be `R` | Can be empty |
|---|---|---|---|
| erm(41) | yes | yes | yes |
| rrl (NTM) | yes | yes | yes |
| 16S | **no** | yes | yes |
| 16S 3'-End | **no** | yes | yes |
| rrs Mtb | **no** | yes | yes |
| rrl Mtb | **no** | yes | yes |
| pncA | yes | yes | yes |
| inhA | **no** | yes | yes |
| katG | **no** | yes | yes |
| Rv0678 | **no** | yes | yes |
| atpE | **no** | yes | yes |
| ethA | **no** | yes | yes |
| ddn | **no** | yes | yes |
| embB | **no** | yes | yes |
| gyrA | **no** | yes | yes |
| rpsL | **no** | yes | yes |
| tlyA | **no** | yes | yes |
| rpoB RRDR, rpoB 5', rpoB Xpert | yes | yes | yes |
| rpoB (NTM), hsp65 | no | no | always |

Only reads with a gene recognised from the file name, at least 96 % identity to a reference (or a poor read), and
within the report's age limit are listed
([details](SUSCEPTIBILITY_REPORT.md#3-which-files-are-listed)).

A species column reads `no match >= 96%` if the best hit of that source is below 96 % identity, for example when the
read is listed because only the other source matches it. This applies to every gene. Only hits whose
alignment covers at least 100 reference bases (`MIN_SPECIES_SPAN`), or 400 for a 5'-part 16S read
(`MIN_SPECIES_SPAN_16S`), count for the species and its identity; if no hit of a source does, its species column
reads `no alignment >= 100 bp` (`>= 400 bp` for 16S).

The species column of an *M. tuberculosis* complex rrs read (#289/#261, handbook 32.43613) reads
`not used for identification` (`NO_SPECIES_ASSAY`): its 212 bp product lies in a stretch the complex shares with the
*M. kansasii* complex and others, so the read is scored for resistance only. The inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA columns
(32.43609, 32.43610, 32.43620, 32.43618) read the same: those assays, too, are run once the complex is known from
outside sequencing.

### Poor reads

A read is poor if it has no basecalls, if no 15-base window reaches Phred 20, if fewer than 100 bp remain after quality
trimming, or if the mean quality of the trimmed read is below 20. Without quality scores only the length counts. This
applies to every gene.

A poor read is listed whatever its identity, so that a failed run shows, with **no species, no verdict and no calls**.
"Susceptible" reads `(!)` and "Calls" gives the reason in red, for example
`POOR READ: no part of the read reaches Phred 20.` The preview pane applies the same check: a poor read
gets no calls or verdict there either ([PREVIEWS.md](PREVIEWS.md#3-common-layout)).

### Warnings: `(!)`

A row with a warning is red: `S (!)`, `R (!)` or `(!)` under "Susceptible", and the warning text first under "Calls"
(CSV column `warning`; the preview pane shows it too). **Check the chromatogram** before using such a result. A warning
does not change the verdict. A read can have several warnings, listed in the order of the table.

| Warning | Given for | When |
|---|---|---|
| `POOR READ: …` | every gene | the read is too poor to use ([Poor reads](#poor-reads)); no other warning is given |
| `NOT THE M. TUBERCULOSIS COMPLEX: best match …` | the *M. tuberculosis* complex resistance assays: rpoB (Mtb regions), rrs Mtb, rrl Mtb, pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA | no complex member is among the best matches, or the best match is below 96 %: possible contamination <!-- complete: CdsGene --> |
| `MIXED TRACE: second peak at … positions` | every gene | second peaks (at least 25 % of the stronger signal) or mixed basecalls at 5 or more positions of the good-quality part of the read: mixed culture, contamination or a noisy read ([RESISTANCE.md](RESISTANCE.md#mixed-trace-whole-read-every-gene)) |
| `WARNING mixed read: resistance rests on a mixed basecall …` | rrl, 16S, 16S 3'-End, rrs Mtb, rrl Mtb, pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA, rpoB | `R`, and every resistance finding is a mixed call that also includes a susceptible allele <!-- complete: CdsGene --> |
| `WARNING possible mixed read: second peak …` | rrl (NTM) only | `S`, but the trace has a second peak at *E. coli* 2058 or 2059 (at least 25 % of the stronger signal) |
| `WARNING mixed read: erm(41) position 28 …` | erm(41) | empty verdict, position 28 mixed including T |

**No warning does not prove a pure population.** A single hidden second peak is only checked at *rrl* 2058/2059. That check
needs at least one flanking sequence to be found, and its 25 % limit was set on only six reads. At any other site, a
second peak gives no warning unless the read reaches the 5 positions of `MIXED TRACE`.

### Calls

The cell is a text list of what was found at the diagnostic positions. **Wild-type calls are left out**: a catalogue
site read as the reference base (`A2279A`, `G1403G`, `T28T`) and the position call `A2058/A2059 wildtype` are not
listed. An empty cell therefore means "nothing to list", which can also happen when no site was read at all; it is not a
susceptible verdict. The preview pane still shows every site. Reports written by older versions list wild-type calls too,
for example `A2279A` and `A2058/A2059 wildtype`.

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
| `?` | position not covered by the read (rrs Mtb, rrl Mtb; other genes leave it out) |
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

**Calls**: the position 28 call, then every loss-of-function variant site that was read and is not wild type. Sites that
were not read are not listed: those the read does not cover, and p.Arg7\* (C19T), which lies in the forward primer and
can never be tested.

| Text | Meaning |
|---|---|
| `C28`, `G28`, `A28` | non-inducible variant at position 28 |
| `T28` | inducible resistance variant |
| `Position 28 mixed, includes T` | mixed base with T, e.g. C/T (warning) |
| `Position 28 undetermined` | flanks found, but the base is `N` or a mixed base without T |
| `T28C (p.Trp10Arg: loss of function)` | a loss-of-function variant; the whole codon translates to the catalogued amino acid |
| `…(other change in the codon, not p.…)` | listed base, but the codon does not give the catalogued amino acid |

Example: `T28` → `R`.

**Susceptible**

1. *M. abscessus* subsp. *massiliense* as top hit: always `S` (non-functional erm(41)), even if `T28` is printed.
2. Otherwise any loss-of-function variant call: `S`, even with T at position 28.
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

A resistance allele at 2057, 2069 or 2082 with wild-type 2058/2059 gives `R`, while
`rrl_position_2058_2059` still reads `A2058/A2059 wildtype`.

**Species columns**: the complex of the tied top hits (for example `M. avium complex (MAC)` or
`M. chelonae/abscessus complex`, without a subspecies), `Mycobacterium sp.` if the tie spans several complexes, and the
tied species only when none belongs to a complex. `M. avium complex (MAC)` is used only when different MAC species tie
exactly; if the tied top hits are all one MAC species, the column names it (for example `Mycobacterium colombiense`;
*M. intracellulare* deflines of any subspecies count as `Mycobacterium intracellulare`). `M. fortuitum complex` works
the same way: a single species of it is named (for example `Mycobacterium smegmatis`). If every tied top hit is
*M. avium* (NCBI taxid 1764, any
subspecies), the column reads `Mycobacterium avium` instead of the MAC label; the same holds for every gene except the
16S 3′ end and rpoB. For rpoB, if the tied top hits are all MAC, a single hit is named as written (for example
`Mycobacterium avium subsp. hominissuis`), several hits that are all *M. avium* give `Mycobacterium avium`, and any
other tie `M. avium complex (MAC)`.

### 2.3 16S (rrs, 5′ part): aminoglycosides

**Calls**: covered catalogue sites that are not wild type (*E. coli* 1406, 1408, 1409; species numbering, for example
1373/1375/1376 in *M. abscessus*). Resistance: `A1375G (amikacin, E.coli: A1408G)`. Mixed:
`A1375R (mixed A/G; amikacin, E.coli: A1408G)`. Deletion: `A1375del`. Uncovered sites are left out too, so the cell is
empty both for wild-type reads and for reads that do not reach the sites (the usual 5′ identification read).

**Susceptible**: `R` if a resistance allele is read, otherwise empty. Never `S`.

**Species columns**: as in 2.2, except for *M. intracellulare* (NCBI taxid 1767, any subspecies, also under the old
names *M. chimaera* and *M. yongonense*). If every tied top hit is *M. intracellulare*, the column names the species,
and the subspecies from 16S position 403 (Soetaert et al. 2016; H37Rv rrs nt 455), read between two fixed flanks like
the position calls above:

| Position 403 | Tied top hits | Species column |
|---|---|---|
| `T` | include subsp. *chimaera* (NCBI), or *M. intracellulare* (GTDB, whose species includes chimaera) | `Mycobacterium intracellulare subsp. chimaera` |
| `C` | include subsp. *intracellulare* or *M. intracellulare* without subspecies | `Mycobacterium intracellulare subsp. intracellulare` |
| anything else: the base disagrees with the hits, is mixed, `N`, `A` or `G`, the flanks are missing, or the hits are subsp. *yongonense* | | `Mycobacterium intracellulare` |

The base alone names nothing: other MAC species (for example *M. marseillense*) also carry `T`, so a tie with another
species keeps `M. avium complex (MAC)`.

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
| `frameshift not supported by the trace (check read)`, `catalogue p.… not supported by the trace (check read)` | a single-base indel the peak spacing says the basecaller produced itself, unlisted or matching a catalogue row: reported without a grade ([RESISTANCE.md](RESISTANCE.md#a-single-base-indel-must-be-supported-by-the-trace)) |
| `… in-frame indel (not assessed)`, `… promoter indel (not assessed)` | unlisted indel |
| `… unresolved codon (check read)`, `… (unresolved base, check read)` | `N` or unclear base |

The CSV writes the same entries as `site: note`, separated by `;`.

**Susceptible**

- `R`: a catalogued allele or indel graded "Assoc w R" or "Assoc w R - Interim", also within a mixed base. A
  single-base indel counts only where the chromatogram supports it.
- `S`: **every graded** catalogue site read as wild type or "Not assoc w R (- Interim)", with no unlisted indel and no
  unlisted amino-acid or promoter change (synonymous changes are allowed). It is a statement about pncA, not about
  pyrazinamide ([ADR 0004](adr/0004-a-verdict-is-about-the-gene.md)), so the "Calls" cell carries the note
  `all graded pncA sites wild type` beside it; the column heading names no gene.
- empty: anything else (a graded site unread, an uncatalogued or uncertain change, an unclear base). An empty cell with
  an empty verdict can simply mean the read stopped short of a graded site, which the `READ STOPPED SHORT` warning
  then names.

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

### 2.9 inhA (with the fabG1 promoter), katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA, *M. tuberculosis* complex

**Calls**: **only changes**, written exactly as for pncA (same engine, same WHO catalogue, same notes). inhA calls carry
isoniazid and ethionamide, katG isoniazid, Rv0678 bedaquiline and clofazimine, atpE bedaquiline, ethA ethionamide, embB ethambutol,
ddn delamanid and pretomanid, gyrA levofloxacin and moxifloxacin, rpsL streptomycin, tlyA capreomycin.

| Example | Meaning |
|---|---|
| `c.-777C>T (ethionamide, isoniazid, Assoc w R)` | catalogued fabG1 promoter change (inhA numbering) |
| `p.Ser315Thr (isoniazid, Assoc w R)` | catalogued amino-acid change (katG) |
| `p.Leu117Arg (bedaquiline, clofazimine, Assoc w R)` | catalogued amino-acid change (Rv0678) |
| `p.Asp28Gly (bedaquiline, Assoc w R - Interim)` | the bedaquiline binding site (atpE) |
| `p.Gly153* (ethionamide, Assoc w R, loss of function: premature stop)` | a premature stop the catalogue doesn't list by position, graded as the gene's loss-of-function class ([RESISTANCE.md](RESISTANCE.md#loss-of-function)) |
| `c.457del (pyrazinamide, Assoc w R, loss of function: frameshift)` | the same for a frameshift the catalogue doesn't name, where the chromatogram supports the gap |
| `frameshift not supported by the trace (check read)` | a single-base indel the peak spacing says the basecaller produced itself: reported without a grade ([RESISTANCE.md](RESISTANCE.md#a-single-base-indel-must-be-supported-by-the-trace)) |
| `catalogue p.His101fs not supported by the trace (check read)` | the same where the gap matches a catalogue indel row: the row's grade is withheld too |
| `Val1Val (pyrazinamide, Assoc w R, loss of function: start codon lost)` | codon 1 is no start codon — `ATG`, `GTG` and `TTG` all start a mycobacterial protein, so the test is on the bases, and a synonymous change can still lose the start ([RESISTANCE.md](RESISTANCE.md#a-non-met-start-codon-is-not-a-loss-of-function)) |
| `Met (alternative start codon ATG)` | codon 1 differs from the reference but still starts the protein: reported, no grade, and counted as wild type for the verdict. The nucleotide calls inside codon 1 are dropped with it |
| `… (mutation, untested)`, `… premature stop (check read)`, `… unresolved codon (check read)` | as for pncA |

`[catalogue not validated for this species]` is added when the best hit is not the complex.

**Susceptible**

- `R`: a catalogued allele or indel graded "Assoc w R" or "Assoc w R - Interim", also within a mixed base. A
  single-base indel counts only where the chromatogram supports it.
- `S` for **Rv0678, atpE, ddn, gyrA, rpsL and tlyA**: every graded catalogue site of the gene read as wild type, exactly
  as for pncA. It is a statement about that gene and not about the drug — bedaquiline resistance also arises in *pepQ*,
  *mmpL5* and the respective other gene, capreomycin resistance in *rrs* — so the "Calls" cell carries the note
  `all graded <gene> sites wild type` beside the `S`
  ([ADR 0004](adr/0004-a-verdict-is-about-the-gene.md)).
- **never `S` for inhA, katG, ethA and embB**, whatever the read shows, because one PCR product of those four never
  reaches all their graded sites: inhA is sequenced with two non-overlapping primer pairs and one of its six graded
  sites lies outside both, katG is read only over codons 291–523 of 740, and ethA's and embB's graded sites are split
  over their two products ([RESISTANCE.md](RESISTANCE.md#which-genes-can-answer-susceptible)). The verdict is then empty
  and the pane says how many catalogue sites were read.
- empty otherwise: a graded site unread, an uncatalogued or uncertain change, an unclear base.

**Species columns**: `not used for identification`, as for rrs Mtb above.

### 2.10 rpoB (NTM, primers 2573f/3337r) and hsp65

Species identification only. **Calls** and **Susceptible** are always empty.
