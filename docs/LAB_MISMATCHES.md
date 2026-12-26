# Lab-comparison mismatches: manual checklist

The 19 samples where the app and the laboratory name organisms that share no taxon: the `mismatch`
rows of `lab_comparison.tsv`, analysis version 85. The figures come from the version 82 run of
2026-12-24, without the *M. jacuzzii* 16S record (DQ137412.1,
[LAB_COMPARISON.md §7.2](LAB_COMPARISON.md#72-a-species-in-neither-source-and-which-record-to-add)),
with every read's call recomputed from its cached hits under the version 85 rules
([LAB_COMPARISON.md §6](LAB_COMPARISON.md#6-results)). All 19 are described in
[LAB_COMPARISON.md §7.9](LAB_COMPARISON.md#79-what-no-reference-change-explains).

Version 82 added four samples, and version 85 took three of them out again:

- **2023500458** and **2024339484** (laboratory *M. tuberculosis*) used to count as the complex
  through their pncA reads. MTBC resistance reads no longer identify (they only check for
  contamination, [PRIMERS.md](PRIMERS.md)), so the 16S read alone named the sample, and it named an
  NTM. Both 16S reads are weak (96.16 % and 98.97 %, second peaks at 143 and 38 positions), and
  since version 85 a 16S read below 99 % names the genus only, which shares a taxon with the
  complex: both are now `app_less_specific`. The pncA reads match the complex, so the 16S read is
  still the one to doubt: a mixed culture or a contaminated 16S PCR.
- **2023340098** (laboratory *M. gordonae*) read *M. nebraskense* at only 97.67 %, with three other
  species tied within one base and second peaks at 13 positions; with version 85 it is
  "Mycobacterium sp."
  ([LAB_COMPARISON.md §7.8](LAB_COMPARISON.md#78-reads-that-may-not-name-a-species)).
- **2026337907** (direct detection) stays: it changed from *M. intracellulare* subsp. *chimaera* to
  *M. spongiae* with the stricter 16S end trimming: the *M. spongiae* record (`NR_178462.1`) covers
  only 400 of the read's 474 aligned bases and wins at 99.50 % against 99.37 % for the full-length
  *M. chimaera* records. A short reference outscoring full-length ones, as in §7.3.

The three resolved samples are listed at the end, ticked, so their reads stay at hand.

Tick a sample once its history is checked: edit this file (on GitHub, the pencil icon) and change
`[ ]` to `[x]`. The reason defaults to contamination; replace it with what the check found (for
example plate transposition, transcription error, mixed culture, reference gap).

Under each sample are its reads: file name, gene, and the read's result from `just lab-id-hits`
(species call with the best NCBI identity; the GTDB call where it differs), run on 2026-12-25 with
the current references. A poor read gets no call and shows why; an MTBC resistance read names no
species and shows its best hit.

- [x] **2023336023** — reason: no reference — *'M. jacuzzii'* is not validly published and has no genome or type strain; adding its 16S record (DQ137412) would also turn a confirmed *M. wolinskyi* sample, so the app reports *M. wolinskyi* ([LAB_COMPARISON.md §7.2](LAB_COMPARISON.md#72-a-species-in-neither-source-and-which-record-to-add)) · lab *M. jacuzzii*, app *M. wolinskyi* (16S)
  - `2023336023 LC19 trocken_Mbak14.ab1` · 16S · *M. wolinskyi* 99.89 %
  - `2023336023 LC20 schleimig_Mbak14.ab1` · 16S · *M. wolinskyi* 99.89 %
  - `2023336023 LC2_Mbak14.ab1` · 16S · *M. wolinskyi* 99.65 %
  - `2023336023 LC6_Mbak14.ab1` · 16S · *M. wolinskyi* 99.89 %
- [x] **2023337570** — reason: contamination · lab *M. tuberculosis*, app *M. chelonae/abscessus* complex (16S, direct detection)
  - `2023337570 MTB A6_Mbak14.ab1` · 16S (direct detection) · *M. chelonae/abscessus* complex 100.00 %
- [x] **2023339046** — reason: contamination · lab *M. bacteremicum/neoaurum*, app *M. septicum* (16S, rpoB)
  - `2023339046 LC4 weisslich_Mbak14.ab1` · 16S · *Mycobacterium* sp. 99.55 % (GTDB: *M. fortuitum* complex 99.55 %)
  - `2023339046 LC5 gelb_Mbak14.ab1` · 16S · *M. neoaurum* 99.77 % (GTDB 99.88 %)
  - `2023339046 LC9_Mbak14.ab1` · 16S · *Mycobacterium* sp. 99.66 % (GTDB: *M. fortuitum* complex 99.66 %)
  - `2023339046 rpoB_rpoB-2573f.ab1` · rpoB · *M. septicum* 98.46 %
- [x] **2023339611** — reason: contamination · lab *M. tuberculosis* complex, app *M. chubuense* (16S, direct detection)
  - `2023339611 MTB B11_Mbak14.ab1` · 16S (direct detection) · *M. chubuense* 99.12 %
- [x] **2023500181** — reason: no reference — *'M. jacuzzii'* is not validly published and has no genome or type strain; adding its 16S record (DQ137412) would also turn a confirmed *M. wolinskyi* sample, so the app reports *M. wolinskyi* ([LAB_COMPARISON.md §7.2](LAB_COMPARISON.md#72-a-species-in-neither-source-and-which-record-to-add)) · lab *M. jacuzzii*, app *M. wolinskyi* (16S)
  - `2023500181 LC9_Mbak14.ab1` · 16S · *M. wolinskyi* 99.77 %
- [x] **2023500360** — reason: contamination · lab *M. tuberculosis*, app *M. colombiense* (16S, hsp65, rpoB)
  - `2023500360 LC7_Mbak14.ab1` · 16S · *M. avium* complex (MAC) 99.89 %
  - `2023500360 hsp65_Tb-11.ab1` · hsp65 · *M. colombiense* 98.69 %
  - `2023500360 rpoB_rpoB-2573f.ab1` · rpoB · *M. colombiense* 98.73 %
- [ ] **2023500377** — reason: contamination · lab *M. fortuitum* complex, app *M. farcinogenes* (16S, rpoB)
  - `2023500377 rpoB_rpoB-2573f.ab1` · rpoB · poor read: no part reaches Phred 20
  - `2023500377LC-8_Mbak14.ab1` · 16S · *Mycobacterium* sp. 99.77 % (GTDB: *M. houstonense* 99.77 %)
  - `2023500377rpoB_rpoB-2573f.ab1` · rpoB · *M. farcinogenes* 98.61 % (GTDB: *M. fortuitum* 96.94 %)
- [ ] **2023500408** — reason: contamination · lab *M. fortuitum* complex, app *M. syngnathidarum* (16S)
  - `2023500408 LC6_Mbak14.ab1` · 16S · *M. syngnathidarum* 99.77 %
- [ ] **2024336004** — reason: contamination · lab *M. fortuitum*, app *M. intracellulare* subsp. *chimaera* (16S)
  - `2024336004 LC A1_Mbak14.ab1` · 16S · *M. intracellulare* subsp. *chimaera* 99.55 % (GTDB 99.43 %)
- [ ] **2025500165** — reason: contamination · lab *M. gordonae*, app *M. avium* (rrl)
  - `2025500165 rrl_MCLR21R.ab1` · rrl · *M. avium* 99.61 % (GTDB 99.74 %)
- [ ] **2026333589** — reason: contamination · lab *M. tuberculosis* subsp. *bovis* (BCG), app *M. chelonae/abscessus* complex (16S)
  - `2026333589 LC2_Mbak14.ab1` · 16S · *M. chelonae/abscessus* complex 99.89 %
- [ ] **2026337907** — reason: short reference — *M. spongiae* `NR_178462.1` covers 400 of the read's 474 aligned bases and outscores the full-length *M. chimaera* records (§7.3) · lab *M. intracellulare* subsp. *chimaera*, app *M. spongiae* (16S, direct detection)
  - `2026337907 MTB_Mbak14.ab1` · 16S (direct detection) · *M. spongiae* 99.50 % over 400 bases; *M. intracellulare* subsp. *chimaera* 99.37 % over 474
- [ ] **2026339199** — reason: contamination · lab *M. abscessus* subsp. *abscessus*, app MAC (culture) / *M. chelonae/abscessus* complex (direct) (16S)
  - `2026339199 LC6_Mbak14.ab1` · 16S · *M. avium* complex (MAC) 99.67 %
  - `2026339199 MTB_Mbak14.ab1` · 16S (direct detection) · *M. chelonae/abscessus* complex 99.56 %
- [ ] **2026500314** — reason: contamination · lab *M. abscessus* subsp. *massiliense*, app *M. chelonae* (16S, rpoB)
  - `2026500314 LC10_Mbak14.ab1` · 16S · *M. chelonae/abscessus* complex 99.77 %
  - `2026500314 erm41-2_erm41-f2.ab1` · erm(41) · poor read: no part reaches Phred 20
  - `2026500314 erm41-2_erm41-r2.ab1` · erm(41) · poor read: no part reaches Phred 20
  - `2026500314 rpoB-S._2573f.ab1` · rpoB · *M. chelonae* 98.87 %
- [ ] **2026500567** — reason: plate transposition · lab *M. colombiense*, app *M. fortuitum* (16S)
  - `2026500567 LC7_Mbak14.ab1` · 16S · *M. fortuitum* 99.89 %
- [ ] **2026500572** — reason: plate transposition · lab *M. intracellulare* subsp. *intracellulare*, app *M. fortuitum* (16S)
  - `2026500572 LC12_Mbak14.ab1` · 16S · *M. fortuitum* 99.89 %
- [ ] **2026500575** — reason: plate transposition · lab *M. fortuitum*, app *M. avium* (16S)
  - `2026500575 LC15_Mbak14.ab1` · 16S · *M. avium* 99.55 %
- [ ] **2026500579** — reason: plate transposition · lab *M. intracellulare* subsp. *intracellulare*, app *M. avium* (16S)
  - `2026500579 LC18_Mbak14.ab1` · 16S · *M. avium* 99.66 %
- [ ] **2026500587** — reason: plate transposition · lab *M. abscessus* subsp. *abscessus*, app *M. kansasii* (hsp65)
  - `2026500587 hsp65_Tb-11.ab1` · hsp65 · *M. kansasii* 99.48 % (GTDB 99.22 %)

## Resolved by version 85

The read results are those of 2026-12-25, before version 85; each 16S read now reports *Mycobacterium* sp.

- [x] **2023340098** — resolved in version 85: the 16S read is below 99 %, so the app reports *Mycobacterium* sp. (`app_less_specific`) · lab *M. gordonae*, app before *M. nebraskense* (16S)
  - `2023340098 LC6_Mbak-14.ab1` · 16S · *M. nebraskense* 97.67 %
- [x] **2023500458** — resolved in version 85: the 16S read is below 99 %, so the app reports *Mycobacterium* sp. (`app_less_specific`) · lab *M. tuberculosis*, app before *M. avium* complex (MAC) (16S)
  - `2023500458 LC1_Mbak14.ab1` · 16S · *M. avium* complex (MAC) 96.16 %, second peak at 143 positions
  - `2023500458 pncA for_pncA-forward.ab1` · pncA · no species (MTBC resistance read), best hit *M. tuberculosis* 99.34 %
- [x] **2024339484** — resolved in version 85: the 16S read is below 99 %, so the app reports *Mycobacterium* sp. (`app_less_specific`) · lab *M. tuberculosis*, app before *M. gordonae* complex (16S, direct detection)
  - `2024339484 MTB_Mbak14.ab1` · 16S (direct detection) · *M. gordonae* complex 98.97 %, second peak at 38 positions
  - `2024339484 pncA_pncA-forward.ab1` · pncA · no species (MTBC resistance read), best hit *M. tuberculosis* 99.84 %
  - `2024339484 pncA_pncA-reverse.ab1` · pncA · no species (MTBC resistance read), best hit *M. tuberculosis* 99.82 %
