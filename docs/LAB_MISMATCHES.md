# Lab-comparison mismatches: manual checklist

The 18 samples where the app and the laboratory name organisms that share no taxon: the `mismatch`
rows of `target/lab-id-test/lab_comparison.tsv`, analysis version 79, run of 2026-12-21 (after the
parser change for label-only 16S reads). Each is described in
[LAB_COMPARISON.md §7.9](LAB_COMPARISON.md#79-what-no-reference-change-explains). 2023333227 and
2023500011 left the list with that run: a newly analysed 16S read of another culture agrees with the
laboratory, so they are `app_discordant` now (§7.9).

Tick a sample once its history is checked: edit this file (on GitHub, the pencil icon) and change
`[ ]` to `[x]`. The reason defaults to contamination; replace it with what the check found (for
example plate transposition, transcription error, mixed culture, reference gap).

Under each sample are its reads: file name, gene, and the read's result from `just lab-id-hits`
(species call with the best NCBI identity; the GTDB call where it differs). A poor read gets no
call and shows why.

- [x] **2023336023** — reason: no reference — *'M. jacuzzii'* is not validly published and has no genome or type strain; adding its 16S record (DQ137412) would also turn a confirmed *M. wolinskyi* sample, so the app reports *M. wolinskyi* ([LAB_COMPARISON.md §7.2](LAB_COMPARISON.md#72-a-species-in-neither-source-and-which-record-to-add)) · lab *M. jacuzzii*, app *M. wolinskyi* (16S)
  - `2023336023 LC19 trocken_Mbak14.ab1` · 16S · *M. wolinskyi* 98.98 %
  - `2023336023 LC20 schleimig_Mbak14.ab1` · 16S · *M. wolinskyi* 98.98 %
  - `2023336023 LC2_Mbak14.ab1` · 16S · *M. wolinskyi* 98.86 %
  - `2023336023 LC6_Mbak14.ab1` · 16S · *M. wolinskyi* 98.98 %
- [x] **2023337570** — reason: contamination · lab *M. tuberculosis*, app *M. chelonae/abscessus* complex (16S, direct detection)
  - `2023337570 MTB A6_Mbak14.ab1` · 16S (direct detection) · *M. chelonae/abscessus* complex 99.07 %
- [x] **2023339046** — reason: contamination · lab *M. bacteremicum/neoaurum*, app *M. septicum* (16S, rpoB)
  - `2023339046 LC4 weisslich_Mbak14.ab1` · 16S · *Mycobacterium* sp. 99.22 % (GTDB: *M. fortuitum* complex 99.44 %)
  - `2023339046 LC5 gelb_Mbak14.ab1` · 16S · *M. neoaurum* 99.10 %
  - `2023339046 LC9_Mbak14.ab1` · 16S · *Mycobacterium* sp. 98.75 % (GTDB: *M. fortuitum* complex 98.75 %)
  - `2023339046 rpoB_rpoB-2573f.ab1` · rpoB · *M. septicum* 98.46 %
- [ ] **2023339611** — reason: contamination · lab *M. tuberculosis* complex, app *M. chubuense* (16S, direct detection)
  - `2023339611 MTB B11_Mbak14.ab1` · 16S (direct detection) · *M. chubuense* 97.47 %
- [ ] **2023500181** — reason: no reference — *'M. jacuzzii'* is not validly published and has no genome or type strain; adding its 16S record (DQ137412) would also turn a confirmed *M. wolinskyi* sample, so the app reports *M. wolinskyi* ([LAB_COMPARISON.md §7.2](LAB_COMPARISON.md#72-a-species-in-neither-source-and-which-record-to-add)) · lab *M. jacuzzii*, app *M. wolinskyi* (16S)
  - `2023500181 LC9_Mbak14.ab1` · 16S · *M. wolinskyi* 98.99 %
- [ ] **2023500360** — reason: contamination · lab *M. tuberculosis*, app *M. colombiense* (16S, hsp65, rpoB)
  - `2023500360 LC7_Mbak14.ab1` · 16S · *M. avium* complex (MAC) 99.22 %
  - `2023500360 hsp65_Tb-11.ab1` · hsp65 · *M. colombiense* 98.69 %
  - `2023500360 rpoB_rpoB-2573f.ab1` · rpoB · *M. colombiense* 98.73 %
- [ ] **2023500377** — reason: contamination · lab *M. fortuitum* complex, app *M. farcinogenes* (16S, rpoB)
  - `2023500377 rpoB_rpoB-2573f.ab1` · rpoB · poor read: no part reaches Phred 20
  - `2023500377LC-8_Mbak14.ab1` · 16S · *Mycobacterium* sp. 99.32 % (GTDB: *M. houstonense* 99.32 %)
  - `2023500377rpoB_rpoB-2573f.ab1` · rpoB · *M. farcinogenes* 98.61 % (GTDB: *M. fortuitum* 96.94 %)
- [ ] **2023500408** — reason: contamination · lab *M. fortuitum* complex, app *M. syngnathidarum* (16S)
  - `2023500408 LC6_Mbak14.ab1` · 16S · *M. syngnathidarum* 98.87 %
- [ ] **2024336004** — reason: contamination · lab *M. fortuitum*, app *M. intracellulare* subsp. *chimaera* (16S)
  - `2024336004 LC A1_Mbak14.ab1` · 16S · *M. intracellulare* subsp. *chimaera* 99.10 %
- [ ] **2025500165** — reason: contamination · lab *M. gordonae*, app *M. avium* (rrl)
  - `2025500165 rrl_MCLR21R.ab1` · rrl · *M. avium* 99.61 %
- [ ] **2026333589** — reason: contamination · lab *M. tuberculosis* subsp. *bovis* (BCG), app *M. chelonae/abscessus* complex (16S)
  - `2026333589 LC2_Mbak14.ab1` · 16S · *M. chelonae/abscessus* complex 99.55 %
- [ ] **2026339199** — reason: contamination · lab *M. abscessus* subsp. *abscessus*, app MAC (culture) / *M. chelonae/abscessus* complex (direct) (16S)
  - `2026339199 LC6_Mbak14.ab1` · 16S · *M. avium* complex (MAC) 99.23 %
  - `2026339199 MTB_Mbak14.ab1` · 16S (direct detection) · *M. chelonae/abscessus* complex 98.51 %
- [ ] **2026500314** — reason: contamination · lab *M. abscessus* subsp. *massiliense*, app *M. chelonae* (16S, rpoB)
  - `2026500314 LC10_Mbak14.ab1` · 16S · *M. chelonae/abscessus* complex 99.32 %
  - `2026500314 erm41-2_erm41-f2.ab1` · erm(41) · poor read: no part reaches Phred 20
  - `2026500314 erm41-2_erm41-r2.ab1` · erm(41) · poor read: no part reaches Phred 20
  - `2026500314 rpoB-S._2573f.ab1` · rpoB · *M. chelonae* 98.87 %
- [ ] **2026500567** — reason: plate transposition · lab *M. colombiense*, app *M. fortuitum* (16S)
  - `2026500567 LC7_Mbak14.ab1` · 16S · *M. fortuitum* 99.10 %
- [ ] **2026500572** — reason: plate transposition · lab *M. intracellulare* subsp. *intracellulare*, app *M. fortuitum* (16S)
  - `2026500572 LC12_Mbak14.ab1` · 16S · *M. fortuitum* 98.98 %
- [ ] **2026500575** — reason: plate transposition · lab *M. fortuitum*, app *M. avium* (16S)
  - `2026500575 LC15_Mbak14.ab1` · 16S · *M. avium* 99.00 %
- [ ] **2026500579** — reason: plate transposition · lab *M. intracellulare* subsp. *intracellulare*, app *M. avium* (16S)
  - `2026500579 LC18_Mbak14.ab1` · 16S · *M. avium* 99.00 %
- [ ] **2026500587** — reason: plate transposition · lab *M. abscessus* subsp. *abscessus*, app *M. kansasii* (hsp65)
  - `2026500587 hsp65_Tb-11.ab1` · hsp65 · *M. kansasii* 99.48 % (GTDB 99.22 %)
