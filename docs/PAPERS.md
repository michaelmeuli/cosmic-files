# Papers

<!-- read against the code: 2026-12-29 -->

The published work the analysis rests on: the sequencing targets, the numbering systems, the
resistance mechanisms, the taxonomy behind the species labels, and the software and catalogues
the code reuses. Every entry says where in this repository it is used.

Two neighbouring pages cover different things: [REFERENCES.md](REFERENCES.md) is about the
*reference sequences* (NCBI and GTDB FASTAs), and [TBPROFILER.md](TBPROFILER.md) about the
embedded WHO catalogue. This page is only about the literature.

The lab's own protocols (`32.43…` and `NZM …`, e.g. "32.43604-2-Mtb-Komplex 23S CLR-LIN-Seq.
Linezolid.doc") are not papers and are not listed here. They are indexed in
[`sops.tsv`](sops.tsv), one row per protocol: its number, the `revision` its file name carries,
the `path` under `X:\Diagnostik\Arbeitshandbuecher`, the `title`, the `family` whose comparison
ticket covers it, and the `followed_by` documents and modules. Those documents live in the lab's
*Arbeitshandbuch*, not in this repository, and nothing is quoted from them here; each primer row
in [`tb-refs/data/primers.tsv`](../tb-refs/data/primers.tsv) names the protocol its sequence comes
from in its `protocol` and `source_file` columns, and every file it names is a row of the index
(`cargo test -p tb-refs --test sops`). `just sop-check` holds the index against the share itself
([JUSTFILE.md](JUSTFILE.md#lab-sops)).

## 1. The PDFs

The PDFs are **not in this repository**: it is public, and most of these papers are under
publisher copyright that does not allow redistribution.

They go in [`docs/papers/`](papers/), which git ignores
([`docs/papers/.gitignore`](papers/.gitignore) ignores everything but itself and the folder's
README). The folder is empty on a fresh clone; fill it from your institutional access. One file
per entry below, named after its citation key:

```
docs/papers/nash-2009-erm41.pdf
docs/papers/soetaert-2016-chimaera.pdf
```

The keys are stable, so a link such as [`papers/nash-2009-erm41.pdf`](papers/nash-2009-erm41.pdf)
opens the paper in an editor or local Markdown viewer once the file is there, and is a dead link
on GitHub, where the file must not be. If a PDF belongs to the whole group rather than to one
person, keep the folder on the lab's own share and symlink or copy it in — do not commit it, and
do not put a link to a shared drive in this file either, since the link itself can leak who and
where.

Open-access papers (Front Microbiol, PMC-deposited AAC and JCM articles, Genome Med) may be
redistributed under their licence, but they are kept out of the repository too, so that the rule
for this folder stays "no PDFs in git" with no case-by-case judgement.

## 2. Identification: targets and numbering

| Key | Citation | Used for |
|---|---|---|
| `telenti-1993-hsp65-pra` | Telenti A, Marchesi F, Balz M, Bally F, Böttger EC, Bodmer T. Rapid identification of mycobacteria to the species level by polymerase chain reaction and restriction enzyme analysis. *J Clin Microbiol* 1993;31(2):175–8. [doi](https://doi.org/10.1128/jcm.31.2.175-178.1993) | The TB11/TB12 hsp65 fragment that the lab's 65 kDa protocol (32.43505) amplifies and that [`hsp65.rs`](../tb-sequencing/src/hsp65.rs) identifies species from; the `hsp65_TB11_TB12` amplicons in [REFERENCES.md](REFERENCES.md). |
| `adekambi-2003-rpob-rgm` | Adékambi T, Colson P, Drancourt M. rpoB-based identification of nonpigmented and late-pigmenting rapidly growing mycobacteria. *J Clin Microbiol* 2003;41(12):5699–708. [doi](https://doi.org/10.1128/JCM.41.12.5699-5708.2003) | The 723 bp rpoB region and its ≥ 3 % interspecies divergence, the basis of the NTM rpoB call in [`rpob.rs`](../tb-sequencing/src/rpob.rs) (`rpoB_2573f_3337r`). |
| `adekambi-2004-rgm-phylogeny` | Adékambi T, Drancourt M. Dissection of phylogenetic relationships among 19 rapidly growing *Mycobacterium* species by 16S rRNA, hsp65, sodA, recA and rpoB gene sequencing. *Int J Syst Evol Microbiol* 2004;54(Pt 6):2095–2105. [doi](https://doi.org/10.1099/ijs.0.63094-0) | The complete type-strain rpoB sequences of the chelonae–abscessus group that `ABSCESSUS_CHELONAE_RPOB_PANEL` keeps (AY147163, AY147164, AY859692, AY593981; see [`rpob.rs`](../tb-sequencing/src/rpob.rs) and [SHORT_REFERENCES.md](SHORT_REFERENCES.md)). |
| `adekambi-2006-bolletii` | Adékambi T, Berger P, Raoult D, Drancourt M. rpoB gene sequence-based characterization of emerging non-tuberculous mycobacteria with descriptions of *Mycobacterium bolletii* sp. nov., *Mycobacterium phocaicum* sp. nov. and *Mycobacterium aubagnense* sp. nov. *Int J Syst Evol Microbiol* 2006;56(Pt 1):133–43. [doi](https://doi.org/10.1099/ijs.0.63969-0) | *M. bolletii* and the rest of the panel above; the subspecies names the rpoB call prints (`DESC_BOLLETII`). |
| `portaels-1996-16s-3end` | Portaels F, Fonteyne PA, de Beenhouwer H, de Rijk P, Guédénon A, Hayman J, Meyers MW. Variability in 3′ end of 16S rRNA sequence of *Mycobacterium ulcerans* is related to geographic origin of isolates. *J Clin Microbiol* 1996;34(4):962–5. [doi](https://doi.org/10.1128/jcm.34.4.962-965.1996) | The 16S 3′ end as the stretch that separates *M. ulcerans* from *M. marinum*, which is what [`rrs3end.rs`](../tb-sequencing/src/rrs3end.rs) reads at position 1248 (protocol 32.43506). |
| `soetaert-2016-chimaera` | Soetaert K, Vluggen C, André E, Vanhoof R, Vanfleteren B, Mathys V. Frequency of *Mycobacterium chimaera* among Belgian patients, 2015. *J Med Microbiol* 2016;65(11):1307–10. [doi](https://doi.org/10.1099/jmm.0.000359) | The 16S position **403** numbering used throughout the code for the chimaera/intracellulare base (H37Rv rrs nt 455): [`rrs.rs`](../tb-sequencing/src/rrs.rs), [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md) §16S, [AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md). |
| `andre-2017-rpob-numbering` | Andre E, Goeminne L, Cabibbe A, Beckert P, Kabamba Mukadi B, Mathys V, Gagneux S, Niemann S, Van Ingen J, Cambau E. Consensus numbering system for the rifampicin resistance-associated rpoB gene mutations in pathogenic mycobacteria. *Clin Microbiol Infect* 2017;23(3):167–72. [doi](https://doi.org/10.1016/j.cmi.2016.09.006) | Why RRDR codons are reported in H37Rv numbering (426–452) and not in the older *E. coli* numbering (507–533); the conversion in [`rpob.rs`](../tb-sequencing/src/rpob.rs) and the `E.coli:` line in the report ([AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md)). |

## 3. Resistance mechanisms

| Key | Citation | Used for |
|---|---|---|
| `nash-2009-erm41` | Nash KA, Brown-Elliott BA, Wallace RJ Jr. A novel gene, erm(41), confers inducible macrolide resistance to clinical isolates of *Mycobacterium abscessus* but is absent from *Mycobacterium chelonae*. *Antimicrob Agents Chemother* 2009;53(4):1367–76. [doi](https://doi.org/10.1128/AAC.01275-08) | erm(41) itself: inducible macrolide resistance, the non-functional alleles, the deletion in *massiliense*. The gene module is [`erm41.rs`](../tb-sequencing/src/erm41.rs). |
| `bastian-2011-erm41-rrl` | Bastian S, Veziris N, Roux AL, Brossier F, Gaillard JL, Jarlier V, Cambau E. Assessment of clarithromycin susceptibility in strains belonging to the *Mycobacterium abscessus* group by erm(41) and rrl sequencing. *Antimicrob Agents Chemother* 2011;55(2):775–81. [doi](https://doi.org/10.1128/AAC.00861-10) | The **T28/C28** polymorphism (Trp10/Arg10) that the erm(41) verdict turns on, the two deletions in *massiliense*, and the rule that erm(41) must be read together with rrl: see [RESISTANCE.md](RESISTANCE.md) §erm(41) and `batch::susceptibility_from_hits`. |
| `wallace-1996-rrl-2058-2059` | Wallace RJ Jr, Meier A, Brown BA, Zhang Y, Sander P, Onyi GO, Böttger EC. Genetic basis for clarithromycin resistance among isolates of *Mycobacterium chelonae* and *Mycobacterium abscessus*. *Antimicrob Agents Chemother* 1996;40(7):1676–81. [doi](https://doi.org/10.1128/AAC.40.7.1676) | The 23S peptidyltransferase positions **2058/2059** (*E. coli* numbering) and the single-rRNA-operon argument for why one point mutation suffices: [`rrl.rs`](../tb-sequencing/src/rrl.rs), the hidden-second-peak check in [RESISTANCE.md](RESISTANCE.md). |
| `scorpio-1996-pnca` | Scorpio A, Zhang Y. Mutations in pncA, a gene encoding pyrazinamidase/nicotinamidase, cause resistance to the antituberculous drug pyrazinamide in tubercle bacillus. *Nat Med* 1996;2(6):662–7. [doi](https://doi.org/10.1038/nm0696-662) | Why pncA is sequenced for pyrazinamide at all, and why loss-of-function anywhere in the gene matters: [`pnca.rs`](../tb-sequencing/src/pnca.rs), protocol 32.43616. |
| `sacerdot-1996-abnormal-start-codons` | Sacerdot C, Chiaruttini C, Engst K, Graffe M, Milet M, Mathy N, Dondon J, Springer M. The role of the AUU initiation codon in the negative feedback regulation of the gene for translation initiation factor IF3 in *Escherichia coli*. *Mol Microbiol* 1996;21(2):331–46. [doi](https://doi.org/10.1046/j.1365-2958.1996.6361359.x) | That AUA, AUC and CUG do initiate translation, at the same low efficiency as AUU, which is why [`catalogue_cds.rs`](../tb-sequencing/src/catalogue_cds.rs)'s three-codon `START_CODONS` is a floor and not the whole truth: see [RESISTANCE.md](RESISTANCE.md#a-non-met-start-codon-is-not-a-loss-of-function) and ADR [0001](adr/0001-start-codons-and-loss-of-function.md). It also explains why the WHO catalogue grades pncA `c.1A>C` (CTG) and `c.3G>A` (ATA) "Not assoc w R - Interim" rather than as a start loss. |
| `cole-1998-h37rv` | Cole ST, Brosch R, Parkhill J, Garnier T, Churcher C, Harris D, et al. Deciphering the biology of *Mycobacterium tuberculosis* from the complete genome sequence. *Nature* 1998;393(6685):537–44. [doi](https://doi.org/10.1038/31159) | The H37Rv genome and its annotation, the source of every `*_h37rv.fasta` coordinate frame in [`res/sequences/`](../res/sequences) and of the start-codon counts in [RESISTANCE.md](RESISTANCE.md#a-non-met-start-codon-is-not-a-loss-of-function). |
| `who-2023-catalogue` | World Health Organization. *Catalogue of mutations in Mycobacterium tuberculosis complex and their association with drug resistance*, 2nd ed. Geneva: WHO; 2023. [who.int](https://www.who.int/publications/i/item/9789240082410) | Every Mtb call: the grades (`Assoc w R` … `Not assoc w R`) and the catalogued positions in pncA, rpoB RRDR, rrs and rrl. Embedded through tbdb as `tbprofiler/mutations.csv`, see [TBPROFILER.md](TBPROFILER.md). |

## 4. Taxonomy and species labels

| Key | Citation | Used for |
|---|---|---|
| `gupta-2018-mycobacterium-genera` | Gupta RS, Lo B, Son J. Phylogenomics and comparative genomic studies robustly support division of the genus *Mycobacterium* into an emended genus *Mycobacterium* and four novel genera. *Front Microbiol* 2018;9:67. [doi](https://doi.org/10.3389/fmicb.2018.00067) (correction: *Front Microbiol* 2019;10:714, [doi](https://doi.org/10.3389/fmicb.2019.00714)) | The split genera NCBI uses (*Mycobacteroides*, *Mycolicibacterium*, *Mycolicibacter*, *Mycolicibacillus*), which `MYCOBACTERIUM_SYNONYMS` maps back onto GTDB's single *Mycobacterium*: [`tb-refs/src/names.rs`](../tb-refs/src/names.rs), [`lib.rs`](../tb-sequencing/src/lib.rs). |
| `tortoli-2016-abscessus-subspecies` | Tortoli E, Kohl TA, Brown-Elliott BA, et al. Emended description of *Mycobacterium abscessus*, *Mycobacterium abscessus* subsp. *abscessus* and *Mycobacterium abscessus* subsp. *bolletii* and designation of *Mycobacterium abscessus* subsp. *massiliense* comb. nov. *Int J Syst Evol Microbiol* 2016;66(11):4471–9. [doi](https://doi.org/10.1099/ijsem.0.001376) | The three *M. abscessus* subspecies and their erm(41) phenotypes — the names `DESC_ABSCESSUS`/`DESC_BOLLETII`/`DESC_MASSILIENSE` print and the reason *massiliense* is always macrolide-susceptible. |
| `vaningen-2018-mac-definition` | van Ingen J, Turenne CY, Tortoli E, Wallace RJ Jr, Brown-Elliott BA. A definition of the *Mycobacterium avium* complex for taxonomical and clinical purposes, a review. *Int J Syst Evol Microbiol* 2018;68(11):3666–77. [doi](https://doi.org/10.1099/ijsem.0.003026) | Which species the MAC label covers in [`tb-refs/data/species_groups.tsv`](../tb-refs/data/species_groups.tsv), and the identity thresholds per target that make 16S too coarse for a species name inside the complex. |
| `vaningen-2009-vulneris` | van Ingen J, Boeree MJ, Kösters K, et al. Proposal to elevate *Mycobacterium avium* complex ITS sequevar MAC-Q to *Mycobacterium vulneris* sp. nov. *Int J Syst Evol Microbiol* 2009;59:2277–82. [doi](https://doi.org/10.1099/ijs.0.008854-0) | The `override` row that keeps *M. vulneris* in the MAC group although NCBI files it under subgenus *Mycolicibacterium* ([`species_groups.tsv`](../tb-refs/data/species_groups.tsv)). |
| `amrine-2014-vulneris-genome` | Amrine KCH, et al. Genome sequence of *Mycobacterium vulneris*. *Genome Announc* 2014. [doi](https://doi.org/10.1128/genomeA.00370-14) | Second source for the same override: the genome announcement also treats the species as MAC. |
| `hamid-2014-farcy` | Hamid ME. Current perspectives on *Mycobacterium farcinogenes* and *Mycobacterium senegalense*, the causal agents of bovine farcy. *Vet Med Int* 2014;2014:247906. [doi](https://doi.org/10.1155/2014/247906) | The `override` row that puts *M. farcinogenes*, which NCBI places in no group, in the *M. fortuitum* complex: molecular analyses put it in one subclade with *M. senegalense*, *M. houstonense* and *M. fortuitum* ([`species_groups.tsv`](../tb-refs/data/species_groups.tsv)). |
| `tagini-2019-kansasii-species` | Tagini F, Aeby S, Bertelli C, Droz S, Casanova C, Prod'hom G, Jaton K, Greub G. Phylogenomics reveal that *Mycobacterium kansasii* subtypes are species-level lineages. Description of *Mycobacterium pseudokansasii* sp. nov., *Mycobacterium innocens* sp. nov. and *Mycobacterium attenuatum* sp. nov. *Int J Syst Evol Microbiol* 2019;69(6):1696–1704. [doi](https://doi.org/10.1099/ijsem.0.003378) | Three of the five *M. kansasii*-complex species whose hsp65/rrl/rrs references are cut from type-strain genomes through [`sequences.toml`](../res/sequences/sequences.toml) `[[append]]` entries. |
| `jagielski-2019-kansasii-complex` | Jagielski T, Borówka P, Bakuła Z, et al. Genomic insights into the *Mycobacterium kansasii* complex: an update. *Front Microbiol* 2019;10:2918. [doi](https://doi.org/10.3389/fmicb.2019.02918) | *M. ostraviense* sp. nov., the complex as a whole (including *M. gastri*), and the finding that no single marker gene separates all its species — the reason the kansasii complex is a curated group label in `species_groups.tsv` and why [`kansasii_align_pdf.rs`](../tb-sequencing/src/kansasii_align_pdf.rs) shows the whole complex side by side. |
| `kim-2014-paragordonae` | Kim BJ, Hong SH, Kook YH, Kim BJ. *Mycobacterium paragordonae* sp. nov., a slowly growing, scotochromogenic species closely related to *Mycobacterium gordonae*. *Int J Syst Evol Microbiol* 2014;64(Pt 1):39–45. [doi](https://doi.org/10.1099/ijs.0.051540-0) | The 99.0 % 16S similarity to *M. gordonae* behind the curated *M. gordonae* complex group. |
| `liu-2021-vicinigordonae` | Liu G, Yu X, Luo J, et al. *Mycobacterium vicinigordonae* sp. nov., a slow-growing scotochromogenic species isolated from sputum. *Int J Syst Evol Microbiol* 2021;71(5). [doi](https://doi.org/10.1099/ijsem.0.004796) | The third member of the *M. gordonae* complex group in `species_groups.tsv`. See §7: the row's note cites "Zhang et al. 2017" and needs checking. |

## 5. Software and databases the code reuses

| Key | Citation | Used for |
|---|---|---|
| `phelan-2019-tbprofiler` | Phelan JE, O'Sullivan DM, Machado D, et al. Integrating informatics tools and portable sequencing technology for rapid detection of resistance to anti-tuberculous drugs. *Genome Med* 2019;11:41. [doi](https://doi.org/10.1186/s13073-019-0650-x) | TB-Profiler, which the cluster runs on WGS data ([SSH.md](SSH.md)) and whose tbdb catalogue this app pins and embeds ([TBPROFILER.md](TBPROFILER.md)); `tb_data.rs` parses its `*.results.json`. |
| `chaumeil-2022-gtdbtk` | Chaumeil PA, Mussig AJ, Hugenholtz P, Parks DH. GTDB-Tk v2: memory friendly classification with the genome taxonomy database. *Bioinformatics* 2022;38(23):5315–6. [doi](https://doi.org/10.1093/bioinformatics/btac672) | The Genome Taxonomy Database whose representative genomes `tb-refs` turns into the GTDB amplicon references ([REFERENCES.md](REFERENCES.md) §4). The GTDB database paper itself is still to be added (§7). |
| `koster-2016-rust-bio` | Köster J. Rust-Bio: a fast and safe bioinformatics library. *Bioinformatics* 2016;32(3):444–6. [doi](https://doi.org/10.1093/bioinformatics/btv573) | `pairwise::Aligner`, the semiglobal alignment behind every hit (`align_to_ref` in [`lib.rs`](../tb-sequencing/src/lib.rs)). |
| `ewing-1998-phred-errors` | Ewing B, Green P. Base-calling of automated sequencer traces using phred. II. Error probabilities. *Genome Res* 1998;8(3):186–94. [PubMed](https://pubmed.ncbi.nlm.nih.gov/9521922/) | The Phred scale the AB1 quality values are on, which the Q20 trimming and the poor-read check use ([SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md), `batch::poor_read_reason`). |

Not papers, but the other two data sources cited like one in the code:
[ntm-db](https://github.com/pathogen-profiler/ntm-db) (the vendored submodule in
`res/sequences/ntm-db`, source of the NTM catalogue SNPs and the full-length ntm-db references)
and [tbdb](https://github.com/jodyphelan/tbdb) (the WHO catalogue as TB-Profiler ships it).

## 6. Where each entry is cited in the code

Citations stay short in the source and carry the key, so every mention resolves to an entry
above: ``(Soetaert et al. 2016, paper `soetaert-2016-chimaera`)``. In files outside this crate
tree — the `tb-refs` sources and the curated data tables — the key is followed by
`in docs/PAPERS.md`, since the reader may not have this page in view. When you add a mention,
add the paper here too, with the same key.

| Key | Cited in |
|---|---|
| `soetaert-2016-chimaera` | [`rrs.rs`](../tb-sequencing/src/rrs.rs) (`RrsPosition403`), [`lib.rs`](../tb-sequencing/src/lib.rs) (`RRS403_ANCHOR_L`); docs: [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md), [AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md) |
| `adekambi-2003-rpob-rgm`, `adekambi-2004-rgm-phylogeny`, `adekambi-2006-bolletii` | [`rpob.rs`](../tb-sequencing/src/rpob.rs) (`ABSCESSUS_CHELONAE_RPOB_PANEL`) |
| `gupta-2018-mycobacterium-genera` | [`tb-refs/src/names.rs`](../tb-refs/src/names.rs), [`lib.rs`](../tb-sequencing/src/lib.rs) (`MYCOBACTERIUM_SYNONYMS` import), [`species_groups.tsv`](../tb-refs/data/species_groups.tsv) |
| `telenti-1993-hsp65-pra` | [`hsp65.rs`](../tb-sequencing/src/hsp65.rs) (`trim_hsp65_primers`), [`batch.rs`](../tb-sequencing/src/batch.rs) (`needs_covering_hits`) |
| `vaningen-2009-vulneris` | [`species_groups.tsv`](../tb-refs/data/species_groups.tsv), [`tb-refs/tests/common/mod.rs`](../tb-refs/tests/common/mod.rs) |
| `amrine-2014-vulneris-genome` | the unpublished laboratory comparison |
| `hamid-2014-farcy` | [`species_groups.tsv`](../tb-refs/data/species_groups.tsv), [`tb-refs/tests/common/mod.rs`](../tb-refs/tests/common/mod.rs) |
| `kim-2014-paragordonae`, `liu-2021-vicinigordonae` | [`species_groups.tsv`](../tb-refs/data/species_groups.tsv) |
| `tagini-2019-kansasii-species`, `jagielski-2019-kansasii-complex` | [`sequences.toml`](../res/sequences/sequences.toml) |

The remaining entries back a design decision rather than one line of code and have no inline
mention: `nash-2009-erm41`, `bastian-2011-erm41-rrl`, `wallace-1996-rrl-2058-2059`,
`portaels-1996-16s-3end`, `scorpio-1996-pnca`, `andre-2017-rpob-numbering`, `who-2023-catalogue`,
`tortoli-2016-abscessus-subspecies`, `vaningen-2018-mac-definition`, `phelan-2019-tbprofiler`,
`chaumeil-2022-gtdbtk`, `koster-2016-rust-bio`, `ewing-1998-phred-errors`. The gene module each
belongs to is in the tables above.

## 7. Gaps and things to check

- **`Zhang et al. 2017` in `species_groups.tsv`.** The valid description of *M. vicinigordonae*
  that this page lists is Liu et al. 2021 (IJSEM 71(5)). Either the note means an earlier paper
  (then add it here) or the note is wrong (then fix the note). Not changed yet, because the row's
  effect — *M. vicinigordonae* in the *M. gordonae* complex — is right either way.
- **The GTDB database paper** (Parks et al., *Nucleic Acids Research* 2022, "GTDB: an ongoing
  census…") is the right citation for the taxonomy itself; only the GTDB-Tk tool paper is listed
  above.
- **ntm-db / NTM-Profiler**: cited as a repository; check whether a paper now exists and add it.
- **The erm(41) loss-of-function SNPs** come from ntm-db's `variants.csv`; the primary literature
  behind each is not tracked.
- **rrs 1401/1402/1403/1483/1484 (amikacin, capreomycin)** rest on the WHO catalogue here; the
  primary descriptions of A1401G and friends are not listed.
- **16S as an identification target for mycobacteria** (Rogall/Kirschner/Böttger, early 1990s) is
  the foundation of protocols 32.43304 and 32.43506 but is not cited anywhere in the code.
- **Primer sets**: every primer in `primers.tsv` is traced to a lab protocol, not to its
  publication. Where a primer pair comes from a paper (TB11/TB12 is the clear case), the key
  belongs in a future `paper` column of that table. The second hsp65 pair, the "Patel set" in
  [`hsp65.rs`](../tb-sequencing/src/hsp65.rs), has no entry here yet.
