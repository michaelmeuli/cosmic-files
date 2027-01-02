//! What each claim of the analysis rests on, written out as `docs/EVIDENCE.md`.
//!
//! The document is for the person who has to sign the method off against the accredited
//! handbook, and it states evidence instead of asserting it: every row says *what was checked*
//! and *what that check ran on*, from the two closed vocabularies of
//! `docs/adr/0003-evidence-is-stated-not-asserted.md`, and says "not checked" where that is the
//! answer. It never re-explains a call — `docs/RESISTANCE.md` does that — and never grades
//! itself.
//!
//! Two halves, kept physically apart because they go stale differently:
//!
//! - the **curated notes** of [`claims`], keyed off an exhaustive `match` on [`Ab1Gene`], so a
//!   new assay stops the tests from compiling (this module is `#[cfg(test)]`, like
//!   [`golden_calls`](super::golden_calls), so `cargo build` is unaffected) and a new drug
//!   without a note fails
//!   [`every_graded_drug_has_a_claim`](tests::every_graded_drug_has_a_claim);
//! - the **generated facts**, read from [`Ab1Gene`], [`GeneSpec`], [`amplicon_spans`] and the
//!   parsed [`Catalogue`]: the coordinate frame, the PCR products, how many sites the catalogue
//!   grades for a drug, the limit keys the code can tell, and the provenance header.
//!
//! The committed document must equal what this module would write
//! ([`evidence_document_is_current`](tests::evidence_document_is_current)), so a twelfth
//! catalogue gene cannot land without its row; `just evidence` (`UPDATE_EVIDENCE=1`) rewrites
//! it. This follows the [`golden_calls`](super::golden_calls) pattern: a test, not a script,
//! because only a test inside the crate can reach the gene specs and the parsed catalogue.

use super::ab1_filename::{Ab1Gene, RpoBRegion};
use super::catalogue_cds::{
    Catalogue, CdsGene, GeneSpec, RESISTANT_RANK_BELOW, amplicon_spans, ref_idx_to_nt_pos,
};
use super::tb_data::{TBDB_DATE, confidence_rank, tbdb_commit_short};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Where the document lives, relative to the workspace root.
const DOCUMENT: &str = "docs/EVIDENCE.md";

/// The claim of an identification row, in place of a drug name.
const SPECIES: &str = "species";

// --- the two closed vocabularies --------------------------------------------------------

/// What was checked, from the closed set of `docs/adr/0003-evidence-is-stated-not-asserted.md`.
/// A row carries several or none; an empty list reads `none`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    /// The reference carries the catalogue's wild-type base or residue at the position the code
    /// computes.
    Frame,
    /// A sequence carrying a graded allele produced the expected finding, verdict and drug name.
    Call,
    /// A sequence of a known reference produced the expected species name.
    Naming,
}

impl Check {
    fn label(self) -> &'static str {
        match self {
            Self::Frame => "frame",
            Self::Call => "call",
            Self::Naming => "naming",
        }
    }
}

/// What a check ran on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Material {
    /// Cut from an embedded reference, any mutation planted by hand.
    ConstructedRead,
    /// Chromatogram channels built in memory, no file.
    ConstructedTrace,
    /// An AB1 file the project wrote itself.
    SyntheticAb1,
    /// A hit or call struct made directly, the step that would produce it skipped.
    HandBuiltResult,
    /// The basecalls of an AB1 file a sequencer wrote.
    RealRead,
}

impl Material {
    fn label(self) -> &'static str {
        match self {
            Self::ConstructedRead => "constructed read",
            Self::ConstructedTrace => "constructed trace",
            Self::SyntheticAb1 => "synthetic AB1",
            Self::HandBuiltResult => "hand-built result",
            Self::RealRead => "real read",
        }
    }
}

/// Which strands a read carrying the row's own allele (or, for an identification row, a read of
/// a known reference) has been run on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Strand {
    Both,
    ForwardOnly,
    /// No such read exists, so there is no strand to report. No row carries this since
    /// docs-audit/08 gave the Xpert region its golden case. The value stays because the strand
    /// cell is a three-value set settled in docs-audit/02 (not one of ADR 0003's two closed
    /// vocabularies, which are the check and the material), and a claim whose allele no read
    /// carries has to have a cell to sit in.
    #[expect(dead_code, reason = "a strand value no row needs today")]
    NotApplicable,
}

impl Strand {
    fn label(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::ForwardOnly => "forward only",
            Self::NotApplicable => "n/a",
        }
    }
}

/// A key of the shared "What limits every row" section. Three of the five are read off the code
/// ([`generated_limits`]); `96%` and `mixed` are curated, since nothing in the code says whether
/// they bite on a given claim.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Limit {
    /// A one-base gap carries a grade only where the chromatogram supports it.
    Trace,
    /// No call is made from a hit below [`MIN_SEQ_ID_IDENTITY`](crate::MIN_SEQ_ID_IDENTITY).
    Identity,
    /// The assay names no species; the organism has to be known from another read or from
    /// outside sequencing.
    NoSpecies,
    /// The whole-read mixed-trace check warns but never withholds a call.
    Mixed,
    /// A read that stops short of a graded site leaves it uncalled.
    CutSites,
}

impl Limit {
    fn label(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Identity => "96%",
            Self::NoSpecies => "no-species",
            Self::Mixed => "mixed",
            Self::CutSites => "cut-sites",
        }
    }
}

// --- the curated notes ------------------------------------------------------------------

/// One claim of one assay: the curated half of a row.
struct Curated {
    /// The drug, or [`SPECIES`] for an identification claim.
    claim: &'static str,
    checks: &'static [Check],
    strand: Strand,
    material: &'static [Material],
    /// Limit keys [`generated_limits`] cannot derive.
    limits: &'static [Limit],
    /// The references the claim's coordinates are read in, as paths from the repository root,
    /// the one carrying the calls first. Each is checked to exist, and a catalogue gene's first
    /// to be the reference the code aligns to
    /// ([`every_reference_path_is_the_one_the_code_uses`](tests::every_reference_path_is_the_one_the_code_uses)).
    reference: &'static [&'static str],
    /// How that reference is numbered. `None` for a catalogue gene, whose frame [`cds_frame`]
    /// writes from its [`GeneSpec`].
    frame: Option<&'static str>,
    /// The Fluent key(s) a report line of this claim comes from, so a German reader can join a
    /// line to its row. Checked against `i18n/en/tb_sequencing.ftl`; that the German files carry
    /// every key of the English one is `localize.rs`'s `every_text_has_a_german_translation`.
    fluent: &'static [&'static str],
    /// What stands behind the row, in words: which test, on what, and what it does not assert.
    note: &'static str,
}

/// The claims of one assay. Exhaustive over [`Ab1Gene`]: the tests do not compile until a new
/// assay's notes are written.
#[expect(clippy::too_many_lines, reason = "one arm per assay, notes included")]
fn claims(gene: Ab1Gene) -> &'static [Curated] {
    match gene {
        Ab1Gene::Erm41 => &[Curated {
            claim: "macrolides",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::Both,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/erm41/erm41_abscessus_ATCC_19977.fasta"],
            frame: Some(
                "*M. abscessus* subsp. *abscessus* ATCC 19977 erm(41), numbered from base 1 \
                    of the gene, which is also the frame of ntm-db's loss-of-function rows; the \
                    subsp. *bolletii* and *massiliense* references sit beside it",
            ),
            fluent: &[
                "call-erm41-position-mixed-t",
                "call-lof",
                "call-in-primer",
                "alnpdf-erm41-t28",
                "alnpdf-erm41-massiliense",
            ],
            note: "`catalogue_sites` checks the ntm-db rows against the reference, \
                   `lof_call_needs_the_whole_codon` and `primer_site_is_not_read` the \
                   loss-of-function calls, and `mixed_position_28_warns_without_a_verdict` and \
                   `ambiguous_position_28_is_undetermined` position 28, both strands included. \
                   The call names no drug at all: it reports the base at position 28 and a \
                   susceptibility boolean, and the macrolides are carried by the pane heading, \
                   so there is no drug name for a test to assert. That subsp. *massiliense* is \
                   always susceptible rests on the top hit's description and is not checked on a \
                   constructed read.",
        }],
        Ab1Gene::Hsp65 => &[Curated {
            claim: SPECIES,
            checks: &[Check::Naming],
            strand: Strand::Both,
            material: &[Material::ConstructedRead, Material::RealRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &[
                "res/sequences/myco_hsp65.fasta",
                "res/sequences/ntmdb_hsp65.fasta",
                "res/sequences/references/hsp65_TB11_TB12.fasta",
                "res/sequences/references/hsp65_TB11_TB12w.fasta",
            ],
            frame: Some(
                "no numbering: hsp65 carries no calls, so no position is ever named. The \
                    alignment PDFs draw it in H37Rv groEL2 coordinates \
                    (`res/sequences/hsp65/hsp65_h37rv.fasta`), which is not in the species pool",
            ),
            fluent: &["call-no-species-match", "call-no-species-span"],
            note: "`ncbi_kansasii_identified_as_kansasii` and \
                   `gastri_amplicon_identified_as_gastri` name a species from a reference read on \
                   both strands; `primers_are_trimmed_for_both_pairs_and_strands` covers the \
                   TB-11/TB-12(w) trimming and `identity_ties_prefer_the_longer_reference` the \
                   short-reference rule. Real reads reach this row only through the sample \
                   summary, where hsp65 is a refining gene: `just lab-id-test` compares each \
                   *sample's* identification with the laboratory's `KEIM` and reports rather than \
                   fails, and it is ignored by default.",
        }],
        Ab1Gene::RpoB(RpoBRegion::Ntm) => &[Curated {
            claim: SPECIES,
            checks: &[Check::Naming],
            strand: Strand::Both,
            material: &[Material::ConstructedRead, Material::RealRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &[
                "res/sequences/myco_rpob.fasta",
                "res/sequences/ntmdb_rpob.fasta",
                "res/sequences/references/rpoB_2573f_3337r.fasta",
            ],
            frame: Some(
                "no numbering: an NTM rpoB read carries no calls. ntm-db's rifampicin rows \
                    for this gene are deliberately not loaded",
            ),
            fluent: &["call-no-species-match", "call-no-species-span"],
            note: "The pool is checked rather than the naming: \
                   `ntm_pool_has_abscessus_subspecies_type_strains`, \
                   `ntm_pool_abscessus_chelonae_are_the_panel` and \
                   `ntm_pool_has_tsukamurella_type_strains` assert which references a read can \
                   match, and `species_rpob_is_top_hit` in `batch.rs` names hand-built ties: the \
                   *M. avium* complex (`mac_rpob_call`), any other complex (`group_rpob_call`), \
                   and the three ties that rule leaves to the best hit — one species, one \
                   reaching outside the group, and one outside Mycobacteriaceae. The subspecies \
                   naming of *M. abscessus* (`abscessus_subspecies_desc`) is the one place where \
                   a species label is written by the gene module instead of the shared rule, and \
                   the same test pins that a tie among the four NTM panel records, written as \
                   four species, keeps it. Real reads reach this row the same way as hsp65's, \
                   through `just lab-id-test`.",
        }],
        Ab1Gene::Rrs16S => &[
            Curated {
                claim: SPECIES,
                checks: &[Check::Naming],
                strand: Strand::Both,
                material: &[Material::ConstructedRead, Material::RealRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &[
                    "res/sequences/myco_rrs.fasta",
                    "res/sequences/ntmdb_rrs.fasta",
                    "res/sequences/references/16S_Mbak283f_Mbak264r.fasta",
                    "res/sequences/references/16S_Mbak283f_Mbak259r.fasta",
                    "res/sequences/references/16S_IMMF_IMMR2.fasta",
                ],
                frame: Some(
                    "*E. coli* numbering for the position labels, the hit's own reference for \
                        the alignment; position 403 is read between exact anchors, not through \
                        the alignment",
                ),
                fluent: &[
                    "call-no-species-match",
                    "call-no-species-span",
                    "summary-flag-sources-differ",
                ],
                note: "This is the only claim of the analysis with real-read evidence at scale. \
                       `just lab-id-test` runs the whole pipeline over the laboratory's own \
                       folder (10,305 files, 3,891 with a gene) and compares each sample's \
                       identification with its `KEIM`; 2,323 16S reads of that set carry a \
                       species call, 2,022 of them culture reads. It is a comparison, not a \
                       check: it writes a TSV and fails only when nothing could be compared, and \
                       it is ignored by default because it needs local data. On constructed \
                       reads, `batch.rs` covers the group labels, the ties, *M. avium*, the \
                       genus-only call and the span floors, and `rrs.rs` covers position 403 in \
                       both orientations.",
            },
            Curated {
                claim: "amikacin",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::Both,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/ntmdb_rrs.fasta"],
                frame: Some(
                    "the matched ntm-db full-length 16S of the species, whose absolute \
                        positions are the ones `variants.csv` names; the short GTDB amplicons \
                        carry no calls",
                ),
                fluent: &["call-mixed-bases", "call-untested", "call-warning-mixed"],
                note: "`embedded_catalogues_load_and_fit_a_reference` is the frame check and \
                       `mixed_basecall_is_resistant_on_both_strands` the call, which names \
                       amikacin. Only the *M. abscessus*, *M. avium* and *M. intracellulare* \
                       files of ntm-db are loaded, so a read of any other species gets a species \
                       call and no resistance call at all.",
            },
        ],
        Ab1Gene::Rrs3End => &[
            Curated {
                claim: SPECIES,
                checks: &[Check::Naming],
                strand: Strand::Both,
                material: &[Material::ConstructedRead, Material::RealRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &[
                    "res/sequences/myco_rrs.fasta",
                    "res/sequences/ntmdb_rrs.fasta",
                    "res/sequences/references/16S_Bact1098s_Bact1525a.fasta",
                ],
                frame: Some(
                    "the hit's own reference; position 1248, the *M. marinum* / *M. ulcerans* \
                        marker, is read between exact anchors in either orientation",
                ),
                fluent: &["call-no-species-match", "call-position-undetermined"],
                note: "`position_1248_in_both_orientations`, \
                       `unclear_base_is_undetermined_and_missing_anchor_is_none` and \
                       `a_stray_left_anchor_does_not_hide_the_site` cover the marker base. What \
                       the row does *not* cover: the species the report finally prints comes from \
                       `resolve_rrs3end_species`, which needs the sample's 16S read or a \
                       marinum/ulcerans hit above 99 %, and no test runs that resolution on a \
                       constructed read. Real reads reach this row through `just lab-id-test`.",
            },
            Curated {
                claim: "amikacin",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::Both,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/ntmdb_rrs.fasta"],
                frame: Some(
                    "the same ntm-db full-length 16S as the 5' part, and the same catalogue \
                        rows: a 3'-end read is called by `rrs::rrs_snp_calls_for`",
                ),
                fluent: &["call-mixed-bases", "call-untested"],
                note: "`resistance_snps_are_called_on_the_3_end` runs a catalogued alt and a \
                       mixed basecall through the 3'-end path on both strands and checks the \
                       finding and the resistant verdict; the drug name is asserted by `rrs.rs` \
                       for the same calling code on a 5'-part read, and the frame by the same \
                       module's catalogue check. What is unique to this row — that the 3'-end \
                       slice of the reference reaches the catalogue's positions — is the part \
                       its own test covers.",
            },
        ],
        Ab1Gene::RrsMtb => &[
            Curated {
                claim: "amikacin",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::Both,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/rrs/rrs_h37rv.fasta"],
                frame: Some(
                    "H37Rv rrs, nucleotide numbering from base 1 of the gene; only 1401, \
                        1402, 1403, 1483 and 1484 are called",
                ),
                fluent: &["call-predicted-resistance", "call-not-read", "call-interim"],
                note: "`h37rv_wild_type_matches_the_catalogue` is the frame check; \
                       `a1401g_read_is_resistant`, `reverse_strand_mutant_is_resistant` and \
                       `interim_drugs_are_marked` the call, the last naming all three drugs. The \
                       catalogue's streptomycin rows (n.514, n.517, n.878) lie outside the 212 bp \
                       product, so this assay can never report that drug.",
            },
            Curated {
                claim: "capreomycin",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::Both,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/rrs/rrs_h37rv.fasta"],
                frame: Some("as for amikacin: the same five H37Rv positions"),
                fluent: &["call-predicted-resistance", "call-interim"],
                note: "The same rows and the same tests as amikacin; `interim_drugs_are_marked` \
                       asserts this drug's name. Capreomycin resistance also arises in *tlyA*, \
                       which is a separate assay and a separate row.",
            },
            Curated {
                claim: "kanamycin",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::Both,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/rrs/rrs_h37rv.fasta"],
                frame: Some("as for amikacin: the same five H37Rv positions"),
                fluent: &["call-predicted-resistance", "call-interim"],
                note: "The same rows and the same tests as amikacin; `interim_drugs_are_marked` \
                       asserts this drug's name.",
            },
        ],
        Ab1Gene::Rrl => &[Curated {
            claim: "macrolides",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::Both,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/ntmdb_rrl.fasta"],
            frame: Some(
                "the matched ntm-db full-length 23S; the report labels positions in *E. coli* \
                    numbering (2058/2059), which `res/tb_ecoli_mapping.csv` and the anchors \
                    define",
            ),
            fluent: &[
                "call-rrl-position-wt",
                "call-rrl-position-mutation",
                "call-rrl-position-mixed",
                "call-warning-hidden-peak",
            ],
            note: "`position_2058_2059_calls` reads the two bases between their anchors on both \
                   strands, `alignment_decides_when_anchors_fail` the fallback, \
                   `mixed_basecall_is_resistant` the mixed call and \
                   `hidden_second_peak_on_both_strands` the second-peak warning. \
                   `catalogue_alt_typo_is_relabelled` covers a known typo in ntm-db's own rows. \
                   The verdict names the drug class, not a single agent.",
        }],
        Ab1Gene::RrlMtb => &[Curated {
            claim: "linezolid",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::Both,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/rrl/rrl_h37rv.fasta"],
            frame: Some(
                "H37Rv rrl, nucleotide numbering from base 1 of the gene; the WHO rows \
                    selected by `linezolid_rows` plus the protocol's single and double mutations",
            ),
            fluent: &[
                "call-lzd-resistant",
                "call-protocol",
                "call-double-mutation",
            ],
            note: "`h37rv_wild_types_and_catalogue_alleles` is the frame check; \
                   `who_and_protocol_mutations_are_resistant`, \
                   `protocol_pairs_need_both_halves`, `catalogued_insertion_is_resistant` and \
                   `mixed_basecall_with_a_resistance_allele_is_resistant` the calls, all on both \
                   strands. Like erm(41), the call string names no drug: `linezolid` is the \
                   selector that picks the catalogue rows, and the finding reads \
                   `G2814T (WHO interim, protocol 32.43604)`, so the drug is carried by the pane \
                   heading. A wild-type read deliberately gets no susceptible verdict.",
        }],
        Ab1Gene::PncA => &[Curated {
            claim: "pyrazinamide",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::Both,
            material: &[
                Material::ConstructedRead,
                Material::ConstructedTrace,
                Material::SyntheticAb1,
                Material::HandBuiltResult,
            ],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/pnca/pnca_h37rv.fasta"],
            frame: None,
            fluent: &[
                "call-cds-resistant",
                "call-cds-wild-type",
                "call-cds-no-resistance",
                "call-cut-sites-note",
            ],
            note: "The widest-covered claim in the analysis, and the one the shared catalogue \
                   engine was built from: 31 tests in `pnca.rs`, of which 14 are calls. \
                   `test_parse_pnca_resistance_snps` and \
                   `catalogue_rows_that_do_not_fit_h37rv_are_skipped` check the frame, \
                   `listed_indels_are_resistant`, `a_lost_start_codon_is_resistant` and \
                   `mixed_basecall_at_a_resistance_codon_is_resistant` (both strands) the calls, \
                   and `test_graded_sites_verdict` the combination from hand-built readings and calls. pncA is \
                   the only gene whose single-base gaps are checked against a chromatogram \
                   shape: `indel_trace.rs` judges peak spacing on 15 traces built in memory, and \
                   `batch.rs` writes synthetic AB1 files with peak positions and runs the \
                   gap-trace check end to end in both orientations. Its **susceptible** verdict \
                   is the one every catalogue gene now answers by, and the tests that bound it \
                   bound theirs: `wildtype_read_is_susceptible` and \
                   `an_uncovered_site_withholds_the_verdict_only_when_it_is_graded`.",
        }],
        Ab1Gene::InhA => &[
            Curated {
                claim: "isoniazid",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::ForwardOnly,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/inha/inha_h37rv.fasta"],
                frame: None,
                fluent: &["call-cds-resistant", "call-inha-no-sites"],
                note: "`the_reference_frame_matches_the_catalogue` is the frame check and \
                       `promoter_c_minus_777_t_is_resistant` the call, which names both drugs. \
                       No test runs an inhA read on the reverse strand, although \
                       `SEQUENCING_TESTING.md` §5 prescribes it for every new call \
                       (docs-audit/06). The two primer pairs are one gene with one frame: the \
                       promoter product and the gene product share these calls, and \
                       `a_read_of_the_promoter_amplicon_reads_only_its_own_sites` is what keeps \
                       them apart. Both products are in the golden snapshot, wild type and \
                       mutant: `c.-777C>T` for the promoter, `p.Ser94Ala` for the gene.",
            },
            Curated {
                claim: "ethionamide",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::ForwardOnly,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/inha/inha_h37rv.fasta"],
                frame: None,
                fluent: &["call-cds-resistant", "call-inha-no-sites"],
                note: "The same rows and the same test as isoniazid: the catalogue lists the \
                       fabG1 promoter sites for both drugs, and \
                       `promoter_c_minus_777_t_is_resistant` asserts this drug's name too, as \
                       does the golden snapshot's case for the gene product — `p.Ser94Ala`, the \
                       one codon graded for this drug. Ethionamide resistance also arises in \
                       *ethA*, a separate assay and row.",
            },
        ],
        Ab1Gene::KatG => &[Curated {
            claim: "isoniazid",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::ForwardOnly,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/katg/katg_h37rv.fasta"],
            frame: None,
            fluent: &["call-cds-resistant", "call-katg-no-sites"],
            note: "`the_reference_frame_matches_the_catalogue` is the frame check, \
                   `ser315thr_is_resistant` the call on the commonest isoniazid mutation, and \
                   `an_unlisted_premature_stop_is_a_loss_of_function` the class grade the \
                   catalogue gives this gene. The core product reads codons 291–523 of 740, so \
                   `a_core_read_covers_part_of_the_catalogue_only` holds the verdict to resistant \
                   or undetermined. Forward strand only (docs-audit/06).",
        }],
        Ab1Gene::Rv0678 => &[
            Curated {
                claim: "bedaquiline",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::ForwardOnly,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/rv0678/rv0678_h37rv.fasta"],
                frame: None,
                fluent: &[
                    "call-cds-resistant",
                    "call-cds-wild-type",
                    "call-rv0678-no-sites",
                ],
                note: "`the_reference_frame_matches_the_catalogue` is the frame check and \
                       `a_catalogued_resistance_codon_is_resistant` the call, which names \
                       bedaquiline. Five further tests cover the start codon, which this gene \
                       shares with katG and tlyA (`GTG`), and \
                       `a_read_covers_nearly_every_catalogue_site` the product's reach. Forward \
                       strand only (docs-audit/06).",
            },
            Curated {
                claim: "clofazimine",
                checks: &[Check::Frame],
                strand: Strand::ForwardOnly,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/rv0678/rv0678_h37rv.fasta"],
                frame: None,
                fluent: &["call-cds-resistant", "call-cds-wild-type"],
                note: "**Call not checked.** The catalogue lists most Rv0678 rows for bedaquiline \
                       and clofazimine together, so the read of \
                       `a_catalogued_resistance_codon_is_resistant` does produce a clofazimine \
                       finding and a resistant verdict — but the assertion reads only the \
                       bedaquiline half of the string, and the word *clofazimine* appears nowhere \
                       in the test suite. What is checked is the frame these rows are placed in, \
                       nothing of the output a reader would see for this drug (docs-audit/07).",
            },
        ],
        Ab1Gene::AtpE => &[Curated {
            claim: "bedaquiline",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::ForwardOnly,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/atpe/atpe_h37rv.fasta"],
            frame: None,
            fluent: &[
                "call-cds-resistant",
                "call-cds-wild-type",
                "call-atpe-no-sites",
            ],
            note: "`the_reference_frame_matches_the_catalogue` is the frame check and \
                   `asp28gly_is_resistant` the call, which names bedaquiline. The product covers \
                   the whole 81-codon gene and all four graded sites, so a wild-type read is \
                   susceptible *for atpE* \
                   (`a_wild_type_product_read_is_susceptible_for_the_gene`) and for nothing \
                   else: bedaquiline resistance also arises in *Rv0678*, *pepQ* and *mmpL5*, \
                   which this assay does not read. Forward strand only (docs-audit/06).",
        }],
        Ab1Gene::EthA => &[Curated {
            claim: "ethionamide",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::ForwardOnly,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/etha/etha_h37rv.fasta"],
            frame: None,
            fluent: &["call-cds-resistant", "call-etha-no-sites"],
            note: "`the_reference_frame_matches_the_catalogue` is the frame check, \
                   `a_catalogued_resistance_codon_is_resistant` the call naming ethionamide, and \
                   `an_unlisted_frameshift_is_a_loss_of_function` and \
                   `an_unlisted_premature_stop_is_a_loss_of_function` the class grade: ethA's \
                   mechanism *is* loss of function, graded \"Assoc w R\" for the whole gene, so an \
                   unlisted frameshift is resistant on its own. Forward strand only \
                   (docs-audit/06).",
        }],
        Ab1Gene::Ddn => &[
            Curated {
                claim: "delamanid",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::ForwardOnly,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/ddn/ddn_h37rv.fasta"],
                frame: None,
                fluent: &[
                    "call-cds-resistant",
                    "call-cds-wild-type",
                    "call-ddn-no-sites",
                ],
                note: "`the_reference_frame_matches_the_catalogue` is the frame check, \
                       `a_catalogued_resistance_codon_is_resistant` the call naming delamanid, \
                       and `a_read_covers_every_catalogue_site` the product's reach over the \
                       whole gene. Forward strand only (docs-audit/06).",
            },
            Curated {
                claim: "pretomanid",
                checks: &[Check::Frame],
                strand: Strand::ForwardOnly,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/ddn/ddn_h37rv.fasta"],
                frame: None,
                fluent: &["call-cds-resistant", "call-cds-wild-type"],
                note: "**Call not checked.** Pretomanid reaches this gene's output only through the \
                       loss-of-function classes, which the catalogue grades \
                       \"Assoc w R - Interim\" for delamanid and pretomanid together. The two \
                       loss-of-function tests do produce that string and assert the delamanid \
                       half of it; the word *pretomanid* appears nowhere in the test suite \
                       (docs-audit/07).",
            },
        ],
        Ab1Gene::EmbB => &[Curated {
            claim: "ethambutol",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::ForwardOnly,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/embb/embb_h37rv.fasta"],
            frame: None,
            fluent: &["call-cds-resistant", "call-embb-no-sites"],
            note: "The only catalogue gene whose graded rows are all walked and asserted placed \
                   (`every_resistance_row_placed`, 13 rows), beside \
                   `the_reference_frame_matches_the_catalogue` and \
                   `the_amplicons_hold_the_graded_codons`; \
                   `a_catalogued_resistance_codon_is_resistant` names the drug. The catalogue \
                   grades no loss-of-function class for this essential gene, so \
                   `an_unlisted_frameshift_gets_no_verdict`: such a read is a finding without a \
                   verdict. Forward strand only (docs-audit/06).",
        }],
        Ab1Gene::GyrA => &[
            Curated {
                claim: "levofloxacin",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::Both,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/gyra/gyra_h37rv.fasta"],
                frame: None,
                fluent: &[
                    "call-cds-resistant",
                    "call-cds-wild-type",
                    "call-gyra-no-sites",
                ],
                note: "`the_reference_frame_matches_the_catalogue` and \
                       `every_resistance_row_placed` check the frame over every graded row, \
                       `a_catalogued_resistance_codon_is_resistant` names both drugs, and \
                       `a_resistance_codon_is_called_on_the_reverse_strand_too` runs the same \
                       allele on the other strand. All graded rows are missense in the QRDR \
                       (codons 88–94), which `the_product_holds_the_whole_qrdr` pins inside the \
                       product.",
            },
            Curated {
                claim: "moxifloxacin",
                checks: &[Check::Frame, Check::Call],
                strand: Strand::Both,
                material: &[Material::ConstructedRead],
                limits: &[Limit::Identity, Limit::Mixed],
                reference: &["res/sequences/gyra/gyra_h37rv.fasta"],
                frame: None,
                fluent: &[
                    "call-cds-resistant",
                    "call-cds-wild-type",
                    "call-gyra-no-sites",
                ],
                note: "The same rows and the same tests as levofloxacin: the catalogue lists \
                       every graded gyrA row for both fluoroquinolones, and \
                       `a_catalogued_resistance_codon_is_resistant` asserts this drug's name too. \
                       Fluoroquinolone resistance also arises in *gyrB*, which this analysis does \
                       not read at all.",
            },
        ],
        Ab1Gene::RpsL => &[Curated {
            claim: "streptomycin",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::Both,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/rpsl/rpsl_h37rv.fasta"],
            frame: None,
            fluent: &[
                "call-cds-resistant",
                "call-cds-wild-type",
                "call-rpsl-no-sites",
                "call-uncertain",
            ],
            note: "`the_reference_frame_matches_the_catalogue` and `every_resistance_row_placed` \
                   check the frame, `a_catalogued_resistance_codon_is_resistant` (p.Lys43Arg) \
                   names the drug, and `a_resistance_codon_is_called_on_the_reverse_strand_too` \
                   runs it on the other strand. rpsL is the one gene whose loss-of-function \
                   classes the catalogue lists and grades too weakly to carry a verdict \
                   (\"Uncertain significance\"), which \
                   `the_loss_of_function_classes_are_listed_but_not_at_a_resistance_grade` and \
                   `a_frameshift_is_reported_without_a_verdict` pin. Streptomycin resistance also \
                   arises in *rrs* (a separate row), in *gid* and through efflux.",
        }],
        Ab1Gene::TlyA => &[Curated {
            claim: "capreomycin",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::Both,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/tlya/tlya_h37rv.fasta"],
            frame: None,
            fluent: &[
                "call-cds-resistant",
                "call-cds-wild-type",
                "call-tlya-no-sites",
                "call-lof",
            ],
            note: "`the_reference_frame_matches_the_catalogue` and \
                   `every_substitution_row_is_placed` check the frame, \
                   `the_graded_missense_is_resistant` (p.Asn236Lys) names the drug, and \
                   `the_graded_missense_is_called_on_the_reverse_strand_too` runs it on the other \
                   strand. Nearly every graded row of this gene is a frameshift or a premature \
                   stop — `the_graded_rows_are_almost_all_loss_of_function` counts them — and all \
                   three classes are graded \"Assoc w R\", so \
                   `an_unlisted_premature_stop_is_resistant`. Capreomycin resistance also arises \
                   in *rrs*, a separate row.",
        }],
        Ab1Gene::RpoB(RpoBRegion::MtbRrdr) => &[Curated {
            claim: "rifampicin",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::Both,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/rpob/rpob_h37rv.fasta"],
            frame: Some(
                "the H37Rv rpoB CDS, numbered from the start codon: the RRDR is codons \
                    426–452, and V170F and I491F lie outside it. The region picks the reference \
                    pool a read is identified against, not the frame",
            ),
            fluent: &[
                "call-rif-resistant",
                "call-rif-susceptible",
                "call-rif-rrdr-not-covered",
                "call-rif-codons-not-read",
                "call-rrdr-rule",
            ],
            note: "`h37rv_reference_matches_catalogue_wildtype` and `catalogue_sites` check the \
                   frame; `s450l_is_resistant`, `rrdr_indels`, \
                   `uncatalogued_rrdr_missense_is_resistant_by_rule_synonymous_is_not`, \
                   `wildtype_rrdr_read_is_susceptible_on_both_strands` and \
                   `mixed_codon_with_a_resistance_allele_is_resistant` the calls, on both \
                   strands. Like pncA, and like the Xpert product which spans the same \
                   RRDR, this claim can be called **susceptible**, and only on a read covering \
                   the whole RRDR (`partial_rrdr_or_5prime_read_gives_no_susceptible_verdict`). \
                   A read of this region is also in the golden snapshot, wild type and mutant.",
        }],
        Ab1Gene::RpoB(RpoBRegion::Mtb5Prime) => &[Curated {
            claim: "rifampicin",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::ForwardOnly,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/rpob/rpob_h37rv.fasta"],
            frame: Some(
                "the H37Rv rpoB CDS, as for the RRDR region; the 5' product reads codon 170, \
                    whose V170F the catalogue grades, and no part of the RRDR",
            ),
            fluent: &["call-rif-resistant", "call-rif-rrdr-not-covered"],
            note: "The frame is the RRDR region's, checked there. The call is checked only \
                   inside `partial_rrdr_or_5prime_read_gives_no_susceptible_verdict`, which \
                   plants V170F in a codon 120–220 read: the finding and the resistant verdict \
                   are asserted, and the drug name by the RRDR row's tests on the same calling \
                   code. The golden snapshot adds the one thing that test cannot show: the \
                   Tb176-f/Tb176-r product itself, wild type and V170F, routed through this \
                   region's own reference pool, with the drug in the committed cell. A 5' read \
                   can never be susceptible — it reaches no RRDR codon — and the snapshot's \
                   wild-type case carries no verdict at all.",
        }],
        Ab1Gene::RpoB(RpoBRegion::MtbXpert) => &[Curated {
            claim: "rifampicin",
            checks: &[Check::Frame, Check::Call],
            strand: Strand::ForwardOnly,
            material: &[Material::ConstructedRead],
            limits: &[Limit::Identity, Limit::Mixed],
            reference: &["res/sequences/rpob/rpob_h37rv.fasta"],
            frame: Some(
                "the H37Rv rpoB CDS, as for the RRDR region; the Xpert product (research \
                    protocol NZM 21) spans the RRDR",
            ),
            fluent: &["call-rif-resistant", "call-rif-susceptible"],
            note: "The frame is the RRDR region's, checked there, and the calling code is the \
                   same. This region's own path from read to call is the golden snapshot's: the \
                   rpoB-F1/-R product, wild type and S450L, through its own reference pool, \
                   with the finding, the verdict and the drug in the committed cells. \
                   `mtb_xpert_read_identifies_tuberculosis` runs a reverse-complemented read of \
                   the pool's own M. tuberculosis reference and checks the hit, but no read \
                   carrying the allele has been run on the reverse strand (docs-audit/06). The \
                   product spans the whole RRDR, so unlike a 5' read it can be susceptible.",
        }],
    }
}

// --- the generated facts ----------------------------------------------------------------

/// The catalogue gene an assay is called by, where the shared engine owns its frame.
fn cds_gene(gene: Ab1Gene) -> Option<CdsGene> {
    Some(match gene {
        Ab1Gene::PncA => CdsGene::PncA,
        Ab1Gene::InhA => CdsGene::InhA,
        Ab1Gene::KatG => CdsGene::KatG,
        Ab1Gene::Rv0678 => CdsGene::Rv0678,
        Ab1Gene::AtpE => CdsGene::AtpE,
        Ab1Gene::EthA => CdsGene::EthA,
        Ab1Gene::Ddn => CdsGene::Ddn,
        Ab1Gene::EmbB => CdsGene::EmbB,
        Ab1Gene::GyrA => CdsGene::GyrA,
        Ab1Gene::RpsL => CdsGene::RpsL,
        Ab1Gene::TlyA => CdsGene::TlyA,
        _ => return None,
    })
}

/// The limit keys the code itself tells: a catalogue gene's calls always run through the
/// single-base gap check and the cut-site report, and an assay that doesn't identify
/// ([`identifying_assay`](crate::batch::identifying_assay)) never names a species.
fn generated_limits(gene: Ab1Gene) -> Vec<Limit> {
    let mut limits = Vec::new();
    if cds_gene(gene).is_some() {
        limits.push(Limit::Trace);
        limits.push(Limit::CutSites);
    }
    if !crate::batch::identifying_assay(Some(gene)) {
        limits.push(Limit::NoSpecies);
    }
    limits
}

/// A thousands-separated count, as the rest of the documentation writes numbers.
fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// An HGVS coding-sequence position, as the catalogue writes it.
fn c_pos(idx: usize, flank: usize) -> String {
    ref_idx_to_nt_pos(idx, flank).map_or_else(|| "`?`".to_owned(), |p| format!("`c.{p}`"))
}

/// A small count in words, as the prose of this repository writes them.
fn count_in_words(n: usize) -> String {
    match n {
        2 => "Two".to_owned(),
        3 => "Three".to_owned(),
        4 => "Four".to_owned(),
        5 => "Five".to_owned(),
        other => other.to_string(),
    }
}

/// The coordinate frame of a catalogue gene, from its [`GeneSpec`]: how its reference is built,
/// where `c.1` sits, and which stretches of it the laboratory's PCR products reach.
fn cds_frame(gene: CdsGene) -> String {
    let spec: &GeneSpec = gene.spec();
    let reference = (spec.reference)();
    let downstream = reference.len() - spec.flank - spec.cds_len;
    let mut frame = if spec.flank == 0 {
        // embB: the catalogue lists no promoter site and both products lie inside the gene.
        format!("the {} bp CDS alone", thousands(spec.cds_len))
    } else {
        format!(
            "{} bp before `c.1` + {} bp CDS",
            thousands(spec.flank),
            thousands(spec.cds_len)
        )
    };
    if downstream > 0 {
        let _ = write!(
            frame,
            " + {} bp after the stop codon",
            thousands(downstream)
        );
    }
    if reference.len() != spec.cds_len {
        let _ = write!(frame, ", {} bp in all", thousands(reference.len()));
    }
    frame.push_str("; `c.1` is the first base of the start codon");
    let products = amplicon_spans(gene);
    match products {
        [] => frame.push_str(". No PCR product of this gene is located in the reference"),
        [(start, end)] => {
            let _ = write!(
                frame,
                ". One PCR product, {}–{}",
                c_pos(*start, spec.flank),
                c_pos(end - 1, spec.flank)
            );
        }
        many => {
            let spans: Vec<String> = many
                .iter()
                .map(|(start, end)| {
                    format!(
                        "{}–{}",
                        c_pos(*start, spec.flank),
                        c_pos(end - 1, spec.flank)
                    )
                })
                .collect();
            let _ = write!(
                frame,
                ". {} PCR products: {}",
                count_in_words(many.len()),
                spans.join(", ")
            );
        }
    }
    frame
}

/// What a catalogue site is, for [`graded_sites`]'s breakdown. The four maps of a
/// [`Catalogue`], in the order the breakdown names them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SiteKind {
    Nucleotide,
    Codon,
    Indel,
    LossOfFunction,
}

/// Every site of the gene's catalogue that carries an allele graded strongly enough to make a
/// read resistant ([`RESISTANT_RANK_BELOW`]), as `(kind, drugs that allele names)`. A position
/// with several graded alleles appears once per allele, so a count of *sites* has to deduplicate
/// — which is why the site's identity is in the tuple.
fn graded_alleles(gene: CdsGene) -> Vec<(SiteKind, usize, &'static [String])> {
    let catalogue: &Catalogue = (gene.spec().catalogue)();
    let graded = |(drugs, confidence): &'static (Vec<String>, String)| {
        (confidence_rank(confidence) < RESISTANT_RANK_BELOW).then_some(drugs.as_slice())
    };
    let mut alleles = Vec::new();
    // The site's identity is its index in its own map: the maps are ordered (`BTreeMap`), so the
    // index is stable within one run, which is all a deduplicating count needs.
    for (site, (_, alts)) in catalogue.nt.values().enumerate() {
        alleles.extend(
            alts.values()
                .filter_map(graded)
                .map(|drugs| (SiteKind::Nucleotide, site, drugs)),
        );
    }
    for (site, (_, alts)) in catalogue.aa.values().enumerate() {
        alleles.extend(
            alts.values()
                .filter_map(graded)
                .map(|drugs| (SiteKind::Codon, site, drugs)),
        );
    }
    for (site, row) in catalogue.indels.values().enumerate() {
        alleles.extend(graded(row).map(|drugs| (SiteKind::Indel, site, drugs)));
    }
    for (site, row) in catalogue.lof.values().enumerate() {
        alleles.extend(graded(row).map(|drugs| (SiteKind::LossOfFunction, site, drugs)));
    }
    alleles
}

/// Every drug a graded row of the gene names, i.e. every drug this assay can report a verdict
/// for.
fn graded_drugs(gene: CdsGene) -> BTreeSet<String> {
    graded_alleles(gene)
        .into_iter()
        .flat_map(|(_, _, drugs)| drugs.iter().cloned())
        .collect()
}

/// How many sites of the gene's catalogue carry an allele graded for `drug`, by kind: the sites
/// a reader's verdict can rest on. Positions and codons are counted once however many alleles
/// they list.
fn graded_sites(gene: CdsGene, drug: &str) -> String {
    let sites: BTreeSet<(usize, usize)> = graded_alleles(gene)
        .into_iter()
        .filter(|(_, _, drugs)| drugs.iter().any(|d| d.eq_ignore_ascii_case(drug)))
        .map(|(kind, site, _)| (kind as usize, site))
        .collect();
    let count = |kind: SiteKind| sites.iter().filter(|(k, _)| *k == kind as usize).count();
    let (nt, aa, indels, lof) = (
        count(SiteKind::Nucleotide),
        count(SiteKind::Codon),
        count(SiteKind::Indel),
        count(SiteKind::LossOfFunction),
    );

    let mut parts = Vec::new();
    for (count, one, many) in [
        (nt, "nucleotide position", "nucleotide positions"),
        (aa, "codon", "codons"),
        (indels, "named indel", "named indels"),
        (lof, "loss-of-function class", "loss-of-function classes"),
    ] {
        if count > 0 {
            parts.push(format!("{count} {}", if count == 1 { one } else { many }));
        }
    }
    match parts.as_slice() {
        [] => "no site at a grade that carries a verdict".to_owned(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

// --- the document -----------------------------------------------------------------------

/// A row of a claims table: the generated columns of one [`Curated`].
struct Row {
    gene: Ab1Gene,
    curated: &'static Curated,
    anchor: String,
}

/// Every row, in the menu order of [`Ab1Gene::ALL`].
fn rows() -> Vec<Row> {
    Ab1Gene::ALL
        .iter()
        .flat_map(|&gene| {
            claims(gene).iter().map(move |claim| Row {
                gene,
                curated: claim,
                anchor: anchor(gene, claim),
            })
        })
        .collect()
}

/// The GitHub anchor of a row's own paragraph, for the table and the drug index: lower case,
/// punctuation dropped, spaces turned into hyphens, as GitHub builds it from the heading.
fn anchor(gene: Ab1Gene, claim: &Curated) -> String {
    format!("{} — {}", gene.label(), claim.claim)
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            'a'..='z' | '0'..='9' | '-' => Some(c),
            _ => None,
        })
        .collect()
}

/// `a · b · c`, or `none` for an empty list.
fn joined(parts: &[String]) -> String {
    if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join(" · ")
    }
}

/// The five-column table of the given rows.
fn table(rows: &[&Row]) -> String {
    let mut out =
        String::from("| Assay | Claim | Check | Strand | Limits |\n|---|---|---|---|---|\n");
    for row in rows {
        let checks: Vec<String> = row
            .curated
            .checks
            .iter()
            .map(|c| c.label().to_owned())
            .collect();
        let mut limits: Vec<Limit> = generated_limits(row.gene);
        limits.extend(row.curated.limits.iter().copied());
        limits.sort_unstable();
        limits.dedup();
        let limits: Vec<String> = limits.iter().map(|l| l.label().to_owned()).collect();
        let _ = writeln!(
            out,
            "| [{}](#{}) | {} | {} | {} | {} |",
            row.gene.label(),
            row.anchor,
            row.curated.claim,
            joined(&checks),
            row.curated.strand.label(),
            joined(&limits)
        );
    }
    out
}

/// The paragraph that carries a row's reference, frame, Fluent keys, material and note.
fn paragraph(row: &Row) -> String {
    let mut out = format!("### {} — {}\n\n", row.gene.label(), row.curated.claim);

    let frame = row.curated.frame.map_or_else(
        || cds_gene(row.gene).map_or_else(String::new, cds_frame),
        str::to_owned,
    );
    let references: Vec<String> = row
        .curated
        .reference
        .iter()
        .map(|p| format!("`{p}`"))
        .collect();
    let _ = writeln!(
        out,
        "**Reference** {}. **Frame** {}.",
        references.join(", "),
        frame.trim_end_matches('.')
    );

    if let Some(cds) = cds_gene(row.gene)
        && row.curated.claim != SPECIES
    {
        let _ = writeln!(
            out,
            "\n**Graded for {}** {}.",
            row.curated.claim,
            graded_sites(cds, row.curated.claim)
        );
    }

    let materials: Vec<String> = row
        .curated
        .material
        .iter()
        .map(|m| m.label().to_owned())
        .collect();
    let keys: Vec<String> = row
        .curated
        .fluent
        .iter()
        .map(|k| format!("`{k}`"))
        .collect();
    let _ = writeln!(
        out,
        "\n**Ran on** {}. **Report text** {}.\n\n{}\n",
        joined(&materials),
        keys.join(", "),
        row.curated.note
    );
    out
}

/// The drug → rows index that opens the resistance section: the signer-off arrives holding a
/// drug, not a gene, and bedaquiline answers to two assays.
fn drug_index(rows: &[&Row]) -> String {
    let mut by_drug: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in rows {
        by_drug.entry(row.curated.claim).or_default().push(row);
    }
    let mut out = String::from("| Drug | Assays |\n|---|---|\n");
    for (drug, rows) in by_drug {
        let assays: Vec<String> = rows
            .iter()
            .map(|r| format!("[{}](#{})", r.gene.label(), r.anchor))
            .collect();
        let _ = writeln!(out, "| {drug} | {} |", assays.join(", "));
    }
    out
}

/// The whole document, as `docs/EVIDENCE.md` must hold it.
fn document() -> String {
    let rows = rows();
    let (identification, resistance): (Vec<&Row>, Vec<&Row>) =
        rows.iter().partition(|r| r.curated.claim == SPECIES);

    let mut out = String::new();
    out.push_str(HEAD);
    out.push_str(&provenance());
    out.push_str(HOW_TO_READ);

    let paragraphs = |rows: &[&Row]| {
        rows.iter()
            .map(|r| paragraph(r))
            .collect::<Vec<_>>()
            .join("\n")
    };
    // The tables and the index are introduced by a bold line rather than a heading, so that `###`
    // belongs to the rows alone: a heading over the table would take the rows under it.
    let _ = write!(
        out,
        "## 4. Identification claims\n\n{}\n**Every identification claim.**\n\n{}\n{}",
        IDENTIFICATION_INTRO,
        table(&identification),
        paragraphs(&identification)
    );
    let _ = write!(
        out,
        "\n## 5. Resistance claims\n\n{}\n**Which assay answers for a drug.**\n\n{}\n\
         \n**Every resistance claim.**\n\n{}\n{}",
        RESISTANCE_INTRO,
        drug_index(&resistance),
        table(&resistance),
        paragraphs(&resistance)
    );
    out.push_str(LIMITS);

    // No run of blank lines anywhere: the sections are assembled from pieces that each end in
    // their own newline, and a markdown reader shows the gaps as the same single break anyway.
    while out.contains("\n\n\n") {
        out = out.replace("\n\n\n", "\n\n");
    }
    out
}

/// The provenance header: what every row of the document shares. Two values no test can read
/// are marked **curated** rather than printed as though the build had produced them.
fn provenance() -> String {
    let mut out = String::from("## 2. Provenance\n\n| What | Value |\n|---|---|\n");
    let _ = writeln!(
        out,
        "| Mutation catalogue | WHO catalogue of mutations in the *M. tuberculosis* complex, \
         2nd edition (2023), plus tbdb's own literature rows |\n\
         | tbdb commit | `{}` ({}), vendored as `tbprofiler/mutations.csv` |\n\
         | `ANALYSIS_VERSION` | {} |\n\
         | `REF_FINGERPRINT` | `{}` |\n\
         | `references.lock` | `{}` (SHA-256 of the file this build computes) |\n\
         | ntm-db commit | `{}` (branch `species-4`) — **curated** |\n\
         | GTDB release | `{}` — **curated** |",
        tbdb_commit_short(8),
        TBDB_DATE,
        crate::batch::ANALYSIS_VERSION,
        crate::batch::REF_FINGERPRINT,
        env!("REFERENCES_LOCK_SHA256"),
        NTM_DB_COMMIT,
        GTDB_RELEASE,
    );
    out.push_str(PROVENANCE_TAIL);
    out
}

/// The ntm-db submodule's commit. The app's `build.rs` reads it (`NTM_DB_COMMIT`); from inside
/// this crate it is invisible, so it is curated and marked as such.
const NTM_DB_COMMIT: &str = "d8fe5884";

/// The GTDB release the amplicon references were built from. `tb-refs/data/` records it only in
/// the code that downloaded the table, and `res/sequences/references/MANIFEST.txt` names the
/// `tb-refs` commit rather than the release, so this too is curated.
const GTDB_RELEASE: &str = "r232";

const HEAD: &str = r"<!-- Written by `just evidence` from tb-sequencing/src/evidence.rs; edit that module, never this
     file. Its two halves are marked where they sit: the provenance header, the five-column tables
     and each row's frame, products and graded-site counts are read from the code; every row's note
     and the prose around it are curated in the module, where a stale sentence is reviewed as code.
     Not a generated document in the sense of GLOSSARY.md, which admits no hand-written fact. -->

# What each call rests on

## 1. What this document is

This page is for the person who has to **sign this method off** against the accredited handbook,
and it answers one question: *may I rely on this call, and on what grounds?* It carries the
claim, its provenance and its evidence, and nothing else — [RESISTANCE.md](RESISTANCE.md)
explains how a verdict is reached, [AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md) what a cell of the
report means, and this page links to them instead of repeating them.

> **No resistance call of this analysis has ever been checked against a real read whose result
> was known from another method.** Every resistance row below rests on sequences cut from the
> embedded references with the mutation planted by hand. Identification is different: it is
> compared with the laboratory's own `KEIM` over thousands of real reads, and the contrast
> between the two halves of this page is its most useful fact.

There is no *verified* column, and no verdict on the evidence at all: in a diagnostic laboratory
*validation* names something done to a written protocol against known material, and this suite is
not that. Each row states what was checked and what that check ran on, from two closed
vocabularies, and says **not checked** in plain words where that is the answer. The reasoning is
[ADR 0003](adr/0003-evidence-is-stated-not-asserted.md); the terms are defined in
[GLOSSARY.md](../GLOSSARY.md).

";

const PROVENANCE_TAIL: &str = r"

The first five values are read from the build: the catalogue is the one the cluster's TB-Profiler
runs (`just tbdb-check`), `REF_FINGERPRINT` keys the analysis cache, and `references.lock` pins
every embedded reference file byte for byte. The last two are not: the ntm-db commit is set by the
app's own build script, invisible from the analysis crate, and the GTDB release appears in neither
`references.lock` nor `res/sequences/references/MANIFEST.txt`. That gap is itself a finding —
`MANIFEST.txt` is deliberately outside `REF_FINGERPRINT`, so the reference bundle's own provenance
file is the one artefact no test pins.

";

const HOW_TO_READ: &str = r"## 3. How to read a row

**Check** — what was checked, from a closed set. A row carries several, or `none`.

| | |
|---|---|
| `frame` | The reference carries the catalogue's wild-type base or residue at the position the code computes. |
| `call` | A sequence carrying a graded allele produced the expected finding, verdict **and drug name**. |
| `naming` | A sequence of a known reference produced the expected species name. |
| `none` | Nothing of this claim's own path from read to output is checked. |

Two assays name no drug anywhere in their output — erm(41) reports the base at position 28 and a
boolean, rrl Mtb a position and a protocol number — so for them the finding and the verdict are the
whole of a `call`. Where a claim's drug *is* part of the output and **no test in the suite names
it**, the row reads `frame` instead and its paragraph opens **Call not checked.** No row
carries `none` today: every claim on this page has at least its coordinate frame checked, and the
value is here so that a claim with nothing checked at all has a cell to sit in rather than an
empty one.

**Ran on** — what the check ran on, from a closed set: `constructed read` (cut from an embedded
reference, mutation planted by hand), `constructed trace` (chromatogram channels built in memory),
`synthetic AB1` (a file this project wrote — seven exist in the whole suite), `hand-built result`
(a hit or call made directly, the alignment skipped), `real read` (instrument output).

**Strand** — which strands a read carrying this claim's own allele has been run on: `both`,
`forward only`, or `n/a` where no such read exists — which, like `none` above, no row carries
today. A reverse read is routine laboratory output, so `forward only` is a fact the signer-off
has to see; `SEQUENCING_TESTING.md` §5 prescribes both strands for every new call.

**Limits** — the keys of [section 6](#6-what-limits-every-row) that bite on this row. `trace`,
`cut-sites` and `no-species` are read off the code; `96%` and `mixed` are curated.

**Report text** — the Fluent key(s) the report line of this claim is built from. The reports are
issued in German, this page is in English, and the key is the join between them.

";

const IDENTIFICATION_INTRO: &str = r"Identification comes first because it is the only part of this
analysis with real-read evidence. `just lab-id-test` runs the laboratory's own folder of routine
reads through the whole pipeline and compares each sample's identification with the `KEIM` of the
strain-collection export. It is a *comparison*, not a check: it reports disagreements rather than
failing on them, and it is ignored by default because it needs data that is not in this repository.
Nothing of the kind exists for resistance.
";

const RESISTANCE_INTRO: &str = r"Every row here rests on material this project made: a sequence cut
from a reference, a trace built in memory, a file it wrote itself. Several of these assays are
**resistant or undetermined only** — a wild-type read gets no susceptible verdict. For the
WHO-catalogue genes that is never a rule of the assay but a consequence of its reach: all eleven
answer by the one rule, *every graded catalogue site of the gene read as wild type*, which is a
statement about the gene and not a prediction about the drug
([ADR 0004](adr/0004-a-verdict-is-about-the-gene.md)). pncA, Rv0678, atpE, ddn, gyrA, rpsL and tlyA
can reach it, while inhA, katG, ethA and embB cannot, one product of theirs never resolving all
their graded sites. Outside the catalogue genes, rpoB can be called susceptible from a read that
spans the whole RRDR, so of its three Mtb regions the RRDR and the Xpert product, and erm(41) and
NTM rrl can, their wild-type base at one position being the whole claim; rrs Mtb and rrl Mtb cannot
at all ([RESISTANCE.md §2](RESISTANCE.md#2-per-gene) lists each assay's possible verdicts).
";

const LIMITS: &str = r"
## 6. What limits every row

These bite on the claims whose `limits` cell names them. None of them is a defect: each is a
decision, written down where the decision was made.

**`96%`** — no call is made from a reference hit below 96 % identity
(`MIN_SEQ_ID_IDENTITY`). The reports, the preview and the caches all use that floor, and a read
below it is shown without calls rather than called badly. Identification carries further floors of
its own: a 16S species call needs 99 % and an alignment of 400 reference bases, 600 for a culture
read, else the read names the genus only. See
[SHORT_REFERENCES.md](SHORT_REFERENCES.md) and
[SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md).

**`mixed`** — the whole-read mixed-trace check (`mixed_trace.rs`) warns from five positions on
where a second channel carries a true local peak of at least a quarter of the called one. It is a
**warning only**: the calls stand. Its thresholds are calibrated against the laboratory's own
reads, not against a dilution series of known mixtures; what counts as a mixture is therefore a
judgement the reader still has to make from the chromatogram.
[RESISTANCE.md §4](RESISTANCE.md#4-mixed-read-warnings) has the calibration.

**`trace`** — a one-base gap carries a grade only where the chromatogram supports it: the peak
spacing around it must fit a base the template lacks rather than one the basecaller missed, and the
calls around it must reach Phred 20 (`indel_trace.rs`). Otherwise the read is reported as a finding
without a verdict. Longer indels and reads without a trace are not checked at all.

**`cut-sites`** — a read that ends in front of a graded catalogue site of its own PCR product
leaves that site uncalled, and says so: `READ STOPPED SHORT` in the report, the sites named in the
CSV. The untrimmed basecalls are never consulted, so the honest answer is *not read*, not a guess.

**`no-species`** — the *M. tuberculosis* complex resistance assays name **no species at all**.
They are run on material already known to be the complex, from the LightCycler probe, the MPT64
antigen test or GenoType MTBC, none of which this app sees. Their reference hits are a
contamination check only: when no complex hit reaches 96 %, the read carries a
`NOT THE M. TUBERCULOSIS COMPLEX` warning and the calls still stand. If the organism was
misidentified upstream, nothing in this analysis will say so. The NTM 23S assay (MCLR) names no
species either: it is an extended resistance test on an isolate already identified. Its hits are
shown but checked against nothing, since its pool holds the NTM and no one organism is expected.
";

#[cfg(test)]
mod tests {
    use super::*;

    /// Every drug the catalogue grades for a gene must have a row of its own: a new drug in a
    /// catalogue update, or a gene whose rows name one nobody wrote a note for, fails here
    /// rather than quietly going unreported.
    #[test]
    fn every_graded_drug_has_a_claim() {
        for &gene in &Ab1Gene::ALL {
            let Some(cds) = cds_gene(gene) else { continue };
            let claimed: BTreeSet<String> = claims(gene)
                .iter()
                .map(|c| c.claim.to_lowercase())
                .collect();
            let graded: BTreeSet<String> =
                graded_drugs(cds).iter().map(|d| d.to_lowercase()).collect();
            assert_eq!(
                claimed,
                graded,
                "{}: docs/EVIDENCE.md claims {claimed:?}, the catalogue grades {graded:?}",
                gene.label()
            );
        }
    }

    /// The path a row names must be a file, and for a catalogue gene it must be the reference
    /// the code actually aligns to — a row cannot drift onto a renamed or retired FASTA.
    #[test]
    fn every_reference_path_is_the_one_the_code_uses() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the workspace root");
        for &gene in &Ab1Gene::ALL {
            for claim in claims(gene) {
                for path in claim.reference {
                    let path = root.join(path);
                    assert!(
                        path.is_file(),
                        "{}: no file {}",
                        gene.label(),
                        path.display()
                    );
                }
            }
            let Some(cds) = cds_gene(gene) else { continue };
            let path = claims(gene)[0].reference[0];
            let fasta = std::fs::read_to_string(root.join(path)).expect("the reference FASTA");
            let file: Vec<u8> = crate::parse_fasta_seq(&fasta)
                .into_iter()
                .map(|b| b.to_ascii_uppercase())
                .collect();
            assert_eq!(
                file,
                (cds.spec().reference)(),
                "{}: {path} is not the reference the calls are made against",
                gene.label()
            );
        }
    }

    /// A row names the Fluent key of its report line, so a German reader can join a line to its
    /// row. A key that no longer exists would break that join silently.
    #[test]
    fn every_fluent_key_exists() {
        let texts = include_str!("../i18n/en/tb_sequencing.ftl");
        for &gene in &Ab1Gene::ALL {
            for claim in claims(gene) {
                for key in claim.fluent {
                    assert!(
                        texts.lines().any(|l| l.starts_with(&format!("{key} ="))),
                        "{}: no Fluent key {key} in i18n/en/tb_sequencing.ftl",
                        gene.label()
                    );
                }
            }
        }
    }

    /// The vocabularies are closed, so a row may not invent a predicate: no cell or note of this
    /// document says a call is verified.
    ///
    /// The notes are held to the bare words, where no legitimate use exists. The prose around
    /// them is held to the assertion-shaped phrasings instead, since "provenance" contains
    /// *proven* and the head's own sentence about there being no *verified* column has to be
    /// sayable; the whole built document is scanned, so the head, section 3, both section
    /// openings, the limits and every generated paragraph are covered.
    #[test]
    fn no_row_claims_a_call_is_verified() {
        for &gene in &Ab1Gene::ALL {
            for claim in claims(gene) {
                let note = claim.note.to_lowercase();
                for word in ["verified", "validated", "valid ", "proven"] {
                    assert!(
                        !note.contains(word),
                        "{} — {}: the note says {word:?}; state the check and the material \
                         instead (docs/adr/0003)",
                        gene.label(),
                        claim.claim
                    );
                }
            }
        }
        let document = document().to_lowercase();
        for phrase in [
            "is verified",
            "are verified",
            "is validated",
            "are validated",
            "is proven",
            "proves that",
            "known to be correct",
        ] {
            assert!(
                !document.contains(phrase),
                "the document says {phrase:?}; state the check and the material instead \
                 (docs/adr/0003)"
            );
        }
    }

    /// The committed `docs/EVIDENCE.md` must be what this module would write, so a new assay,
    /// a new drug or a moved coordinate frame cannot land without its row. With
    /// `UPDATE_EVIDENCE` set (`just evidence`), the document is rewritten instead.
    #[test]
    fn evidence_document_is_current() {
        let built = document();
        let committed = include_str!("../../docs/EVIDENCE.md").replace('\r', "");
        if built == committed {
            return;
        }
        if std::env::var("UPDATE_EVIDENCE").is_ok_and(|v| {
            let v = v.trim();
            !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
        }) {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("the workspace root")
                .join(DOCUMENT);
            std::fs::write(&path, &built).expect("write the evidence document");
            eprintln!("rewrote {DOCUMENT}");
            return;
        }

        // Line by line, so the diff names the row and the cell that moved.
        let mut diff = Vec::new();
        let (mut old, mut new) = (committed.lines(), built.lines());
        loop {
            match (old.next(), new.next()) {
                (None, None) => break,
                (a, b) if a == b => {}
                (a, b) => diff.push(format!(
                    "- {}\n+ {}",
                    a.unwrap_or("(end)"),
                    b.unwrap_or("(end)")
                )),
            }
        }
        panic!(
            "{DOCUMENT} differs from what evidence.rs writes:\n{}\n\
             Review the change, rewrite the document with `just evidence`, and commit it with \
             the change that moved it.",
            diff.join("\n")
        );
    }
}
