//! tlyA capreomycin resistance for the *M. tuberculosis* complex (primers tlyAF3 / tlyAR3 and the
//! Mtb_tlyA pairs, protocol 32.43621).
//!
//! tlyA is the 2'-O-methyltransferase that methylates the ribosome at C1409 of the 16S rRNA and
//! C1920 of the 23S; capreomycin binds the methylated ribosome, so a strain that *loses* tlyA
//! becomes resistant. The catalogue's grading follows from that, and makes tlyA unlike the
//! missense genes beside it: of its 230 rows the 71 graded "Assoc w R" or "Assoc w R - Interim"
//! are almost all frameshifts and premature stops, named at 64 codons spread across the gene
//! (`p.AlaNfs`, `p.GlnN*`, …): 53 frameshifts and 10 premature stops. Only two graded rows name
//! an ordinary amino-acid change, `p.Asn236Lys` ("Assoc w R") and `p.Gly232Asp` (interim), and no
//! promoter row is graded at all.
//!
//! Accordingly the catalogue also grades the loss-of-function **classes** "Assoc w R"
//! (`frameshift_variant`, `stop_gained`, `start_lost`), as it does for pncA, katG, Rv0678 and
//! ethA. A frameshift in the CDS, a premature stop or a lost start codon therefore makes a read
//! resistant even at a codon the catalogue lists no row for — the opposite of embB and gyrA,
//! where no class is graded, and of rpsL, where the classes are graded only "Uncertain
//! significance". See [`crate::rpsl`] for that third case.
//!
//! The gene begins with **GTG**, like katG and Rv0678, which is why
//! [`START_CODONS`](catalogue_cds::START_CODONS) exists: codon 1 is judged by its bases, not by
//! the amino acid, so `GTG`→`GTA` keeps Val and still loses the start.
//!
//! The laboratory runs the gene with one routine pair and four alternatives, and the reference
//! has to hold all five products: `tlyA_1fmod_1r` reaches furthest upstream, to `c.-237`, and
//! `tlyA_2fmod_2rmod` furthest downstream, to `c.1008`, 201 bases past the 807 bp gene. The
//! 300 bp flanks cover both, and the upstream one also covers the catalogue's promoter rows,
//! which reach `c.-234`.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. Like
//! every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! a tlyA read names no species and its verdict is resistant or undetermined only: capreomycin
//! resistance also arises in *rrs*, so a wild-type tlyA read is no evidence of a susceptible
//! strain. Its hits are a contamination check only ([`crate::batch::not_mtbc`]).

use super::catalogue_cds::{
    self, Catalogue, CdsGene, CdsSnpCall, CdsSusceptibilityCalls, GeneSpec,
};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_TLYA, REF_TLYA_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_TLYA_H37RV`] before `c.1`. Holds the catalogue's promoter rows, which reach
/// `c.-234`, and the upstream end of every one of the five products, the deepest being
/// `tlyA_1fmod_1r` at `c.-237`. Set by the tlyA `[[genome]]` entry in
/// `res/sequences/sequences.toml`.
pub(super) const UPSTREAM_FLANK: usize = 300;

/// Length of the tlyA coding sequence in bases, stop codon included (268 amino acids).
pub(super) const CDS_LEN: usize = 807;

/// H37Rv tlyA (promoter flank + CDS + downstream flank, uppercase): the sequence the catalogue's
/// wild type refers to. The downstream flank holds the ends of the longer products, which run
/// past the stop codon.
pub(super) static TLYA_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_TLYA_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// tlyA's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "tlyA",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &TLYA_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &TLYA_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_TLYA_H37RV`], which carries the calls) plus the GTDB amplicons of
/// the protocol's five primer pairs, for the contamination check.
static TLYA_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_TLYA_H37RV], &[], &[REF_AMPLICON_TLYA], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of a tlyA read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_tlya(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::TlyA, &TLYA_REFS, query, |hit, calls| {
        hit.tlya_snp_calls = calls;
    })
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn tlya_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::TlyA, hit, &hit.tlya_snp_calls, species_validated)
}

/// Returns `Some(false)` if the read carries a catalogued resistance mutation, `None`
/// otherwise: a wild-type tlyA read gets no susceptible verdict.
pub fn is_susceptible_tlya(calls: &[CdsSnpCall]) -> Option<bool> {
    catalogue_cds::is_susceptible(calls)
}

/// The resistance statement for the tlyA preview pane, in `lang`.
pub fn tlya_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        &calls.snp_calls,
        calls.sites_read,
        crate::fl_in!(lang, "call-tlya-no-sites"),
        lang,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue_cds::LofKind;

    /// The routine product (tlyAF3 / tlyAR3), in HGVS `c.` positions.
    const AMPLICON: (isize, isize) = (-81, 900);

    /// 0-based reference index of the first base of `codon`.
    fn codon_at(codon: usize) -> usize {
        catalogue_cds::codon_to_ref_idx(codon, UPSTREAM_FLANK).unwrap()
    }

    /// 0-based reference index of HGVS position `c_pos`.
    fn at(c_pos: isize) -> usize {
        catalogue_cds::nt_pos_to_ref_idx(c_pos, UPSTREAM_FLANK).unwrap()
    }

    /// The stretch of the reference the routine product spans, after `edit`, which is given the
    /// read and the 0-based index of its first base in the reference.
    fn product_read(edit: impl Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
        let start = at(AMPLICON.0);
        let mut read = TLYA_H37RV[start..=at(AMPLICON.1)].to_vec();
        edit(&mut read, start);
        read
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_tlya(read).swap_remove(0);
        let tagged = hit
            .tlya_snp_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_tlya(&hit.tlya_snp_calls), tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        // tlyA starts with GTG, not ATG, like katG and Rv0678.
        assert_eq!(&TLYA_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"GTG");
        assert!(
            catalogue_cds::START_CODONS.contains(
                &&TLYA_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3]
                    .try_into()
                    .unwrap()
            )
        );
        assert_eq!(
            crate::pnca::translate_codon(&TLYA_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..][..3]),
            Some("*")
        );
        // The reference carries a downstream flank too, for the products that run past the stop.
        assert!(
            TLYA_H37RV.len() > UPSTREAM_FLANK + CDS_LEN,
            "{}",
            TLYA_H37RV.len()
        );
        // The flank has to hold every promoter row the catalogue lists, or the row would fall
        // outside the reference and be skipped with only a warning.
        let deepest = deepest_promoter_row_in_catalogue();
        assert_eq!(deepest, -234, "the catalogue's deepest tlyA row moved");
        assert!(
            deepest >= -isize::try_from(UPSTREAM_FLANK).unwrap(),
            "row c.{deepest} lies outside the {UPSTREAM_FLANK} bp flank"
        );
        // The deepest coding row must lie inside the CDS; one past it would mean a wrong frame
        // or a reference cut short.
        let highest = CATALOGUE.nt.keys().next_back().copied().unwrap_or(0);
        assert!(
            (1..=isize::try_from(CDS_LEN).unwrap()).contains(&highest),
            "coding row c.{highest} outside the {CDS_LEN} bp CDS"
        );
    }

    /// Every amino-acid row the catalogue grades reaches the call map, with the wild type and the
    /// alt the catalogue names. The parser skips any row whose wild type disagrees with the
    /// reference, logging only a warning, which would silently cost a call; with 90 codons in the
    /// map this is the frame check that matters. (A count alone would not do: tlyA's graded rows
    /// are mostly frameshifts and stops, so the map holds more codons than its substitution rows
    /// name — unlike [`crate::rpsl`], whose rows are all plain missense.)
    #[test]
    fn every_substitution_row_is_placed() {
        let mut checked = 0;
        for (mutation, confidence) in tlya_rows() {
            if confidence.is_empty() {
                continue;
            }
            let Some((codon, wild_type, alt)) = substitution_row(mutation) else {
                continue;
            };
            let (listed_wild_type, alts) = CATALOGUE
                .aa
                .get(&codon)
                .unwrap_or_else(|| panic!("{mutation}: codon {codon} missing from the map"));
            assert_eq!(listed_wild_type, wild_type, "{mutation}");
            assert!(alts.contains_key(alt), "{mutation}: {alts:?}");
            checked += 1;
        }
        // Without this the loop above could pass by matching nothing.
        assert!(checked > 100, "only {checked} rows checked");
    }

    /// Unlike embB and gyrA (no class) and rpsL (all three only "Uncertain significance"), tlyA's
    /// loss-of-function classes are graded "Assoc w R": losing the methyltransferase is how
    /// capreomycin resistance arises, so a frameshift or a premature stop is resistant on its own.
    #[test]
    fn the_loss_of_function_classes_are_graded_as_resistance() {
        for kind in [LofKind::Frameshift, LofKind::StopGained, LofKind::StartLost] {
            let (drugs, grade) = CATALOGUE
                .lof
                .get(&kind)
                .unwrap_or_else(|| panic!("{kind:?} not in the catalogue"));
            assert_eq!(drugs, &["capreomycin"], "{kind:?}");
            assert_eq!(grade, "Assoc w R", "{kind:?}");
            assert!(
                crate::tb_data::confidence_rank(grade) < catalogue_cds::RESISTANT_RANK_BELOW,
                "{kind:?} is graded {grade}, too weak for a verdict"
            );
        }
    }

    /// What tlyA's 71 graded rows actually are: 53 frameshifts, 10 premature stops, 2 missense
    /// and `p.Met1?` (the lost start), beside the class and ablation rows. Only two of them name
    /// an ordinary amino-acid change, which is why the loss-of-function class carries nearly all
    /// of this gene's resistance evidence.
    #[test]
    fn the_graded_rows_are_almost_all_loss_of_function() {
        let mut missense = Vec::new();
        let mut frameshifts = 0;
        let mut stops = 0;
        for mutation in graded_rows() {
            let Some(rest) = mutation.strip_prefix("p.") else {
                continue; // a class row (`frameshift_variant`, …) or an ablation
            };
            if rest.ends_with("fs") {
                frameshifts += 1;
            } else if rest.ends_with('*') {
                stops += 1;
            } else if substitution_row(mutation).is_some() {
                missense.push(mutation);
            }
        }
        assert_eq!(missense, vec!["p.Asn236Lys", "p.Gly232Asp"], "{missense:?}");
        assert_eq!((frameshifts, stops), (53, 10));
        // Both reach the map: p.Asn236Lys is "Assoc w R", p.Gly232Asp "Assoc w R - Interim".
        for (codon, wild_type, alt) in [(236, "Asn", "Lys"), (232, "Gly", "Asp")] {
            let (listed, alts) = &CATALOGUE.aa[&codon];
            assert_eq!(listed, wild_type, "codon {codon}");
            assert!(alts.contains_key(alt), "codon {codon}: {alts:?}");
        }
    }

    /// The routine product covers both graded missense codons, and most of the gene.
    #[test]
    fn the_routine_product_holds_the_graded_missense() {
        for codon in [232, 236] {
            let i = isize::try_from(codon_at(codon)).unwrap() - isize::try_from(at(1)).unwrap();
            assert!(
                i + 1 >= AMPLICON.0 && i + 3 <= AMPLICON.1,
                "codon {codon} outside {AMPLICON:?}"
            );
        }
    }

    #[test]
    fn wild_type_product_read_gets_no_verdict() {
        let (verdict, calls) = call_read(&product_read(|_, _| {}));
        assert_eq!(verdict, None);
        assert_eq!(calls, vec![]);
    }

    #[test]
    fn the_graded_missense_is_resistant() {
        // p.Asn236Lys ("Assoc w R"): AAC -> AAA.
        let (verdict, calls) = call_read(&product_read(|r, start| {
            r[codon_at(236) - start + 2] = b'A';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Asn236Lys");
        assert!(calls[0].1.contains("capreomycin"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);
    }

    #[test]
    fn the_graded_missense_is_called_on_the_reverse_strand_too() {
        let forward = product_read(|r, start| {
            r[codon_at(236) - start + 2] = b'A';
        });
        let (verdict, calls) = call_read(&crate::reverse_complement(&forward));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Asn236Lys");
    }

    /// A premature stop at a codon the catalogue lists no row for is still resistant, through the
    /// graded `stop_gained` class.
    #[test]
    fn an_unlisted_premature_stop_is_resistant() {
        // Codon 100 is in no graded row; CAG (Gln) -> TAG.
        let (verdict, calls) = call_read(&product_read(|r, start| {
            let i = codon_at(100) - start;
            r[i..i + 3].copy_from_slice(b"TAG");
        }));
        assert_eq!(verdict, Some(false));
        assert!(
            calls.iter().any(|(_, tag)| tag.contains("Assoc w R")),
            "{calls:?}"
        );
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_tlya(&product_read(|_, _| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        let gtdb: Vec<_> = hits
            .iter()
            .filter(|h| h.source == crate::RefSource::Gtdb)
            .collect();
        // Without this the assertion below would hold for an empty pool.
        assert!(!gtdb.is_empty(), "the GTDB amplicons are in the pool");
        for hit in gtdb {
            assert!(
                hit.tlya_snp_calls.is_empty(),
                "{} carries calls",
                hit.description
            );
        }
    }

    /// The tlyA rows of `mutations.csv` as `(mutation, confidence)`, so the checks above can
    /// re-derive from the catalogue what [`CATALOGUE`] holds, independently of the parser under
    /// test. Columns: Gene, Mutation, type, drug, original_mutation, confidence.
    fn tlya_rows() -> impl Iterator<Item = (&'static str, &'static str)> {
        include_str!("../../tbprofiler/mutations.csv")
            .lines()
            .skip(1)
            .filter_map(|row| {
                let cell: Vec<&str> = row.split(',').collect();
                match (cell.first(), cell.get(1), cell.get(5)) {
                    (Some(&"tlyA"), Some(&mutation), Some(&confidence)) => {
                        Some((mutation, confidence))
                    }
                    _ => None,
                }
            })
    }

    /// The mutation names of the rows graded as associated with resistance.
    fn graded_rows() -> impl Iterator<Item = &'static str> {
        tlya_rows()
            .filter(|&(_, confidence)| {
                crate::tb_data::confidence_rank(confidence) < catalogue_cds::RESISTANT_RANK_BELOW
            })
            .map(|(mutation, _)| mutation)
    }

    /// `(codon, wild type, alt)` of an amino-acid substitution row such as `p.Asn236Lys` or the
    /// nonsense `p.Gln100*`. `None` for anything else: a frameshift (`p.Arg133fs`), an in-frame
    /// indel (`p.Ser156del`, `p.Leu209dup`), the lost start (`p.Met1?`), a `c.` row or a class row.
    fn substitution_row(mutation: &'static str) -> Option<(usize, &'static str, &'static str)> {
        let rest = mutation.strip_prefix("p.")?;
        let (wild_type, tail) = rest.split_at_checked(3)?;
        if !wild_type.chars().all(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        let digits: usize = tail.chars().take_while(char::is_ascii_digit).count();
        let (number, alt) = tail.split_at_checked(digits)?;
        let codon = number.parse().ok()?;
        // A substitution's alt is one three-letter amino-acid code or `*`. `del` and `dup` are
        // three letters too, so they have to be named: `p.Ser156del` is an in-frame deletion, not
        // a change to a "Del" residue.
        if matches!(alt, "del" | "dup" | "ins" | "ext" | "fs") {
            return None;
        }
        if alt == "*" || (alt.len() == 3 && alt.chars().all(|c| c.is_ascii_alphabetic())) {
            Some((codon, wild_type, alt))
        } else {
            None
        }
    }

    /// The deepest promoter position any tlyA row names, substitutions and indels alike: the
    /// position [`UPSTREAM_FLANK`] has to reach back to.
    fn deepest_promoter_row_in_catalogue() -> isize {
        let mut deepest = 0;
        for (mutation, _) in tlya_rows() {
            for part in mutation.split('-').skip(1) {
                let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(pos) = digits.parse::<isize>() {
                    deepest = deepest.min(-pos);
                }
            }
        }
        deepest
    }
}
