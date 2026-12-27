//! rpsL streptomycin resistance for the *M. tuberculosis* complex (primers S13 and S16,
//! protocol 32.43615).
//!
//! rpsL encodes the ribosomal protein S12, which sits next to the 16S rRNA's decoding site where
//! streptomycin binds. Resistance comes from a handful of missense changes: of the 160 rpsL rows
//! the WHO catalogue carries, the four it grades "Assoc w R" or "Assoc w R - Interim" are all at
//! codons 43 and 88 (`p.Lys43Arg`, `p.Lys88Arg`, `p.Lys88Met` and the interim `p.Lys88Gln`),
//! each listed for streptomycin alone. The one product the laboratory sequences spans
//! `c.-46 .. c.458`, which covers the whole 124-codon gene and both graded codons.
//!
//! The reference's flank is set by the catalogue rather than by the product: the catalogue lists
//! 65 promoter rows, reaching `c.-233`, so the flank has to hold them even though the product
//! only starts at `c.-46` and can never read most of them. None of the promoter rows is graded.
//! Because the 504 bp product is longer than the 375 bp gene, it runs 83 bases past the stop
//! codon, which is why the reference also carries a downstream flank.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. rpsL is
//! the first of those genes whose loss-of-function classes are listed but **graded**: the
//! catalogue carries `frameshift_variant`, `stop_gained` and `start_lost` rows for rpsL, each
//! graded "Uncertain significance". A frameshift or a premature stop therefore carries that
//! grade, which is weaker than
//! [`RESISTANT_RANK_BELOW`](catalogue_cds::RESISTANT_RANK_BELOW) requires, so such a read is
//! reported as a finding without a resistant verdict — unlike pncA or katG, where the class is
//! graded "Assoc w R", and unlike embB or gyrA, where the catalogue grades no class at all.
//!
//! Like every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! an rpsL read names no species and its verdict is resistant or undetermined only: streptomycin
//! resistance also arises in *rrs*, in *gid* and through efflux, so a wild-type rpsL read is no
//! evidence of a susceptible strain. Its hits are a contamination check only
//! ([`crate::batch::not_mtbc`]).

use super::catalogue_cds::{
    self, Catalogue, CdsGene, CdsSnpCall, CdsSusceptibilityCalls, GeneSpec,
};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_RPSL, REF_RPSL_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_RPSL_H37RV`] before `c.1`. Set by the catalogue, not by the product: the
/// catalogue's promoter rows reach `c.-233`, while the S13/S16 product only starts at `c.-46`.
/// Set by the rpsL `[[genome]]` entry in `res/sequences/sequences.toml`.
pub(super) const UPSTREAM_FLANK: usize = 300;

/// Length of the rpsL coding sequence in bases, stop codon included (124 amino acids).
pub(super) const CDS_LEN: usize = 375;

/// H37Rv rpsL (promoter flank + CDS + downstream flank, uppercase): the sequence the catalogue's
/// wild type refers to. The downstream flank holds the end of the S13/S16 product, which runs
/// past the stop codon.
pub(super) static RPSL_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_RPSL_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// rpsL's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "rpsL",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &RPSL_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &RPSL_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_RPSL_H37RV`], which carries the calls) plus the GTDB amplicons of
/// the protocol's primer pair, for the contamination check.
static RPSL_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_RPSL_H37RV], &[], &[REF_AMPLICON_RPSL], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of an rpsL read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_rpsl(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::RpsL, &RPSL_REFS, query, |hit, calls| {
        hit.rpsl_snp_calls = calls;
    })
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn rpsl_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::RpsL, hit, &hit.rpsl_snp_calls, species_validated)
}

/// Returns `Some(false)` if the read carries a catalogued resistance mutation, `None`
/// otherwise: a wild-type rpsL read gets no susceptible verdict.
pub fn is_susceptible_rpsl(calls: &[CdsSnpCall]) -> Option<bool> {
    catalogue_cds::is_susceptible(calls)
}

/// The resistance statement for the rpsL preview pane, in `lang`.
pub fn rpsl_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        &calls.snp_calls,
        calls.sites_read,
        crate::fl_in!(lang, "call-rpsl-no-sites"),
        lang,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue_cds::LofKind;

    /// The product the lab sequences (S13 / S16), in HGVS `c.` positions.
    const AMPLICON: (isize, isize) = (-46, 458);

    /// The codons the catalogue grades "Assoc w R" or "Assoc w R - Interim".
    const GRADED_CODONS: [usize; 2] = [43, 88];

    /// 0-based reference index of the first base of `codon`.
    fn codon_at(codon: usize) -> usize {
        catalogue_cds::codon_to_ref_idx(codon, UPSTREAM_FLANK).unwrap()
    }

    /// 0-based reference index of HGVS position `c_pos`.
    fn at(c_pos: isize) -> usize {
        catalogue_cds::nt_pos_to_ref_idx(c_pos, UPSTREAM_FLANK).unwrap()
    }

    /// The stretch of the reference the product spans, after `edit`, which is given the read and
    /// the 0-based index of its first base in the reference.
    fn product_read(edit: impl Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
        let start = at(AMPLICON.0);
        let mut read = RPSL_H37RV[start..=at(AMPLICON.1)].to_vec();
        edit(&mut read, start);
        read
    }

    /// Distinct codons of the catalogue's graded rpsL rows, counted from `mutations.csv`: how
    /// many entries [`CATALOGUE`]'s amino-acid map must hold. Rows with no confidence (tbdb's own
    /// `drug_resistance` list) reach no map, and so are not counted here either.
    fn graded_codons_in_catalogue() -> usize {
        let mut codons = std::collections::BTreeSet::new();
        for row in include_str!("../../tbprofiler/mutations.csv")
            .lines()
            .skip(1)
        {
            let cell: Vec<&str> = row.split(',').collect();
            // Columns: Gene, Mutation, type, drug, original_mutation, confidence.
            let (Some(&"rpsL"), Some(mutation), Some(confidence)) =
                (cell.first(), cell.get(1), cell.get(5))
            else {
                continue;
            };
            if confidence.is_empty() {
                continue;
            }
            let Some(rest) = mutation.strip_prefix("p.") else {
                continue;
            };
            // `p.Lys43Arg` -> 43; a nonsense row is `p.Lys123*`.
            let digits: String = rest
                .chars()
                .skip(3)
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(codon) = digits.parse::<usize>() {
                codons.insert(codon);
            }
        }
        codons.len()
    }

    /// The deepest promoter position any rpsL row of `mutations.csv` names, substitutions and
    /// indels alike: the position [`UPSTREAM_FLANK`] has to reach back to.
    fn deepest_promoter_row_in_catalogue() -> isize {
        let mut deepest = 0;
        for row in include_str!("../../tbprofiler/mutations.csv")
            .lines()
            .skip(1)
        {
            let mut cell = row.split(',');
            if cell.next() != Some("rpsL") {
                continue;
            }
            let Some(mutation) = cell.next() else {
                continue;
            };
            // `c.-233delG`, `c.-179_-177delCTG`, `c.-12A>G`: every `-<digits>` in the name.
            for part in mutation.split('-').skip(1) {
                let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(pos) = digits.parse::<isize>() {
                    deepest = deepest.min(-pos);
                }
            }
        }
        deepest
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_rpsl(read).swap_remove(0);
        let tagged = hit
            .rpsl_snp_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_rpsl(&hit.rpsl_snp_calls), tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        // Unlike the other catalogue genes the reference carries a downstream flank too, so the
        // product's 83 bases past the stop codon fit.
        assert!(
            RPSL_H37RV.len() > UPSTREAM_FLANK + CDS_LEN,
            "{}",
            RPSL_H37RV.len()
        );
        assert_eq!(&RPSL_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"ATG");
        assert_eq!(
            crate::pnca::translate_codon(
                &RPSL_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..UPSTREAM_FLANK + CDS_LEN]
            ),
            Some("*")
        );
        // Every graded codon row was placed: the parser skips any whose wild type disagrees with
        // the reference, which would silently cost a call. Counted from the catalogue rather
        // than hard-coded, so a re-pinned catalogue is measured, not guessed. The ungraded
        // `drug_resistance` rows tbdb adds from the literature carry no confidence and reach no
        // map, so they are left out of the count on both sides.
        assert_eq!(CATALOGUE.aa.len(), graded_codons_in_catalogue());
        // 375 bp of CDS and 233 of promoter, of which the catalogue grades 80 positions and 5
        // indels; a frame error would drop whole blocks of them.
        assert!(CATALOGUE.nt.len() >= 80, "{}", CATALOGUE.nt.len());
        assert_eq!(CATALOGUE.indels.len(), 5, "{:?}", CATALOGUE.indels);
        // The flank has to hold every promoter row the catalogue lists, or the row would fall
        // outside the reference and be skipped with only a warning. rpsL's reach deepest of
        // these genes, to c.-233.
        let deepest = CATALOGUE.nt.keys().next().copied().unwrap_or(1);
        assert!(
            deepest >= -isize::try_from(UPSTREAM_FLANK).unwrap(),
            "promoter row c.{deepest} lies outside the {UPSTREAM_FLANK} bp flank"
        );
        // …including the ones that reach no substitution map: the deepest rpsL row of all is the
        // indel `c.-233delG`, while the deepest substitution is only c.-223. The flank is chosen
        // for the deepest row of either kind, so that is what is checked.
        let deepest_row = deepest_promoter_row_in_catalogue();
        assert_eq!(deepest_row, -233, "the catalogue's deepest rpsL row moved");
        assert!(
            deepest_row >= -isize::try_from(UPSTREAM_FLANK).unwrap(),
            "row c.{deepest_row} lies outside the {UPSTREAM_FLANK} bp flank"
        );
        // The deepest coding row must lie inside the CDS; one past it would mean a wrong frame
        // or a reference cut short.
        let highest = CATALOGUE.nt.keys().next_back().copied().unwrap_or(0);
        assert!(
            (1..=isize::try_from(CDS_LEN).unwrap()).contains(&highest),
            "coding row c.{highest} outside the {CDS_LEN} bp CDS"
        );
    }

    /// rpsL is the first catalogue gene whose loss-of-function classes are listed *and* graded,
    /// but graded too weakly to make a read resistant. The classes must reach the map (so a
    /// frameshift is reported at all), and none may reach a resistance grade (so it is reported
    /// without a verdict).
    #[test]
    fn the_loss_of_function_classes_are_listed_but_not_at_a_resistance_grade() {
        for kind in [LofKind::Frameshift, LofKind::StopGained, LofKind::StartLost] {
            let (drugs, grade) = CATALOGUE
                .lof
                .get(&kind)
                .unwrap_or_else(|| panic!("{kind:?} not in the catalogue"));
            assert_eq!(drugs, &["streptomycin"], "{kind:?}");
            assert!(
                crate::tb_data::confidence_rank(grade) >= catalogue_cds::RESISTANT_RANK_BELOW,
                "{kind:?} is graded {grade}, which would make a frameshift resistant"
            );
        }
    }

    /// Every rpsL row the catalogue grades "Assoc w R" reaches the call maps. A row whose wild
    /// type disagrees with the reference is skipped with a warning, which would silently cost a
    /// resistant verdict; this is the frame check that matters.
    #[test]
    fn every_resistance_row_placed() {
        let mut rows = 0;
        for row in include_str!("../../tbprofiler/mutations.csv")
            .lines()
            .skip(1)
        {
            let mut cell = row.split(',');
            if cell.next() != Some("rpsL") {
                continue;
            }
            let Some(mutation) = cell.next() else {
                continue;
            };
            // Columns: Gene, Mutation, type, drug, original_mutation, confidence.
            if cell.nth(3) != Some("Assoc w R") {
                continue;
            }
            rows += 1;
            let (wild_type, rest) = mutation
                .strip_prefix("p.")
                .unwrap_or_else(|| panic!("{mutation} is not a codon row"))
                .split_at(3);
            let codon: usize = rest[..rest.len() - 3].parse().unwrap();
            let alt = &rest[rest.len() - 3..];
            let (listed_wild_type, alts) = &CATALOGUE.aa[&codon];
            assert_eq!(listed_wild_type, wild_type, "{mutation}");
            assert!(alts.contains_key(alt), "{mutation}");
            assert!(
                GRADED_CODONS.contains(&codon),
                "codon {codon} of {mutation}"
            );
        }
        // p.Lys43Arg, p.Lys88Arg and p.Lys88Met; p.Lys88Gln is interim. All for streptomycin,
        // the only drug the catalogue lists for this gene.
        assert_eq!(rows, 3, "rows graded \"Assoc w R\"");
    }

    /// The product covers the whole gene, both graded codons included.
    #[test]
    fn the_product_holds_the_whole_gene() {
        assert!(AMPLICON.0 < 1 && AMPLICON.1 >= isize::try_from(CDS_LEN).unwrap());
        for codon in GRADED_CODONS {
            let i = isize::try_from(codon_at(codon)).unwrap() - isize::try_from(at(1)).unwrap();
            // `i` is the 0-based offset of the codon from `c.1`, so its first base is `c.i + 1`.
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
    fn a_catalogued_resistance_codon_is_resistant() {
        // p.Lys43Arg ("Assoc w R"), the commonest streptomycin mutation: AAG -> AGG.
        let (verdict, calls) = call_read(&product_read(|r, start| {
            r[codon_at(43) - start + 1] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Lys43Arg");
        assert!(calls[0].1.contains("streptomycin"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);

        // p.Lys88Arg ("Assoc w R"): AAG -> AGG.
        let (verdict, calls) = call_read(&product_read(|r, start| {
            r[codon_at(88) - start + 1] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Lys88Arg");
    }

    #[test]
    fn a_resistance_codon_is_called_on_the_reverse_strand_too() {
        let forward = product_read(|r, start| {
            r[codon_at(43) - start + 1] = b'G';
        });
        let (verdict, calls) = call_read(&crate::reverse_complement(&forward));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Lys43Arg");
    }

    /// The catalogue grades rpsL's frameshift class "Uncertain significance", so a frameshift is
    /// reported but carries no verdict — the behaviour
    /// [`the_loss_of_function_classes_are_listed_but_not_at_a_resistance_grade`] pins at the
    /// catalogue, seen through a read.
    #[test]
    fn a_frameshift_is_reported_without_a_verdict() {
        let (verdict, calls) = call_read(&product_read(|r, start| {
            r.remove(codon_at(60) - start);
        }));
        assert_eq!(verdict, None);
        assert!(!calls.is_empty(), "the frameshift is reported");
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_rpsl(&product_read(|_, _| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        let gtdb: Vec<_> = hits
            .iter()
            .filter(|h| h.source == crate::RefSource::Gtdb)
            .collect();
        // Without this the assertion below would hold for an empty pool.
        assert!(!gtdb.is_empty(), "the GTDB amplicons are in the pool");
        for hit in gtdb {
            assert!(
                hit.rpsl_snp_calls.is_empty(),
                "{} carries calls",
                hit.description
            );
        }
    }
}
