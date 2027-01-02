//! atpE bedaquiline resistance for the *M. tuberculosis* complex (primers atpE Forward/Reverse,
//! protocol 32.43618).
//!
//! atpE is subunit c of the ATP synthase, bedaquiline's target: the gene is small (81 codons)
//! and the laboratory sequences it whole, `c.3 .. c.246`. The catalogue lists only 21 rows for
//! it, among them the target-site changes `p.Asp28Ala/Gly/Val` and `p.Ala63Pro`, graded
//! "Assoc w R - Interim"; resistance in this gene is rare, while most bedaquiline resistance
//! arises through [`rv0678`](crate::rv0678).
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. Like
//! every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! an atpE read names no species, and its verdict is a statement about atpE alone: a wild-type
//! read says every graded atpE site was read as wild type and says nothing about Rv0678, *pepQ*
//! or *mmpL5* (`docs/adr/0004-a-verdict-is-about-the-gene.md`). The 244 bp product does hold all
//! four graded sites, so such a read is susceptible for the gene. Its hits are a contamination
//! check only ([`crate::batch::not_mtbc`]).

use super::catalogue_cds::{self, Catalogue, CdsGene, CdsSusceptibilityCalls, GeneSpec};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_ATPE, REF_ATPE_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_ATPE_H37RV`] before `c.1`, the `A` of the `ATG` start codon (`upstream_flank`
/// of the atpE `[[genome]]` entry in `res/sequences/sequences.toml`). HGVS `c.-N` positions are
/// resolved against this flank; the catalogue's promoter rows reach `c.-43`.
pub(super) const UPSTREAM_FLANK: usize = 200;

/// Length of the atpE coding sequence in bases, stop codon included (81 amino acids).
const CDS_LEN: usize = 246;

/// H37Rv atpE (promoter flank + CDS, uppercase): the sequence the catalogue's wild type refers
/// to.
pub(super) static ATPE_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_ATPE_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// atpE's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "atpE",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &ATPE_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &ATPE_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_ATPE_H37RV`], which carries the calls) plus the GTDB amplicons of
/// the Forward/Reverse primers, for the contamination check.
static ATPE_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_ATPE_H37RV], &[], &[REF_AMPLICON_ATPE], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of an atpE read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_atpe(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::AtpE, &ATPE_REFS, query)
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn atpe_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::AtpE, hit, species_validated)
}

/// The resistance statement for the atpE preview pane, in `lang`.
pub fn atpe_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        CdsGene::AtpE,
        calls,
        crate::fl_in!(lang, "call-atpe-no-sites"),
        lang,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0-based reference index of the first base of `codon`.
    fn codon_at(codon: usize) -> usize {
        catalogue_cds::codon_to_ref_idx(codon, UPSTREAM_FLANK).unwrap()
    }

    /// The Forward/Reverse amplicon's stretch of the reference (`c.3 .. c.246`), after `edit`.
    fn product_read(edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let start = UPSTREAM_FLANK + 2;
        let mut read = ATPE_H37RV[start..UPSTREAM_FLANK + CDS_LEN].to_vec();
        edit(&mut read);
        read
    }

    /// Index of `codon`'s first base within [`product_read`].
    fn codon_in_read(codon: usize) -> usize {
        codon_at(codon) - (UPSTREAM_FLANK + 2)
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_atpe(read).swap_remove(0);
        let tagged = hit
            .cds_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (atpe_susceptibility_calls(&hit, true).is_susceptible, tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        // atpE starts with ATG, and the CDS ends in a stop codon.
        assert_eq!(&ATPE_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"ATG");
        assert_eq!(
            crate::codon::translate_codon(&ATPE_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..][..3]),
            Some("*")
        );
        assert_eq!(ATPE_H37RV.len(), UPSTREAM_FLANK + CDS_LEN);
        // Every catalogue row was placed: the parser skips any whose wild type disagrees.
        assert_eq!(CATALOGUE.nt.len(), 6, "{:?}", CATALOGUE.nt.keys());
        assert!(CATALOGUE.aa.len() >= 10, "{}", CATALOGUE.aa.len());
        // The target-site codon of bedaquiline.
        assert_eq!(CATALOGUE.aa[&28].0, "Asp");
        assert!(CATALOGUE.aa[&28].1.contains_key("Gly"));
        // The promoter rows sit in the flank.
        assert!(CATALOGUE.nt.keys().any(|&pos| pos == -43));
    }

    #[test]
    fn a_wild_type_product_read_is_susceptible_for_the_gene() {
        let (verdict, calls) = call_read(&product_read(|_| {}));
        assert_eq!(verdict, Some(true));
        assert_eq!(calls, vec![]);
    }

    #[test]
    fn asp28gly_is_resistant() {
        // GAC -> GGC at codon 28, the bedaquiline binding site.
        let (verdict, calls) = call_read(&product_read(|r| {
            r[codon_in_read(28) + 1] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Asp28Gly");
        assert!(calls[0].1.contains("bedaquiline"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);
    }

    #[test]
    fn an_unlisted_change_is_reported_without_a_verdict() {
        // p.Ala40Val: GCC -> GTC, a missense change the catalogue doesn't list.
        let (verdict, calls) = call_read(&product_read(|r| {
            r[codon_in_read(40) + 1] = b'T';
        }));
        assert_eq!(verdict, None);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Ala40Val");
    }

    /// The product misses the promoter site `c.-43`, so it reads fewer sites than the catalogue
    /// lists — and is susceptible all the same, the verdict resting on the **graded** sites,
    /// which the product does hold. Its statement says so, naming the gene and the drug the
    /// grades are for rather than predicting anything about bedaquiline.
    #[test]
    fn a_read_covers_the_coding_sites_but_not_the_promoter() {
        let hit = identify_sequence_atpe(&product_read(|_| {})).swap_remove(0);
        let calls = atpe_susceptibility_calls(&hit, true);
        let (read, listed) = calls.sites_read;
        assert!(read > 0 && read < listed, "{read}/{listed}");
        assert_eq!(calls.is_susceptible, Some(true));
        let statement = atpe_statement_in(&calls, Lang::english());
        assert!(statement.contains("atpE"), "{statement}");
        assert!(statement.contains("bedaquiline"), "{statement}");
        assert!(statement.contains("wild type"), "{statement}");
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_atpe(&product_read(|_| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        assert!(
            hits.iter()
                .filter(|h| h.source == crate::RefSource::Gtdb)
                .all(|h| h.cds_calls.is_empty())
        );
    }
}
