//! ethA ethionamide resistance for the *M. tuberculosis* complex (primers ethAf1_mod/ethAr1_mod
//! and ethAf2_mod/ethAr2_mod, protocol 32.43607).
//!
//! ethA is the monooxygenase that activates ethionamide, so what confers resistance is above all
//! the loss of the enzyme: the WHO catalogue grades frameshifts, premature stops and a lost start
//! codon of this gene "Assoc w R" as a class ([`catalogue_cds::LofKind`]), and grades most of the
//! 1,055 individual rows it lists no higher than "Uncertain significance". The two products the
//! laboratory sequences tile the whole 1,470 bp gene: ethA-f1/-r1 spans `c.-73 .. c.766` and
//! ethA-f2/-r2 `c.690 .. c.1523`, overlapping by 77 bases. Both are the one gene `ethA`, with one
//! set of report columns and one pane; the alignment PDF picks whichever amplicon holds the read.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. Like
//! every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! an ethA read names no species and its verdict is resistant or undetermined only: ethionamide
//! resistance also arises in the fabG1 promoter and [`inha`](crate::inha) itself, which this
//! assay doesn't read, so a wild-type ethA read is no evidence of a susceptible strain. Its hits
//! are a contamination check only ([`crate::batch::not_mtbc`]).
//!
//! The catalogue's deepest upstream rows (down to `c.-2501`) are ungraded literature rows for
//! kilobase deletions; a deleted template yields no product at all, so no read can show them.

use super::catalogue_cds::{
    self, Catalogue, CdsGene, CdsSnpCall, CdsSusceptibilityCalls, GeneSpec,
};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_ETHA, REF_ETHA_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_ETHA_H37RV`] before `c.1`, the `A` of the `ATG` start codon (`upstream_flank`
/// of the ethA `[[genome]]` entry in `res/sequences/sequences.toml`). HGVS `c.-N` positions are
/// resolved against this flank, which holds every graded catalogue row (down to `c.-50`).
pub(super) const UPSTREAM_FLANK: usize = 200;

/// Length of the ethA coding sequence in bases, stop codon included (489 amino acids).
const CDS_LEN: usize = 1470;

/// H37Rv ethA (promoter flank + CDS + downstream flank, uppercase): the sequence the catalogue's
/// wild type refers to. The downstream flank holds the 53 bases the second amplicon reaches past
/// the stop codon; the catalogue numbers nothing there, so it is not part of the called region.
pub(super) static ETHA_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_ETHA_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// ethA's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "ethA",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &ETHA_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &ETHA_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_ETHA_H37RV`], which carries the calls) plus the GTDB amplicons of
/// both primer pairs, for the contamination check.
static ETHA_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_ETHA_H37RV], &[], &[REF_AMPLICON_ETHA], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of an ethA read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_etha(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::EthA, &ETHA_REFS, query, |hit, calls| {
        hit.etha_snp_calls = calls;
    })
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn etha_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::EthA, hit, &hit.etha_snp_calls, species_validated)
}

/// Returns `Some(false)` if the read carries a catalogued resistance mutation or a loss of
/// function, `None` otherwise: a wild-type ethA read gets no susceptible verdict.
pub fn is_susceptible_etha(calls: &[CdsSnpCall]) -> Option<bool> {
    catalogue_cds::is_susceptible(calls)
}

/// The resistance statement for the ethA preview pane, in `lang`.
pub fn etha_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        &calls.snp_calls,
        calls.sites_read,
        crate::fl_in!(lang, "call-etha-no-sites"),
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

    /// The f1/r1 amplicon's stretch of the reference (`c.-73 .. c.766`), after `edit`.
    fn product_read(edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let start = UPSTREAM_FLANK - 73;
        let mut read = ETHA_H37RV[start..UPSTREAM_FLANK + 766].to_vec();
        edit(&mut read);
        read
    }

    /// Index of `codon`'s first base within [`product_read`].
    fn codon_in_read(codon: usize) -> usize {
        codon_at(codon) - (UPSTREAM_FLANK - 73)
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_etha(read).swap_remove(0);
        let tagged = hit
            .etha_snp_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_etha(&hit.etha_snp_calls), tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        assert_eq!(&ETHA_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"ATG");
        assert_eq!(
            crate::codon::translate_codon(&ETHA_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..][..3]),
            Some("*")
        );
        // The downstream flank holds the second amplicon's overhang past the stop codon.
        assert!(ETHA_H37RV.len() > UPSTREAM_FLANK + CDS_LEN + 53);
        // Every catalogue row was placed: the parser skips any whose wild type disagrees.
        assert!(CATALOGUE.nt.len() > 100, "{}", CATALOGUE.nt.len());
        assert!(CATALOGUE.aa.len() > 300, "{}", CATALOGUE.aa.len());
        // A site graded "Assoc w R".
        assert_eq!(CATALOGUE.aa[&207].0, "Arg");
        assert!(CATALOGUE.aa[&207].1.contains_key("Gly"));
        // The catalogue grades loss of function for the whole gene.
        assert_eq!(
            CATALOGUE.lof[&catalogue_cds::LofKind::Frameshift].1,
            "Assoc w R"
        );
    }

    #[test]
    fn wild_type_product_read_gets_no_verdict() {
        let (verdict, calls) = call_read(&product_read(|_| {}));
        assert_eq!(verdict, None);
        assert_eq!(calls, vec![]);
    }

    #[test]
    fn a_catalogued_resistance_codon_is_resistant() {
        // p.Arg207Gly ("Assoc w R"): CGC -> GGC. A missense, not a loss of function, so the
        // verdict rests on the catalogue row for this one codon alone.
        let (verdict, calls) = call_read(&product_read(|r| {
            r[codon_in_read(207)] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Arg207Gly");
        assert!(calls[0].1.contains("ethionamide"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);
    }

    #[test]
    fn an_unlisted_premature_stop_is_a_loss_of_function() {
        // The catalogue grades stop_gained "Assoc w R" for the whole gene, so a premature stop
        // the catalogue doesn't list by position is resistant all the same.
        let codon = 153;
        assert!(!CATALOGUE.aa.contains_key(&codon));
        let (verdict, calls) = call_read(&product_read(|r| {
            let i = codon_in_read(codon);
            r[i] = b'T';
            r[i + 1] = b'A';
            r[i + 2] = b'A';
        }));
        assert_eq!(verdict, Some(false));
        let stop = calls
            .iter()
            .find(|(site, _)| site == "p.Gly153*")
            .unwrap_or_else(|| panic!("{calls:?}"));
        assert!(stop.1.contains("ethionamide"), "{}", stop.1);
        assert!(stop.1.contains("loss of function"), "{}", stop.1);
    }

    #[test]
    fn an_unlisted_frameshift_is_a_loss_of_function() {
        // One base deleted inside the coding sequence shifts the frame.
        let (verdict, calls) = call_read(&product_read(|r| {
            r.remove(codon_in_read(153));
        }));
        assert_eq!(verdict, Some(false));
        assert!(
            calls.iter().any(|(_, tag)| tag.contains("loss of function")
                && tag.contains("frameshift")
                && tag.contains("ethionamide")),
            "{calls:?}"
        );
    }

    #[test]
    fn an_unlisted_missense_change_is_reported_without_a_verdict() {
        // A single amino acid the catalogue doesn't list is reported without a verdict: unlike a
        // loss of function, the catalogue grades no class it belongs to.
        let codon = 153;
        let (verdict, calls) = call_read(&product_read(|r| {
            let i = codon_in_read(codon);
            r[i] = b'T';
            r[i + 1] = b'G';
            r[i + 2] = b'G';
        }));
        assert_eq!(verdict, None);
        assert!(
            calls.iter().any(|(site, _)| site == "p.Gly153Trp"),
            "{calls:?}"
        );
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_etha(&product_read(|_| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        assert!(
            hits.iter()
                .filter(|h| h.source == crate::RefSource::Gtdb)
                .all(|h| h.etha_snp_calls.is_empty())
        );
    }
}
