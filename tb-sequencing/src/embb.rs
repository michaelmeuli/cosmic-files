//! embB ethambutol resistance for the *M. tuberculosis* complex (primers embB-1f_mod2/embB-1r
//! and embB-2f/embB-2r, protocol 32.43603).
//!
//! embB is the arabinosyltransferase ethambutol binds, so resistance comes from missense changes
//! at a few codons: the WHO catalogue grades 13 of them "Assoc w R", at codons 306, 319, 328, 354,
//! 406 and 497. The two products the laboratory sequences cover them: embB-1f_mod2/-1r spans
//! `c.477 .. c.1154` and embB-2f/-2r `c.1074 .. c.1596`, overlapping by 81 bases; together they
//! read codons 160 to 532 whole, out of 1,098 (each product's own ends fall inside a codon). Both are the one gene `embB`, with one set of report columns and one
//! pane; the alignment PDF picks whichever amplicon holds the read. Both lie inside the 3,297 bp
//! gene, and the catalogue lists no promoter site, so the reference is the CDS alone.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. The
//! catalogue grades no loss-of-function class for embB (an essential gene), so a frameshift or a
//! premature stop is reported without a verdict. Like every *M. tuberculosis* complex resistance
//! assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! an embB read names no species and its verdict is resistant or undetermined only: the products
//! read only part of the gene, and ethambutol resistance also arises in *embA*, *embC* and
//! *ubiA*, so a wild-type embB read is no evidence of a susceptible strain. Its hits are a
//! contamination check only ([`crate::batch::not_mtbc`]).

use super::catalogue_cds::{
    self, Catalogue, CdsGene, CdsSnpCall, CdsSusceptibilityCalls, GeneSpec,
};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_EMBB, REF_EMBB_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_EMBB_H37RV`] before `c.1`: none, since the catalogue lists no promoter site
/// and both amplicons lie inside the gene (the embB `[[genome]]` entry in
/// `res/sequences/sequences.toml` fetches the CDS alone).
pub(super) const UPSTREAM_FLANK: usize = 0;

/// Length of the embB coding sequence in bases, stop codon included (1,098 amino acids).
pub(super) const CDS_LEN: usize = 3297;

/// H37Rv embB (CDS, uppercase): the sequence the catalogue's wild type refers to.
pub(super) static EMBB_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_EMBB_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// embB's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "embB",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &EMBB_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &EMBB_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_EMBB_H37RV`], which carries the calls) plus the GTDB amplicons of
/// both primer pairs, for the contamination check.
static EMBB_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_EMBB_H37RV], &[], &[REF_AMPLICON_EMBB], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of an embB read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_embb(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::EmbB, &EMBB_REFS, query, |hit, calls| {
        hit.embb_snp_calls = calls;
    })
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn embb_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::EmbB, hit, &hit.embb_snp_calls, species_validated)
}

/// Returns `Some(false)` if the read carries a catalogued resistance mutation, `None`
/// otherwise: a wild-type embB read gets no susceptible verdict.
pub fn is_susceptible_embb(calls: &[CdsSnpCall]) -> Option<bool> {
    catalogue_cds::is_susceptible(calls)
}

/// The resistance statement for the embB preview pane, in `lang`.
pub fn embb_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        &calls.snp_calls,
        calls.sites_read,
        crate::fl_in!(lang, "call-embb-no-sites"),
        lang,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two amplicons the lab sequences, in HGVS `c.` positions.
    const AMPLICON_1: (usize, usize) = (477, 1154);
    const AMPLICON_2: (usize, usize) = (1074, 1596);

    /// 0-based reference index of the first base of `codon`.
    fn codon_at(codon: usize) -> usize {
        catalogue_cds::codon_to_ref_idx(codon, UPSTREAM_FLANK).unwrap()
    }

    /// The stretch of the reference an amplicon spans, after `edit`, which is given the read and
    /// the 0-based index of its first base in the reference.
    fn product_read(amplicon: (usize, usize), edit: impl Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
        let start = UPSTREAM_FLANK + amplicon.0 - 1;
        let mut read = EMBB_H37RV[start..UPSTREAM_FLANK + amplicon.1].to_vec();
        edit(&mut read, start);
        read
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_embb(read).swap_remove(0);
        let tagged = hit
            .embb_snp_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_embb(&hit.embb_snp_calls), tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        assert_eq!(EMBB_H37RV.len(), UPSTREAM_FLANK + CDS_LEN);
        assert_eq!(&EMBB_H37RV[..3], b"ATG");
        assert_eq!(
            crate::codon::translate_codon(&EMBB_H37RV[CDS_LEN - 3..]),
            Some("*")
        );
        // Every catalogue row was placed: the parser skips any whose wild type disagrees.
        assert!(CATALOGUE.nt.len() > 300, "{}", CATALOGUE.nt.len());
        assert!(CATALOGUE.aa.len() > 300, "{}", CATALOGUE.aa.len());
        // The reference is the CDS alone, so a promoter row would fall outside it and be
        // skipped: the catalogue lists none, and the deepest coding row is the last base of the
        // gene. A catalogue update that adds a promoter site needs an upstream flank here.
        assert!(
            CATALOGUE.nt.keys().all(|&pos| pos >= 1),
            "promoter rows need an upstream flank: {:?}",
            CATALOGUE.nt.keys().filter(|&&p| p < 1).collect::<Vec<_>>()
        );
        assert_eq!(
            CATALOGUE.nt.keys().next_back().copied(),
            isize::try_from(CDS_LEN).ok()
        );
        // No loss-of-function class: embB is essential, so the catalogue grades none.
        assert!(CATALOGUE.lof.is_empty(), "{:?}", CATALOGUE.lof);
    }

    /// Every embB row the catalogue grades "Assoc w R" reaches the call maps. A row whose wild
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
            if cell.next() != Some("embB") {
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
        }
        assert_eq!(rows, 13, "rows graded \"Assoc w R\"");
    }

    #[test]
    fn the_amplicons_hold_the_graded_codons() {
        for (amplicon, codons) in [
            (AMPLICON_1, &[306, 319, 328, 354][..]),
            (AMPLICON_2, &[406, 497]),
        ] {
            for &codon in codons {
                let i = codon_at(codon);
                assert!(
                    i + 1 >= amplicon.0 && i + 3 <= amplicon.1,
                    "codon {codon} in {amplicon:?}"
                );
            }
        }
    }

    #[test]
    fn wild_type_product_reads_get_no_verdict() {
        for amplicon in [AMPLICON_1, AMPLICON_2] {
            let (verdict, calls) = call_read(&product_read(amplicon, |_, _| {}));
            assert_eq!(verdict, None, "{amplicon:?}");
            assert_eq!(calls, vec![], "{amplicon:?}");
        }
    }

    #[test]
    fn a_catalogued_resistance_codon_is_resistant() {
        // p.Met306Val ("Assoc w R"): ATG -> GTG, on the first amplicon.
        let (verdict, calls) = call_read(&product_read(AMPLICON_1, |r, start| {
            r[codon_at(306) - start] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Met306Val");
        assert!(calls[0].1.contains("ethambutol"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);

        // p.Gln497Arg ("Assoc w R"): CAG -> CGG, on the second amplicon.
        let (verdict, calls) = call_read(&product_read(AMPLICON_2, |r, start| {
            r[codon_at(497) - start + 1] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Gln497Arg");
    }

    #[test]
    fn an_unlisted_frameshift_gets_no_verdict() {
        // The catalogue grades no loss of function for embB, so a frameshift is a finding only.
        let (verdict, calls) = call_read(&product_read(AMPLICON_1, |r, start| {
            r.remove(codon_at(200) - start);
        }));
        assert_eq!(verdict, None);
        assert!(!calls.is_empty(), "the frameshift is reported");
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_embb(&product_read(AMPLICON_1, |_, _| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        let gtdb: Vec<_> = hits
            .iter()
            .filter(|h| h.source == crate::RefSource::Gtdb)
            .collect();
        // Without this the assertion below would hold for an empty pool.
        assert!(!gtdb.is_empty(), "the GTDB amplicons are in the pool");
        assert!(gtdb.iter().all(|h| h.embb_snp_calls.is_empty()));
    }
}
