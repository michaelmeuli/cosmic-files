//! ddn (Rv3547) delamanid and pretomanid resistance for the *M. tuberculosis* complex (primers
//! Rv3547_F/_R, research protocol NZM 1).
//!
//! Ddn is the deazaflavin-dependent nitroreductase that activates both nitroimidazoles, so what
//! confers resistance is above all the loss of the enzyme: of the WHO catalogue's graded rows for
//! this gene, the resistance-associated ones are almost all frameshifts and premature stops, and
//! the catalogue grades those classes "Assoc w R - Interim" for the whole gene
//! ([`catalogue_cds::LofKind`]). The Rv3547_F/_R product is much longer than the 456 bp gene,
//! `c.-196 .. c.650`, so one read covers every catalogue site.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. Like
//! every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! a ddn read names no species and its verdict is resistant or undetermined only: although the
//! read covers the gene, delamanid and pretomanid resistance also arises in the other genes of
//! the F420 pathway (*fbiA*, *fbiB*, *fbiC*, *fgd1*), so a wild-type ddn read is no evidence of a
//! susceptible strain. Its hits are a contamination check only ([`crate::batch::not_mtbc`]).

use super::catalogue_cds::{
    self, Catalogue, CdsGene, CdsSnpCall, CdsSusceptibilityCalls, GeneSpec,
};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_DDN, REF_DDN_H37RV, RefPool, SeqIdHit, parse_fasta_seq,
    ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_DDN_H37RV`] before `c.1`, the `A` of the `ATG` start codon (`upstream_flank`
/// of the ddn `[[genome]]` entry in `res/sequences/sequences.toml`). HGVS `c.-N` positions are
/// resolved against this flank, which holds every catalogue row (down to `c.-32`).
pub(super) const UPSTREAM_FLANK: usize = 200;

/// Length of the ddn coding sequence in bases, stop codon included (151 amino acids).
const CDS_LEN: usize = 456;

/// H37Rv ddn (promoter flank + CDS + downstream flank, uppercase): the sequence the catalogue's
/// wild type refers to. The downstream flank holds the amplicon's overhang past the stop codon;
/// the catalogue numbers nothing there, so it is not part of the called region.
pub(super) static DDN_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_DDN_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// ddn's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "ddn",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &DDN_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &DDN_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_DDN_H37RV`], which carries the calls) plus the GTDB amplicons of the
/// primer pair, for the contamination check.
static DDN_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_DDN_H37RV], &[], &[REF_AMPLICON_DDN], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of a ddn read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_ddn(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::Ddn, &DDN_REFS, query, |hit, calls| {
        hit.ddn_snp_calls = calls;
    })
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn ddn_susceptibility_calls(hit: &SeqIdHit, species_validated: bool) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::Ddn, hit, &hit.ddn_snp_calls, species_validated)
}

/// Returns `Some(false)` if the read carries a catalogued resistance mutation or a loss of
/// function, `None` otherwise: a wild-type ddn read gets no susceptible verdict.
pub fn is_susceptible_ddn(calls: &[CdsSnpCall]) -> Option<bool> {
    catalogue_cds::is_susceptible(calls)
}

/// The resistance statement for the ddn preview pane, in `lang`.
pub fn ddn_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        &calls.snp_calls,
        calls.sites_read,
        crate::fl_in!(lang, "call-ddn-no-sites"),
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

    /// The Rv3547_F/_R amplicon's stretch of the reference (`c.-196 .. c.650`), after `edit`.
    fn product_read(edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let start = UPSTREAM_FLANK - 196;
        let mut read = DDN_H37RV[start..UPSTREAM_FLANK + 650].to_vec();
        edit(&mut read);
        read
    }

    /// Index of `codon`'s first base within [`product_read`].
    fn codon_in_read(codon: usize) -> usize {
        codon_at(codon) - (UPSTREAM_FLANK - 196)
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_ddn(read).swap_remove(0);
        let tagged = hit
            .ddn_snp_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_ddn(&hit.ddn_snp_calls), tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        assert_eq!(&DDN_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"ATG");
        assert_eq!(
            crate::codon::translate_codon(&DDN_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..][..3]),
            Some("*")
        );
        // The downstream flank holds the amplicon's overhang past the stop codon.
        assert!(DDN_H37RV.len() > UPSTREAM_FLANK + 650);
        // Every catalogue row was placed: the parser skips any whose wild type disagrees.
        assert!(CATALOGUE.nt.len() > 15, "{}", CATALOGUE.nt.len());
        assert!(CATALOGUE.aa.len() > 25, "{}", CATALOGUE.aa.len());
        // A site graded "Assoc w R - Interim".
        assert_eq!(CATALOGUE.aa[&49].0, "Leu");
        assert!(CATALOGUE.aa[&49].1.contains_key("Pro"));
        // The catalogue grades loss of function for the whole gene, one grade weaker than for
        // the genes of the older drugs.
        assert_eq!(
            CATALOGUE.lof[&catalogue_cds::LofKind::StopGained].1,
            "Assoc w R - Interim"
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
        // p.Leu49Pro ("Assoc w R - Interim"): CTG -> CCG.
        let (verdict, calls) = call_read(&product_read(|r| {
            r[codon_in_read(49) + 1] = b'C';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Leu49Pro");
        // This row names delamanid alone; other ddn rows name both nitroimidazoles.
        assert!(calls[0].1.contains("delamanid"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);
    }

    #[test]
    fn an_unlisted_premature_stop_is_a_loss_of_function() {
        // The catalogue grades stop_gained for the whole gene, so a premature stop it doesn't
        // list by position is resistant all the same.
        let codon = 27;
        assert!(!CATALOGUE.aa.contains_key(&codon));
        let (verdict, calls) = call_read(&product_read(|r| {
            // TGG (Trp) -> TGA.
            r[codon_in_read(codon) + 2] = b'A';
        }));
        assert_eq!(verdict, Some(false));
        let stop = calls
            .iter()
            .find(|(site, _)| site == "p.Trp27*")
            .unwrap_or_else(|| panic!("{calls:?}"));
        assert!(stop.1.contains("delamanid"), "{}", stop.1);
        assert!(stop.1.contains("loss of function"), "{}", stop.1);
    }

    #[test]
    fn an_unlisted_frameshift_is_a_loss_of_function() {
        let (verdict, calls) = call_read(&product_read(|r| {
            r.remove(codon_in_read(27));
        }));
        assert_eq!(verdict, Some(false));
        assert!(
            calls.iter().any(|(_, tag)| tag.contains("loss of function")
                && tag.contains("frameshift")
                && tag.contains("delamanid")),
            "{calls:?}"
        );
    }

    #[test]
    fn an_unlisted_missense_change_is_reported_without_a_verdict() {
        // TGG (Trp) -> TGC (Cys): a single amino acid the catalogue doesn't list is reported
        // without a verdict.
        let (verdict, calls) = call_read(&product_read(|r| {
            r[codon_in_read(27) + 2] = b'C';
        }));
        assert_eq!(verdict, None);
        assert!(
            calls.iter().any(|(site, _)| site == "p.Trp27Cys"),
            "{calls:?}"
        );
    }

    #[test]
    fn a_read_covers_every_catalogue_site() {
        let hit = identify_sequence_ddn(&product_read(|_| {})).swap_remove(0);
        let calls = ddn_susceptibility_calls(&hit, true);
        let (read, listed) = calls.sites_read;
        assert_eq!(read, listed, "{read}/{listed}");
        // Even so, there is no susceptible verdict: the F420 pathway carries resistance too.
        assert_eq!(calls.is_susceptible, None);
        let statement = ddn_statement_in(&calls, Lang::english());
        assert!(statement.contains(&read.to_string()), "{statement}");
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_ddn(&product_read(|_| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        assert!(
            hits.iter()
                .filter(|h| h.source == crate::RefSource::Gtdb)
                .all(|h| h.ddn_snp_calls.is_empty())
        );
    }
}
