//! katG isoniazid resistance for the *M. tuberculosis* complex (primers katG_core_for/_rev,
//! protocol 32.43610).
//!
//! The laboratory sequences the katG core region: a 697 bp product over `c.872 .. c.1568`,
//! codons 291–523, which holds `p.Ser315Thr`, the single most common isoniazid-resistance
//! mutation. The catalogue's other katG sites are spread over the whole 740-codon gene, so a
//! read reaches roughly a third of them; the reference ([`REF_KATG_H37RV`], promoter flank +
//! CDS) is the whole gene all the same, since that is the frame the catalogue is numbered in.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue
//! coding genes share. Like every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! a katG read names no species and its verdict is resistant or undetermined only: a wild-type
//! core read says nothing about the rest of the gene, about [`inha`](crate::inha), or about the
//! other loci isoniazid resistance arises through. Its hits are a contamination check only
//! ([`crate::batch::not_mtbc`]).

use super::catalogue_cds::{
    self, Catalogue, CdsGene, CdsSnpCall, CdsSusceptibilityCalls, GeneSpec,
};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_KATG, REF_KATG_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_KATG_H37RV`] before `c.1`, the `G` of the `GTG` start codon (`upstream_flank`
/// of the katG `[[genome]]` entry in `res/sequences/sequences.toml`). HGVS `c.-N` positions are
/// resolved against this flank.
pub(super) const UPSTREAM_FLANK: usize = 600;

/// Length of the katG coding sequence in bases, stop codon included (740 amino acids).
const CDS_LEN: usize = 2223;

/// H37Rv katG (promoter flank + CDS, uppercase): the sequence the catalogue's wild type refers
/// to.
pub(super) static KATG_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_KATG_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// katG's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "katG",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &KATG_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &KATG_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_KATG_H37RV`], which carries the calls) plus the GTDB amplicons of
/// the core primers, for the contamination check.
static KATG_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_KATG_H37RV], &[], &[REF_AMPLICON_KATG], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of a katG read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_katg(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::KatG, &KATG_REFS, query, |hit, calls| {
        hit.katg_snp_calls = calls;
    })
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn katg_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::KatG, hit, &hit.katg_snp_calls, species_validated)
}

/// Returns `Some(false)` if the read carries a catalogued resistance mutation, `None`
/// otherwise: a wild-type katG read gets no susceptible verdict.
pub fn is_susceptible_katg(calls: &[CdsSnpCall]) -> Option<bool> {
    catalogue_cds::is_susceptible(calls)
}

/// The resistance statement for the katG preview pane, in `lang`.
pub fn katg_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        &calls.snp_calls,
        calls.sites_read,
        crate::fl_in!(lang, "call-katg-no-sites"),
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

    /// The core amplicon's stretch of the reference (codons 291–523), after `edit`.
    fn core_read(edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let mut read = KATG_H37RV[codon_at(291)..codon_at(524)].to_vec();
        edit(&mut read);
        read
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_katg(read).swap_remove(0);
        let tagged = hit
            .katg_snp_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_katg(&hit.katg_snp_calls), tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        // katG starts with GTG, and the CDS ends in a stop codon.
        assert_eq!(&KATG_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"GTG");
        assert_eq!(
            crate::codon::translate_codon(&KATG_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..][..3]),
            Some("*")
        );
        assert_eq!(KATG_H37RV.len(), UPSTREAM_FLANK + CDS_LEN);
        // Every catalogue row was placed: the parser skips any whose wild type disagrees.
        assert!(CATALOGUE.nt.len() > 400, "{}", CATALOGUE.nt.len());
        assert!(CATALOGUE.aa.len() > 500, "{}", CATALOGUE.aa.len());
        // The site the assay exists for.
        assert_eq!(CATALOGUE.aa[&315].0, "Ser");
        assert!(CATALOGUE.aa[&315].1.contains_key("Thr"));
    }

    #[test]
    fn wild_type_core_read_gets_no_verdict() {
        let (verdict, calls) = call_read(&core_read(|_| {}));
        assert_eq!(verdict, None);
        assert_eq!(calls, vec![]);
    }

    #[test]
    fn ser315thr_is_resistant() {
        // AGC -> ACC at codon 315.
        let (verdict, calls) = call_read(&core_read(|r| {
            let i = codon_at(315) - codon_at(291);
            r[i + 1] = b'C';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Ser315Thr");
        assert!(calls[0].1.contains("isoniazid"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);
    }

    #[test]
    fn a_core_read_covers_part_of_the_catalogue_only() {
        let hit = identify_sequence_katg(&core_read(|_| {})).swap_remove(0);
        let calls = katg_susceptibility_calls(&hit, true);
        let (read, listed) = calls.sites_read;
        assert!(read > 100 && read < listed / 2, "{read}/{listed}");
        // The statement names what was read and gives no susceptible verdict.
        assert_eq!(calls.is_susceptible, None);
        let statement = katg_statement_in(&calls, Lang::english());
        assert!(statement.contains(&read.to_string()), "{statement}");
        assert!(
            !statement
                .to_lowercase()
                .contains("susceptible verdict: yes")
        );
    }

    #[test]
    fn a_catalogued_premature_stop_is_resistant() {
        // p.Gln352* ("Assoc w R - Interim"): CAG -> TAG, a loss of function the catalogue lists.
        let (verdict, calls) = call_read(&core_read(|r| {
            r[codon_at(352) - codon_at(291)] = b'T';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Gln352*");
        assert!(calls[0].1.contains("isoniazid"), "{}", calls[0].1);
    }

    #[test]
    fn an_unlisted_premature_stop_is_a_loss_of_function() {
        // p.Gly316Ser's codon with a stop the catalogue doesn't grade by position. It does
        // grade the class for the whole gene ("Assoc w R"), so the read is resistant.
        let (verdict, calls) = call_read(&core_read(|r| {
            let i = codon_at(316) - codon_at(291);
            r[i] = b'T';
            r[i + 1] = b'A';
            r[i + 2] = b'A';
        }));
        assert_eq!(verdict, Some(false), "{calls:?}");
        assert!(
            calls.iter().any(|(site, tag)| site.ends_with('*')
                && tag.contains("loss of function")
                && tag.contains("isoniazid")),
            "{calls:?}"
        );
    }

    #[test]
    fn a_read_outside_the_gene_gets_no_calls() {
        // The promoter flank alone: no catalogued site of the core, no verdict.
        let hit = identify_sequence_katg(&KATG_H37RV[..400]).swap_remove(0);
        let calls = katg_susceptibility_calls(&hit, true);
        assert_eq!(calls.is_susceptible, None);
        assert!(calls.snp_calls.is_empty(), "{:?}", calls.snp_calls);
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_katg(&core_read(|_| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        assert!(
            hits.iter()
                .filter(|h| h.source == crate::RefSource::Gtdb)
                .all(|h| h.katg_snp_calls.is_empty())
        );
    }

    #[test]
    fn a_nocardia_read_is_not_the_complex() {
        // katG_core.fasta holds Nocardia amplicons: such a read must reach the contamination
        // check rather than being called against the H37Rv catalogue.
        let nocardia = super::super::parse_multi_fasta(REF_AMPLICON_KATG)
            .into_iter()
            .find(|(_, desc, _)| desc.starts_with("Nocardia"))
            .map(|(_, _, seq)| seq)
            .expect("katG_core.fasta has Nocardia entries");
        let hits = identify_sequence_katg(&nocardia);
        assert!(
            crate::batch::not_mtbc(Some(crate::Ab1Gene::KatG), &hits).is_some(),
            "{:?}",
            hits.iter()
                .map(|h| (h.description.clone(), h.identity))
                .take(3)
                .collect::<Vec<_>>()
        );
    }
}
