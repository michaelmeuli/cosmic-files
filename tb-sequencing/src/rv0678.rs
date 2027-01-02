//! Rv0678 (mmpR5) bedaquiline and clofazimine resistance for the *M. tuberculosis* complex
//! (primers Rv0678-F4/-R1, protocol 32.43620).
//!
//! Rv0678 is the transcriptional repressor of the *mmpS5-mmpL5* efflux pump; loss of function
//! anywhere in its 165 codons raises the bedaquiline and clofazimine MICs, which is why the
//! catalogue lists 461 sites spread over the whole gene and why the laboratory sequences the
//! whole product: Rv0678-F4/-R1 spans `c.-64 .. c.496`, the 498 bp CDS but for its last two
//! bases. The protocol names three more primers (Rv0678-F1, -F2, -R2) without writing their
//! pairing; their amplicons are in the pool too.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. Like
//! every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! an Rv0678 read names no species, and its verdict is a statement about Rv0678 alone
//! (`docs/adr/0004-a-verdict-is-about-the-gene.md`): the product holds every graded site, so a
//! wild-type read is susceptible for the gene, and for nothing else — bedaquiline resistance also
//! arises through [`atpe`](crate::atpe), *pepQ* and *mmpL5*, which this assay does not read. Its
//! hits are a contamination check only ([`crate::batch::not_mtbc`]).
//!
//! The catalogue carries the gene's WHO rows under `Rv0678` (461 rows) and nine literature rows
//! under `mmpR5`; the latter are graded "Uncertain significance" or not at all, so they would
//! add no resistance call and only the `Rv0678` rows are read.

use super::catalogue_cds::{self, Catalogue, CdsGene, CdsSusceptibilityCalls, GeneSpec};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_RV0678, REF_RV0678_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_RV0678_H37RV`] before `c.1`, the `G` of the `GTG` start codon
/// (`upstream_flank` of the Rv0678 `[[genome]]` entry in `res/sequences/sequences.toml`). HGVS
/// `c.-N` positions are resolved against this flank.
pub(super) const UPSTREAM_FLANK: usize = 200;

/// Length of the Rv0678 coding sequence in bases, stop codon included (165 amino acids).
const CDS_LEN: usize = 498;

/// H37Rv Rv0678 (promoter flank + CDS, uppercase): the sequence the catalogue's wild type refers
/// to.
pub(super) static RV0678_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_RV0678_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// Rv0678's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "Rv0678",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &RV0678_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &RV0678_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_RV0678_H37RV`], which carries the calls) plus the GTDB amplicons of
/// the three primer pairs, for the contamination check.
static RV0678_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_RV0678_H37RV], &[], &[REF_AMPLICON_RV0678], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of an Rv0678 read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_rv0678(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::Rv0678, &RV0678_REFS, query)
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn rv0678_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::Rv0678, hit, species_validated)
}

/// The resistance statement for the Rv0678 preview pane, in `lang`.
pub fn rv0678_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        CdsGene::Rv0678,
        calls,
        crate::fl_in!(lang, "call-rv0678-no-sites"),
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

    /// The F4/R1 amplicon's stretch of the reference (`c.-64 .. c.496`), after `edit`.
    fn product_read(edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let start = UPSTREAM_FLANK - 64;
        let mut read = RV0678_H37RV[start..UPSTREAM_FLANK + 496].to_vec();
        edit(&mut read);
        read
    }

    /// Index of `codon`'s first base within [`product_read`].
    fn codon_in_read(codon: usize) -> usize {
        codon_at(codon) - (UPSTREAM_FLANK - 64)
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_rv0678(read).swap_remove(0);
        let tagged = hit
            .cds_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (
            rv0678_susceptibility_calls(&hit, true).is_susceptible,
            tagged,
        )
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        // Rv0678 starts with GTG, and the CDS ends in a stop codon.
        assert_eq!(&RV0678_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"GTG");
        assert_eq!(
            crate::codon::translate_codon(&RV0678_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..][..3]),
            Some("*")
        );
        assert_eq!(RV0678_H37RV.len(), UPSTREAM_FLANK + CDS_LEN);
        // Every catalogue row was placed: the parser skips any whose wild type disagrees. The
        // catalogue lists no promoter site of this gene, so `nt` holds coding positions only.
        assert!(CATALOGUE.nt.len() > 20, "{}", CATALOGUE.nt.len());
        assert!(CATALOGUE.nt.keys().all(|&pos| pos > 0));
        assert!(CATALOGUE.aa.len() > 100, "{}", CATALOGUE.aa.len());
        // A site graded "Assoc w R".
        assert_eq!(CATALOGUE.aa[&117].0, "Leu");
        assert!(CATALOGUE.aa[&117].1.contains_key("Arg"));
    }

    #[test]
    fn a_wild_type_product_read_is_susceptible_for_the_gene() {
        let (verdict, calls) = call_read(&product_read(|_| {}));
        assert_eq!(verdict, Some(true));
        assert_eq!(calls, vec![]);
    }

    #[test]
    fn a_catalogued_resistance_codon_is_resistant() {
        // p.Leu117Arg ("Assoc w R - Interim"): CTG -> CGG.
        let (verdict, calls) = call_read(&product_read(|r| {
            r[codon_in_read(117) + 1] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Leu117Arg");
        assert!(calls[0].1.contains("bedaquiline"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);
    }

    #[test]
    fn a_read_covers_nearly_every_catalogue_site() {
        let hit = identify_sequence_rv0678(&product_read(|_| {})).swap_remove(0);
        let calls = rv0678_susceptibility_calls(&hit, true);
        let (read, listed) = calls.sites_read;
        // The amplicon spans all but the last two bases of the gene.
        assert!(read > listed * 9 / 10, "{read}/{listed}");
        // Every graded site among them, so the gene is susceptible — which says nothing about
        // bedaquiline, other loci carrying resistance to it. The statement names the gene.
        assert_eq!(calls.is_susceptible, Some(true));
        let statement = rv0678_statement_in(&calls, Lang::english());
        assert!(statement.contains("Rv0678"), "{statement}");
        assert!(statement.contains("wild type"), "{statement}");
    }

    #[test]
    fn an_unlisted_stop_is_a_loss_of_function() {
        // The catalogue doesn't list this codon, but it grades the loss-of-function class for
        // the whole gene ("Assoc w R"), so a premature stop is resistant.
        let (verdict, calls) = call_read(&product_read(|r| {
            let i = codon_in_read(20);
            r[i] = b'T';
            r[i + 1] = b'A';
            r[i + 2] = b'A';
        }));
        assert_eq!(verdict, Some(false), "{calls:?}");
        assert!(
            calls.iter().any(|(site, tag)| site.ends_with('*')
                && tag.contains("loss of function")
                && tag.contains("bedaquiline")),
            "{calls:?}"
        );
    }

    /// Replaces codon 1 of the product read with `codon`.
    fn start_codon_read(codon: &[u8; 3]) -> Vec<u8> {
        product_read(|r| {
            let i = codon_in_read(1);
            r[i..i + 3].copy_from_slice(codon);
        })
    }

    #[test]
    fn an_atg_start_is_no_loss_of_function() {
        // H37Rv Rv0678 starts with GTG, so an ATG read differs from the reference — but ATG is
        // a start codon, so the protein still starts, nothing is graded, and the codon counts as
        // wild type for the verdict (ADR-0001), which the rest of the read then earns.
        let (verdict, calls) = call_read(&start_codon_read(b"ATG"));
        assert_eq!(verdict, Some(true), "{calls:?}");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Val1Met");
        assert!(
            calls[0].1.contains("alternative start codon ATG"),
            "{}",
            calls[0].1
        );
        assert!(!calls[0].1.contains("loss of function"), "{}", calls[0].1);
    }

    #[test]
    fn a_synonymous_codon_1_change_still_loses_the_start() {
        // GTG -> GTA keeps Val, so the amino acid says wild type, but GTA starts nothing.
        let (verdict, calls) = call_read(&start_codon_read(b"GTA"));
        assert_eq!(verdict, Some(false), "{calls:?}");
        assert!(
            calls.iter().any(|(site, tag)| site == "p.Val1Val"
                && tag.contains("start codon lost")
                && tag.contains("bedaquiline")),
            "{calls:?}"
        );
    }

    #[test]
    fn a_non_start_codon_1_is_a_loss_of_function() {
        let (verdict, calls) = call_read(&start_codon_read(b"ATA"));
        assert_eq!(verdict, Some(false), "{calls:?}");
        assert!(
            calls
                .iter()
                .any(|(site, tag)| site == "p.Val1Ile" && tag.contains("start codon lost")),
            "{calls:?}"
        );
    }

    #[test]
    fn a_mixed_codon_1_counts_a_surviving_start_codon() {
        // R = A/G, so the codon reads ATG or GTG: both start a protein, so the codon is wild type
        // for the verdict and the read keeps its susceptible one.
        let (verdict, calls) = call_read(&start_codon_read(b"RTG"));
        assert_eq!(verdict, Some(true), "{calls:?}");
        assert!(
            calls
                .iter()
                .all(|(_, tag)| !tag.contains("start codon lost")),
            "{calls:?}"
        );
        // M = A/C, so ATA or CTA: neither does.
        let (verdict, calls) = call_read(&start_codon_read(b"MTA"));
        assert_eq!(verdict, Some(false), "{calls:?}");
        assert!(
            calls
                .iter()
                .any(|(_, tag)| tag.contains("start codon lost")),
            "{calls:?}"
        );
    }

    #[test]
    fn the_catalogue_reads_p_met1_as_the_start_lost_class() {
        // `p.Met1?` is HGVS for a lost start codon. Rv0678 starts with GTG, so the row could
        // never match as a codon entry; its grade joins the class instead.
        let (drugs, confidence) = &CATALOGUE.lof[&catalogue_cds::LofKind::StartLost];
        assert!(drugs.iter().any(|d| d == "bedaquiline"), "{drugs:?}");
        assert!(confidence.contains("Assoc w R"), "{confidence}");
        // The stop-loss extension rows keep out of every map.
        assert!(CATALOGUE.indels.keys().all(|k| !k.contains("ext*")));
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_rv0678(&product_read(|_| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        assert!(
            hits.iter()
                .filter(|h| h.source == crate::RefSource::Gtdb)
                .all(|h| h.cds_calls.is_empty())
        );
    }
}
