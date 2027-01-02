//! inhA isoniazid and ethionamide resistance for the *M. tuberculosis* complex (primers
//! inhAprom-for/-rev and inhA-for/-rev, protocol 32.43609).
//!
//! The laboratory sequences inhA with two primer pairs that don't overlap: the 451 bp
//! inhAprom-for/-rev product over the fabG1 promoter (`c.-877 .. c.-427`, where the common
//! `c.-777C>T`, alias fabG1 `c.-15C>T`, sits) and the 1044 bp inhA-for/-rev product over the
//! gene (`c.-84` past the stop codon, where `p.Ser94Ala` sits). The WHO catalogue numbers both
//! from inhA's start codon, so both are called in the one frame of [`REF_INHA_H37RV`]
//! (promoter flank + CDS + a downstream flank, see `res/sequences/sequences.toml`), and both
//! are the gene `inhA` in the reports.
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue
//! coding genes share. Like every *M. tuberculosis* complex resistance assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! an inhA read names no species, and its verdict is a statement about inhA alone
//! (`docs/adr/0004-a-verdict-is-about-the-gene.md`) — never about isoniazid, which also arises
//! through [`katg`](crate::katg) and other loci. In practice inhA can never answer susceptible:
//! one of the catalogue's six graded sites lies outside both products, so every read leaves a
//! graded site unresolved and the one rule withholds. Its hits are a contamination check only
//! ([`crate::batch::not_mtbc`]).

use super::catalogue_cds::{self, Catalogue, CdsGene, CdsSusceptibilityCalls, GeneSpec};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_INHA, REF_AMPLICON_INHA_PROM, REF_INHA_H37RV, RefPool,
    SeqIdHit, parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_INHA_H37RV`] before `c.1`, the `A` of the start codon (`upstream_flank` of
/// the inhA `[[genome]]` entry in `res/sequences/sequences.toml`). HGVS `c.-N` positions,
/// including the fabG1 promoter sites the catalogue lists as inhA `c.-770` and below, are
/// resolved against this flank.
pub(super) const UPSTREAM_FLANK: usize = 1000;

/// Length of the inhA coding sequence in bases, stop codon included (269 amino acids).
const CDS_LEN: usize = 810;

/// H37Rv inhA (promoter flank + CDS + downstream flank, uppercase): the sequence the
/// catalogue's wild type refers to.
pub(super) static INHA_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_INHA_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// inhA's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "inhA",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &INHA_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &INHA_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_INHA_H37RV`], which carries the calls) plus the GTDB amplicons of
/// both primer pairs, for the contamination check.
static INHA_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(
        &[REF_INHA_H37RV],
        &[],
        &[REF_AMPLICON_INHA_PROM, REF_AMPLICON_INHA],
        |seq| seq.len() >= MIN_CDS_AMPLICON_REF_LEN,
    )
});

/// Every hit of an inhA read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_inha(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::InhA, &INHA_REFS, query)
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn inha_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::InhA, hit, species_validated)
}

/// The resistance statement for the inhA preview pane, in `lang`.
pub fn inha_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        CdsGene::InhA,
        calls,
        crate::fl_in!(lang, "call-inha-no-sites"),
        lang,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue_cds::{CdsCallKind, CdsSnpCall};

    /// The reference read as a perfect query, after `edit`.
    fn edited(edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let mut read = INHA_H37RV.clone();
        edit(&mut read);
        read
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_inha(read).swap_remove(0);
        let tagged = hit
            .cds_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (inha_susceptibility_calls(&hit, true).is_susceptible, tagged)
    }

    /// 0-based reference index of `c.` position `c_pos`.
    fn at(c_pos: isize) -> usize {
        catalogue_cds::nt_pos_to_ref_idx(c_pos, UPSTREAM_FLANK).unwrap()
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        // The start codon follows the flank, and the CDS ends in a stop codon.
        assert_eq!(&INHA_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"ATG");
        assert_eq!(
            crate::codon::translate_codon(&INHA_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..][..3]),
            Some("*")
        );
        // Every catalogue row was placed: the parser skips any whose wild type disagrees, so a
        // frame error would empty these maps.
        assert!(CATALOGUE.nt.len() > 200, "{}", CATALOGUE.nt.len());
        assert!(CATALOGUE.aa.len() > 70, "{}", CATALOGUE.aa.len());
        // The promoter site the laboratory looks for, and the gene's own.
        assert!(CATALOGUE.nt.contains_key(&-777));
        assert_eq!(CATALOGUE.aa[&94].0, "Ser");
    }

    /// This read is the whole reference, so it resolves all six graded sites and is susceptible
    /// for the gene. No real inhA read is: one of the six lies outside both PCR products, which is
    /// why inhA is on the "cannot answer susceptible" side of
    /// `catalogue_cds::tests::one_product_holds_every_graded_site_of_seven_genes`.
    #[test]
    fn a_wild_type_read_of_the_whole_gene_is_susceptible() {
        let (verdict, calls) = call_read(&edited(|_| {}));
        assert_eq!(verdict, Some(true));
        assert_eq!(calls, vec![]);
    }

    #[test]
    fn promoter_c_minus_777_t_is_resistant() {
        // c.-777C>T, the fabG1 c.-15C>T of the laboratory's protocol: low-level isoniazid
        // resistance, and ethionamide.
        let (verdict, calls) = call_read(&edited(|r| r[at(-777)] = b'T'));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "c.-777C>T");
        assert!(calls[0].1.contains("isoniazid"), "{}", calls[0].1);
        assert!(calls[0].1.contains("ethionamide"), "{}", calls[0].1);
    }

    #[test]
    fn ser94ala_is_resistant() {
        // p.Ser94Ala: TCG -> GCG at codon 94.
        let (verdict, calls) = call_read(&edited(|r| {
            let i = catalogue_cds::codon_to_ref_idx(94, UPSTREAM_FLANK).unwrap();
            r[i] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls[0].0, "p.Ser94Ala");
        assert!(calls[0].1.contains("isoniazid"), "{}", calls[0].1);
    }

    #[test]
    fn a_mixed_basecall_at_a_resistance_site_counts() {
        // Y = C/T at c.-777: the resistant allele is there, so the read is resistant, and the
        // mixed-read warning says the verdict rests on it.
        let read = edited(|r| r[at(-777)] = b'Y');
        let hit = identify_sequence_inha(&read).swap_remove(0);
        let calls = inha_susceptibility_calls(&hit, true);
        assert_eq!(calls.is_susceptible, Some(false));
        assert!(calls.warning().is_some_and(|w| w.contains("c.-777")));
    }

    #[test]
    fn an_unlisted_change_is_untested_and_gives_no_verdict() {
        // A codon the catalogue doesn't list: reported, but no verdict either way.
        let (verdict, calls) = call_read(&edited(|r| {
            let i = catalogue_cds::codon_to_ref_idx(5, UPSTREAM_FLANK).unwrap();
            r[i + 1] = if r[i + 1] == b'C' { b'A' } else { b'C' };
        }));
        assert_eq!(verdict, None);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0].1.contains("untested"), "{}", calls[0].1);
    }

    #[test]
    fn a_read_of_the_promoter_amplicon_reads_only_its_own_sites() {
        // The 451 bp inhAprom product: it covers the promoter sites and none of the codons.
        let read = &INHA_H37RV[at(-877)..=at(-427)];
        let hit = identify_sequence_inha(read).swap_remove(0);
        let calls = inha_susceptibility_calls(&hit, true);
        assert!(hit.identity > 99.0, "{}", hit.identity);
        let (read_sites, listed) = calls.sites_read;
        assert!(
            read_sites > 0 && read_sites < listed,
            "{read_sites}/{listed}"
        );
        // Nothing is called wild type into a finding, and the statement says what was read.
        assert_eq!(calls.is_susceptible, None);
        let statement = inha_statement_in(&calls, Lang::english());
        assert!(statement.contains(&read_sites.to_string()), "{statement}");
    }

    #[test]
    fn a_frameshift_is_reported() {
        let (verdict, calls) = call_read(&edited(|r| {
            r.remove(catalogue_cds::codon_to_ref_idx(20, UPSTREAM_FLANK).unwrap());
        }));
        // Not a catalogued inhA indel, so no verdict, but it must not look wild type.
        assert_eq!(verdict, None);
        assert!(
            calls.iter().any(|(_, tag)| tag.contains("frameshift")),
            "{calls:?}"
        );
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_inha(&INHA_H37RV);
        let gtdb: Vec<&SeqIdHit> = hits
            .iter()
            .filter(|h| h.source == crate::RefSource::Gtdb)
            .collect();
        assert!(!gtdb.is_empty());
        assert!(gtdb.iter().all(|h| h.cds_calls.is_empty()));
        // The NCBI reference is first and carries them.
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
    }

    #[test]
    fn an_indel_call_survives_the_disk_cache() {
        // `resistance_alts` isn't serialised: the gene field must bring it back.
        let call = CdsSnpCall::new(
            CdsGene::InhA,
            at(-777),
            CdsCallKind::Nucleotide {
                wt_base: b'C',
                query_base: b'T',
            },
        );
        let json = serde_json::to_string(&call).unwrap();
        let back: CdsSnpCall = serde_json::from_str(&json).unwrap();
        assert_eq!(back.gene, CdsGene::InhA);
        assert_eq!(back.site_label(), "c.-777C>T");
        assert!(back.is_resistant());
    }
}
