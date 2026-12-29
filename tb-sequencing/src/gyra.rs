//! gyrA fluoroquinolone resistance for the *M. tuberculosis* complex (primers gyrA 174-f1 and
//! gyrA 72-r2, protocol 32.43611).
//!
//! gyrA is the A subunit of DNA gyrase, the fluoroquinolones' target, and resistance comes almost
//! entirely from missense changes in the quinolone resistance-determining region (QRDR): of the
//! 1,607 gyrA rows the WHO catalogue carries, the 20 it grades "Assoc w R" or "Assoc w R - Interim"
//! are all missense at codons 88, 89, 90, 91 and 94, each listed for both levofloxacin and
//! moxifloxacin. The one product the laboratory sequences spans `c.-308 .. c.787`, so it reads
//! codons 1 to 262 whole, out of 838, and covers every graded codon with room to spare.
//!
//! The product reaches 308 bases upstream of the start codon, into *gyrB*, which is why the
//! reference carries a 400 bp flank: it has to hold the forward primer as well as every promoter
//! site the catalogue lists (down to `c.-34`, none of them graded).
//!
//! Calls are made by [`catalogue_cds`], which all the WHO-catalogue coding genes share. The
//! catalogue grades no loss-of-function class for gyrA (an essential gene), so a frameshift or a
//! premature stop is reported without a verdict. Like every *M. tuberculosis* complex resistance
//! assay
//! ([`Ab1Gene::is_mtbc_resistance_assay`](super::ab1_filename::Ab1Gene::is_mtbc_resistance_assay)),
//! a gyrA read names no species and its verdict is resistant or undetermined only: the product
//! reads less than a third of the gene, and fluoroquinolone resistance also arises in *gyrB*, so a
//! wild-type gyrA read is no evidence of a susceptible strain. Its hits are a contamination check
//! only ([`crate::batch::not_mtbc`]).
//!
//! The laboratory also sequences gyrA of other organisms far more often than this assay — see
//! [`ab1_filename`](super::ab1_filename) for why the file name rule demands one of the two
//! primers rather than the gene name alone.

use super::catalogue_cds::{
    self, Catalogue, CdsGene, CdsSnpCall, CdsSusceptibilityCalls, GeneSpec,
};
use super::{
    MIN_CDS_AMPLICON_REF_LEN, REF_AMPLICON_GYRA, REF_GYRA_H37RV, RefPool, SeqIdHit,
    parse_fasta_seq, ref_pool,
};
use crate::localize::Lang;
use std::sync::LazyLock;

/// Bases of [`REF_GYRA_H37RV`] before `c.1`. The gyrA 174-f1/72-r2 product starts at `c.-308`,
/// inside *gyrB*, so the flank has to reach past that; it also covers every promoter site the
/// catalogue lists (down to `c.-34`). Set by the gyrA `[[genome]]` entry in
/// `res/sequences/sequences.toml`.
pub(super) const UPSTREAM_FLANK: usize = 400;

/// Length of the gyrA coding sequence in bases, stop codon included (838 amino acids).
pub(super) const CDS_LEN: usize = 2517;

/// H37Rv gyrA (promoter flank + CDS, uppercase): the sequence the catalogue's wild type refers to.
pub(super) static GYRA_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_GYRA_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// gyrA's coordinate frame, catalogue and reference, for [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "gyrA",
    flank: UPSTREAM_FLANK,
    cds_len: CDS_LEN,
    reference: || &GYRA_H37RV,
    catalogue: || &CATALOGUE,
};

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &GYRA_H37RV,
        SPEC.flank,
    )
});

/// The NCBI reference ([`REF_GYRA_H37RV`], which carries the calls) plus the GTDB amplicons of
/// the protocol's primer pair, for the contamination check.
static GYRA_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_GYRA_H37RV], &[], &[REF_AMPLICON_GYRA], |seq| {
        seq.len() >= MIN_CDS_AMPLICON_REF_LEN
    })
});

/// Every hit of a gyrA read, best first ([`catalogue_cds::identify_sequence`]).
pub fn identify_sequence_gyra(query: &[u8]) -> Vec<SeqIdHit> {
    catalogue_cds::identify_sequence(CdsGene::GyrA, &GYRA_REFS, query, |hit, calls| {
        hit.gyra_snp_calls = calls;
    })
}

/// The calls, verdict and site coverage of one read, read from its best hit.
pub fn gyra_susceptibility_calls(
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    catalogue_cds::susceptibility_calls(CdsGene::GyrA, hit, &hit.gyra_snp_calls, species_validated)
}

/// Returns `Some(false)` if the read carries a catalogued resistance mutation, `None`
/// otherwise: a wild-type gyrA read gets no susceptible verdict.
pub fn is_susceptible_gyra(calls: &[CdsSnpCall]) -> Option<bool> {
    catalogue_cds::is_susceptible(calls)
}

/// The resistance statement for the gyrA preview pane, in `lang`.
pub fn gyra_statement_in(calls: &CdsSusceptibilityCalls, lang: Lang) -> String {
    catalogue_cds::statement_in(
        &calls.snp_calls,
        calls.sites_read,
        crate::fl_in!(lang, "call-gyra-no-sites"),
        lang,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The product the lab sequences (gyrA 174-f1 / gyrA 72-r2), in HGVS `c.` positions.
    const AMPLICON: (isize, isize) = (-308, 787);

    /// The codons the catalogue grades "Assoc w R" or "Assoc w R - Interim".
    const GRADED_CODONS: [usize; 5] = [88, 89, 90, 91, 94];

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
        let mut read = GYRA_H37RV[start..=at(AMPLICON.1)].to_vec();
        edit(&mut read, start);
        read
    }

    /// The verdict and the tagged calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let hit = identify_sequence_gyra(read).swap_remove(0);
        let tagged = hit
            .gyra_snp_calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_gyra(&hit.gyra_snp_calls), tagged)
    }

    #[test]
    fn the_reference_frame_matches_the_catalogue() {
        assert_eq!(GYRA_H37RV.len(), UPSTREAM_FLANK + CDS_LEN);
        assert_eq!(&GYRA_H37RV[UPSTREAM_FLANK..UPSTREAM_FLANK + 3], b"ATG");
        assert_eq!(
            crate::codon::translate_codon(&GYRA_H37RV[UPSTREAM_FLANK + CDS_LEN - 3..]),
            Some("*")
        );
        // Every catalogue row was placed: the parser skips any whose wild type disagrees.
        assert!(CATALOGUE.nt.len() > 300, "{}", CATALOGUE.nt.len());
        assert!(CATALOGUE.aa.len() > 300, "{}", CATALOGUE.aa.len());
        // The flank has to hold every promoter row the catalogue lists, or the row would fall
        // outside the reference and be skipped with only a warning.
        let deepest = CATALOGUE.nt.keys().next().copied().unwrap_or(1);
        assert!(
            deepest >= -isize::try_from(UPSTREAM_FLANK).unwrap(),
            "promoter row c.{deepest} lies outside the {UPSTREAM_FLANK} bp flank"
        );
        // The deepest coding row must lie inside the CDS; one past it would mean a wrong frame
        // or a reference cut short. The catalogue's last gyrA row is c.2511, six bases short of
        // the stop codon's end, so this is a bound, not an equality.
        let highest = CATALOGUE.nt.keys().next_back().copied().unwrap_or(0);
        assert!(
            (1..=isize::try_from(CDS_LEN).unwrap()).contains(&highest),
            "coding row c.{highest} outside the {CDS_LEN} bp CDS"
        );
        // No loss-of-function class: gyrA is essential, so the catalogue grades none.
        assert!(CATALOGUE.lof.is_empty(), "{:?}", CATALOGUE.lof);
    }

    /// Every gyrA row the catalogue grades "Assoc w R" reaches the call maps. A row whose wild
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
            if cell.next() != Some("gyrA") {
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
        // 9 mutations for each of levofloxacin and moxifloxacin; p.Gly88Ala is interim.
        assert_eq!(rows, 18, "rows graded \"Assoc w R\"");
    }

    #[test]
    fn the_product_holds_the_whole_qrdr() {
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
        // p.Asp94Gly ("Assoc w R"), the commonest fluoroquinolone mutation: GAC -> GGC.
        let (verdict, calls) = call_read(&product_read(|r, start| {
            r[codon_at(94) - start + 1] = b'G';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Asp94Gly");
        assert!(calls[0].1.contains("levofloxacin"), "{}", calls[0].1);
        assert!(calls[0].1.contains("moxifloxacin"), "{}", calls[0].1);
        assert!(calls[0].1.contains("Assoc w R"), "{}", calls[0].1);

        // p.Ala90Val ("Assoc w R"): GCG -> GTG.
        let (verdict, calls) = call_read(&product_read(|r, start| {
            r[codon_at(90) - start + 1] = b'T';
        }));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Ala90Val");
    }

    #[test]
    fn a_resistance_codon_is_called_on_the_reverse_strand_too() {
        let forward = product_read(|r, start| {
            r[codon_at(94) - start + 1] = b'G';
        });
        let (verdict, calls) = call_read(&crate::reverse_complement(&forward));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Asp94Gly");
    }

    #[test]
    fn an_unlisted_frameshift_gets_no_verdict() {
        // The catalogue grades no loss of function for gyrA, so a frameshift is a finding only.
        let (verdict, calls) = call_read(&product_read(|r, start| {
            r.remove(codon_at(150) - start);
        }));
        assert_eq!(verdict, None);
        assert!(!calls.is_empty(), "the frameshift is reported");
    }

    #[test]
    fn the_gtdb_amplicons_carry_no_calls() {
        let hits = identify_sequence_gyra(&product_read(|_, _| {}));
        assert_eq!(hits[0].source, crate::RefSource::Ncbi);
        let gtdb: Vec<_> = hits
            .iter()
            .filter(|h| h.source == crate::RefSource::Gtdb)
            .collect();
        // Without this the assertion below would hold for an empty pool.
        assert!(!gtdb.is_empty(), "the GTDB amplicons are in the pool");
        assert!(gtdb.iter().all(|h| h.gyra_snp_calls.is_empty()));
    }
}
