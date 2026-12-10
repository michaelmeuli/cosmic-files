//! Where each gene's relevant sites land, on reads cut from a reference.

use super::super::ab1_filename::{Ab1Gene, RpoBRegion};
use super::super::erm41::identify_sequence_erm41;
use super::super::pnca::identify_sequence_pnca;
use super::super::rpob::identify_sequence_rpob;
use super::super::rrl::identify_sequence_rrl_ntm;
use super::super::rrl_mtb::identify_sequence_rrl_mtb;
use super::super::rrs_mtb::identify_sequence_rrs_mtb;
use super::super::{
    REF_ERM41_ABSCESSUS, REF_RPOB_H37RV, REF_RRL_H37RV, REF_RRS_H37RV, SeqIdHit, parse_fasta_seq,
    pnca, reverse_complement, rrl,
};
use super::model::{self, Model, Site, Status};

/// `reference[from..to]` with the bases at the 0-based `changes` replaced.
fn read(reference: &[u8], from: usize, to: usize, changes: &[(usize, u8)]) -> Vec<u8> {
    let mut seq = reference.to_ascii_uppercase();
    for &(index, base) in changes {
        assert_ne!(seq[index], base, "not a change at {index}");
        seq[index] = base;
    }
    seq[from..to].to_vec()
}

/// The model of a read in both orientations, which must agree.
fn model_of(gene: Ab1Gene, read: &[u8], identify: impl Fn(&[u8]) -> Vec<SeqIdHit>) -> Model {
    let forward = model::build(gene, "sample", &identify(read)).unwrap();
    let reverse = model::build(gene, "sample", &identify(&reverse_complement(read))).unwrap();
    assert_eq!(forward.sites, reverse.sites);
    assert_eq!(forward.covered, reverse.covered);
    forward
}

fn resistant(model: &Model) -> Vec<&Site> {
    model
        .sites
        .iter()
        .filter(|s| s.status == Status::Resistant)
        .collect()
}

#[test]
fn erm41_flags_position_28() {
    let reference = parse_fasta_seq(REF_ERM41_ABSCESSUS);
    let model = model_of(
        Ab1Gene::Erm41,
        &read(&reference, 0, 400, &[]),
        identify_sequence_erm41,
    );
    let site = model.sites.iter().find(|s| s.start == 27).unwrap();
    assert_eq!(site.status, Status::Resistant);
    assert_eq!(site.label, "T28");
    assert_eq!(model.sample_at(site), "T");
}

#[test]
fn pnca_flags_the_mutated_codon_only() {
    let reference = pnca::PNCA_H37RV.clone();
    // H57D: c.169C>G, behind the 50 bp promoter flank.
    let index = pnca::UPSTREAM_FLANK as usize + 168;
    let model = model_of(
        Ab1Gene::PncA,
        &read(&reference, 10, 500, &[(index, b'G')]),
        identify_sequence_pnca,
    );
    let sites = resistant(&model);
    assert_eq!(sites.len(), 1, "{:?}", model.sites);
    assert!((sites[0].start..sites[0].end).contains(&index));
    assert_eq!(model.sites.len(), 1);
}

#[test]
fn mtb_rpob_flags_s450l() {
    let reference = parse_fasta_seq(REF_RPOB_H37RV);
    // Codon 450, TCG -> TTG.
    let model = model_of(
        Ab1Gene::RpoB(RpoBRegion::MtbRrdr),
        &read(&reference, 1150, 1550, &[(1348, b'T')]),
        |q| identify_sequence_rpob(q, RpoBRegion::MtbRrdr),
    );
    let sites = resistant(&model);
    assert_eq!(sites.len(), 1, "{:?}", model.sites);
    assert_eq!((sites[0].start, sites[0].end), (1347, 1350));
    assert!(sites[0].label.contains("450"), "{}", sites[0].label);
    assert_eq!(model.sample_at(sites[0]), "TTG");
}

#[test]
fn mtb_rrs_flags_a1401g() {
    let reference = parse_fasta_seq(REF_RRS_H37RV);
    let model = model_of(
        Ab1Gene::RrsMtb,
        &read(&reference, 1150, 1530, &[(1400, b'G')]),
        identify_sequence_rrs_mtb,
    );
    let sites = resistant(&model);
    assert_eq!(sites.len(), 1, "{:?}", model.sites);
    assert_eq!(sites[0].start, 1400);
    assert_eq!(sites[0].label, "A1401G R");
}

#[test]
fn mtb_rrl_flags_g2814t() {
    let reference = parse_fasta_seq(REF_RRL_H37RV);
    let model = model_of(
        Ab1Gene::RrlMtb,
        &read(&reference, 2150, 2900, &[(2813, b'T')]),
        identify_sequence_rrl_mtb,
    );
    let sites = resistant(&model);
    assert_eq!(sites.len(), 1, "{:?}", model.sites);
    assert_eq!(sites[0].start, 2813);
    assert_eq!(sites[0].label, "G2814T R");
}

#[test]
fn ntm_rrl_flags_ecoli_2058() {
    // A full-length ntm-db entry, whose positions the catalogue counts on.
    let (_, _, _, reference) = rrl::RRL_REFS
        .iter()
        .find(|(_, acc, desc, _)| acc.contains(':') && desc.contains("abscessus"))
        .expect("ntm-db M. abscessus rrl");
    let wild_type = identify_sequence_rrl_ntm(reference);
    let index = model::build(Ab1Gene::Rrl, "sample", &wild_type)
        .unwrap()
        .sites
        .iter()
        .find(|s| s.label.starts_with("E.coli A2058"))
        .expect("a catalogue site at E. coli 2058")
        .start;
    let model = model_of(
        Ab1Gene::Rrl,
        &read(reference, index - 300, index + 300, &[(index, b'G')]),
        identify_sequence_rrl_ntm,
    );
    let sites = resistant(&model);
    assert_eq!(sites.len(), 1, "{:?}", model.sites);
    assert_eq!(sites[0].start, index);
    assert_eq!(sites[0].label, "E.coli A2058G R");
}
