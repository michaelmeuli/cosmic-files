//! Where each gene's relevant sites land, on reads cut from a reference.

use super::super::ab1_filename::{Ab1Gene, RpoBRegion, primer_from_filename};
use super::super::erm41::{self, identify_sequence_erm41};
use super::super::pnca::identify_sequence_pnca;
use super::super::rpob::identify_sequence_rpob;
use super::super::rrl::identify_sequence_rrl_ntm;
use super::super::rrl_mtb::identify_sequence_rrl_mtb;
use super::super::rrs_mtb::identify_sequence_rrs_mtb;
use super::super::{
    REF_ERM41_ABSCESSUS, REF_ERM41_BOLLETII, REF_RPOB_H37RV, REF_RRL_H37RV, REF_RRS_H37RV,
    SeqIdHit, parse_fasta_seq, pnca, reverse_complement, rrl,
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
    let forward = model::build(gene, "sample", &identify(read), None, None).unwrap();
    let reverse = model::build(
        gene,
        "sample",
        &identify(&reverse_complement(read)),
        None,
        None,
    )
    .unwrap();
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
    let offset = erm41::ERM41_AMPLICON_ABSCESSUS.1;
    let site = model.sites.iter().find(|s| s.start == offset + 27).unwrap();
    assert_eq!(site.status, Status::Resistant);
    assert_eq!(site.label, "T28");
    assert_eq!(model.sample_at(site), "T");
    assert_eq!(model.numbering.number(offset + 27), 28);
}

#[test]
fn erm41_amplicon_reference_holds_the_gene_and_both_primers() {
    let (amplicon, offset) = &*erm41::ERM41_AMPLICON_ABSCESSUS;
    assert_eq!((*offset, amplicon.len()), (87, 673));
    assert!(amplicon.starts_with(b"GACCGGGGCCTTCTTCGTGAT"), "erm41f2");
    assert!(
        amplicon.ends_with(&reverse_complement(b"GACTTCCCCGCACCGATTCC")),
        "erm41r2"
    );
}

#[test]
fn erm41_f2_read_shows_its_primer_and_reads_past_the_gene() {
    let (amplicon, offset) = erm41::ERM41_AMPLICON_ABSCESSUS.clone();
    let primer = primer_from_filename("2026500735 erm_erm41f2.ab1").expect("known primer");
    let seq = read(&amplicon, 40, 650, &[]);
    let model = model::build(
        Ab1Gene::Erm41,
        "sample",
        &identify_sequence_erm41(&seq),
        Some(&seq),
        Some(&primer),
    )
    .unwrap();
    assert_eq!(model.primer_note, None);
    let site = model.primer.as_ref().expect("erm41f2 binds the amplicon");
    assert_eq!((site.start, site.end, site.reverse), (0, 21, false));
    assert_eq!(site.mismatches, 0);
    assert!(site.in_alignment);
    // The read runs beyond the gene on both sides.
    assert_eq!(model.covered, (40, 650));
    assert_eq!(model.numbering.number(offset), 1);
    assert_eq!(model.numbering.number(offset - 1), -1);
    assert_eq!(model.compare_row, 0);
    let (verdict, status) = model.verdict();
    assert_eq!(status, Status::WildType, "{verdict}");
}

/// A *bolletii* read with flanks is judged against the *bolletii* row, which is the gene
/// alone: the flanks the reference adds don't count against it.
#[test]
fn erm41_bolletii_read_with_flanks_is_compared_with_bolletii() {
    let (amplicon, offset) = erm41::ERM41_AMPLICON_ABSCESSUS.clone();
    let gene_len = parse_fasta_seq(REF_ERM41_ABSCESSUS).len();
    let mut seq = amplicon[40..offset].to_vec();
    seq.extend(parse_fasta_seq(REF_ERM41_BOLLETII).to_ascii_uppercase());
    seq.extend(&amplicon[offset + gene_len..650]);
    let model = model::build(
        Ab1Gene::Erm41,
        "sample",
        &identify_sequence_erm41(&seq),
        Some(&seq),
        None,
    )
    .unwrap();
    assert!(
        model.labels[model.compare_row].contains("bolletii"),
        "{:?}",
        model.labels
    );
    assert_eq!(model.covered, (40, 650));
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
    // The PDF's reference is the pncA-Ber amplicon, in which the gene sits further in.
    let in_amplicon = pnca::PNCA_AMPLICON_H37RV.1 + index;
    assert!((sites[0].start..sites[0].end).contains(&in_amplicon));
    assert_eq!(model.sample_at(sites[0]), "GAC");
    assert_eq!(model.sites.len(), 1);

    let texts: Vec<&str> = model.differences.iter().map(|d| d.text.as_str()).collect();
    assert_eq!(texts, ["c.169C>G"]);
    let (verdict, status) = model.verdict();
    assert_eq!(status, Status::Resistant);
    assert!(
        verdict.contains("differs") && verdict.contains("c.169C>G"),
        "{verdict}"
    );
    assert_eq!(region(&model, "pncA").status, Status::Resistant);
    assert_eq!(
        model.regions.len(),
        1,
        "no promoter feature: {:?}",
        model.regions
    );
    let codon_57 = model
        .catalogue
        .iter()
        .find(|s| s.label == "p.His57")
        .expect("codon 57 is catalogued");
    assert_eq!(codon_57.status, Status::Resistant);
    assert_eq!(codon_57.read, "Asp");
}

fn region<'a>(model: &'a Model, name: &str) -> &'a model::RegionSummary {
    model
        .regions
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("no region {name}: {:?}", model.regions))
}

#[test]
fn pnca_wild_type_read_lists_every_resistance_graded_site() {
    let reference = pnca::PNCA_H37RV.clone();
    let model = model_of(
        Ab1Gene::PncA,
        &read(&reference, 0, reference.len(), &[]),
        identify_sequence_pnca,
    );
    assert!(model.sites.is_empty(), "{:?}", model.sites);
    assert!(model.differences.is_empty(), "{:?}", model.differences);
    assert!(model.unread.is_empty());
    let (verdict, status) = model.verdict();
    assert_eq!(status, Status::WildType);
    assert!(
        verdict.ends_with("identical to M. tuberculosis H37Rv: wild type."),
        "{verdict}"
    );
    let r = region(&model, "pncA");
    assert_eq!(r.status, Status::WildType);
    assert_eq!(r.read, Some((r.start, r.end)));
    // ~110 sites with an "Assoc w R (- Interim)" allele, every one read as wild type; sites
    // graded only uncertain (c.-10T>C) or not associated are left out.
    assert!(model.catalogue.len() > 100, "{}", model.catalogue.len());
    let labels: Vec<&str> = model.catalogue.iter().map(|s| s.label.as_str()).collect();
    assert!(labels.contains(&"p.His57"), "{labels:?}");
    assert!(!labels.contains(&"c.-10T"), "{labels:?}");
    assert!(!labels.contains(&"c.103C"), "{labels:?}");
    assert!(
        model.catalogue.iter().all(|s| s.status == Status::WildType),
        "{:?}",
        model
            .catalogue
            .iter()
            .filter(|s| s.status != Status::WildType)
            .collect::<Vec<_>>()
    );
}

#[test]
fn pnca_promoter_deletion_is_a_difference() {
    let reference = pnca::PNCA_H37RV.clone();
    // A whole read with one promoter base deleted: the G of c.-17, between C and A, so the gap
    // has one place only.
    let index = pnca::UPSTREAM_FLANK as usize - 17;
    assert_eq!(&reference[index - 1..=index + 1], b"CGA");
    let mut seq = reference.clone();
    seq.remove(index);
    let model = model_of(Ab1Gene::PncA, &seq, identify_sequence_pnca);
    assert_eq!(model.differences.len(), 1, "{:?}", model.differences);
    assert_eq!(model.differences[0].kind, model::DifferenceKind::Indel);
    assert_eq!(model.differences[0].text, "c.-17delG");
    assert_eq!(region(&model, "pncA").status, Status::WildType);
}

#[test]
fn pnca_amplicon_reference_holds_the_gene_and_both_primers() {
    let (amplicon, offset) = &*pnca::PNCA_AMPLICON_H37RV;
    assert_eq!(*offset, 178);
    assert!(amplicon.starts_with(b"CGCTGACCTGGGTGGAG"), "pncA-Ber-fw");
    assert!(
        amplicon.ends_with(&reverse_complement(b"GCCGCCAACAGTTCATCC")),
        "pncA-Ber-rv"
    );
}

#[test]
fn pnca_ber_read_shows_its_primer_and_reads_past_the_gene() {
    let (amplicon, offset) = pnca::PNCA_AMPLICON_H37RV.clone();
    let primer = primer_from_filename("2026340343 pncA_pncA-Ber-fw.ab1").expect("known primer");
    let seq = read(&amplicon, 40, 800, &[]);
    let model = model::build(
        Ab1Gene::PncA,
        "sample",
        &identify_sequence_pnca(&seq),
        Some(&seq),
        Some(&primer),
    )
    .unwrap();
    assert_eq!(model.primer_note, None);
    let site = model
        .primer
        .as_ref()
        .expect("the primer binds the amplicon");
    assert_eq!((site.start, site.end, site.reverse), (0, 17, false));
    assert_eq!(site.mismatches, 0);
    assert!(site.in_alignment);
    // The read runs beyond the old c.-50..c.561 reference on both sides.
    assert_eq!(model.covered, (40, 800));
    assert_eq!(model.numbering.number(0), -228);
    assert_eq!(model.numbering.number(offset + 49), -1);
    assert_eq!(model.numbering.number(offset + 50), 1);
    assert_eq!(model.numbering.name(39), "c.-189");
    assert!(model.differences.is_empty(), "{:?}", model.differences);
    let (verdict, status) = model.verdict();
    assert_eq!(status, Status::WildType);
    assert_eq!(
        verdict,
        "Called region read (-50 to 561, 611 bp) identical to M. tuberculosis H37Rv: wild type."
    );
    assert_eq!(
        model.outside_note().as_deref(),
        Some(
            "Outside the called region (read -188 to -51 and 562 to 572, not judged): \
             identical to M. tuberculosis H37Rv."
        )
    );
}

#[test]
fn pnca_differences_outside_the_called_region_are_listed_apart() {
    let (amplicon, offset) = pnca::PNCA_AMPLICON_H37RV.clone();
    // c.-168 (upstream of the 50 bp the calls cover) and c.567 (after the stop codon).
    let (before, after) = (60, offset + pnca::PNCA_H37RV.len() + 5);
    let change = |b: u8| if b == b'A' { b'C' } else { b'A' };
    let seq = read(
        &amplicon,
        40,
        800,
        &[
            (before, change(amplicon[before])),
            (after, change(amplicon[after])),
        ],
    );
    let model = model::build(
        Ab1Gene::PncA,
        "sample",
        &identify_sequence_pnca(&seq),
        Some(&seq),
        None,
    )
    .unwrap();
    assert_eq!(model.differences.len(), 2, "{:?}", model.differences);
    let (verdict, status) = model.verdict();
    assert_eq!(status, Status::WildType, "{verdict}");
    assert!(verdict.ends_with(": wild type."), "{verdict}");
    let note = model.outside_note().unwrap();
    assert!(
        note.contains("differs from M. tuberculosis H37Rv at 2 positions: c.-168")
            && note.contains(", c.567"),
        "{note}"
    );
    assert_eq!(region(&model, "pncA").status, Status::WildType);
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
    let texts: Vec<&str> = model.differences.iter().map(|d| d.text.as_str()).collect();
    assert_eq!(texts, ["1349C>T"]);
    assert!(model.catalogue.is_empty());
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
    let index = model::build(Ab1Gene::Rrl, "sample", &wild_type, None, None)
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

#[test]
fn locate_primer_on_either_strand_with_mismatches_and_iupac() {
    let reference = parse_fasta_seq(REF_RPOB_H37RV).to_ascii_uppercase();
    let near = (1170, 1500);
    // TR1 as written, then TR2b, which binds the other strand.
    assert_eq!(
        model::locate_primer(&reference, b"TACGGTCGGCGAGCTGATCC", near),
        Some((1118, 1138, false, 0))
    );
    assert_eq!(
        model::locate_primer(&reference, b"TACGGCGTTTCGATGAACC", near),
        Some((1510, 1529, true, 0))
    );
    // One mismatch, and an IUPAC code (S = C/G) that covers the reference base.
    assert_eq!(
        model::locate_primer(&reference, b"TACGGTCGGCGAGCTGATCA", near),
        Some((1118, 1138, false, 1))
    );
    assert_eq!(
        model::locate_primer(&reference, b"TACGGTCGGSGAGCTGATCC", near),
        Some((1118, 1138, false, 0))
    );
    // Five mismatches in 20 bases are too many.
    assert_eq!(
        model::locate_primer(&reference, b"GGGTTTCGGCGAGCTGATCC", near),
        None
    );
}

fn primer(file_name: &str) -> super::super::ab1_filename::Primer {
    super::super::ab1_filename::primer_from_filename(file_name).unwrap()
}

/// The primer widens the alignment to its site; nothing about the read itself changes.
#[test]
fn primer_site_widens_the_alignment_only() {
    let reference = parse_fasta_seq(REF_RPOB_H37RV);
    let gene = Ab1Gene::RpoB(RpoBRegion::MtbRrdr);
    let hits = identify_sequence_rpob(
        &read(&reference, 1170, 1500, &[(1348, b'T')]),
        RpoBRegion::MtbRrdr,
    );
    let plain = model::build(gene, "sample", &hits, None, None).unwrap();
    assert!(plain.primer.is_none() && plain.primer_note.is_none());

    for (file, start, end, reverse) in [
        ("2026000001 rpoB_TR1.ab1", 1118, 1138, false),
        ("2026000001 rpoB_TR2b.ab1", 1510, 1529, true),
    ] {
        let model = model::build(gene, "sample", &hits, None, Some(&primer(file))).unwrap();
        let site = model.primer.as_ref().expect(file);
        assert_eq!(
            (
                site.start,
                site.end,
                site.reverse,
                site.mismatches,
                site.in_alignment
            ),
            (start, end, reverse, 0, true),
            "{file}"
        );
        let columns: Vec<usize> = model.matrix.ref_pos.iter().flatten().copied().collect();
        assert!(
            columns.contains(&start) && columns.contains(&(end - 1)),
            "{file}"
        );
        assert_eq!(model.covered, plain.covered);
        assert_eq!(model.sites, plain.sites);
        assert_eq!(model.differences, plain.differences);
        assert_eq!(model.regions, plain.regions);
        assert_eq!(model.compare_row, plain.compare_row);
        // The read's own columns are the unwidened matrix.
        let read_columns = model.read_columns();
        assert_eq!(&model.row(1)[read_columns.clone()], plain.row(1), "{file}");
        assert_eq!(&model.row(0)[read_columns], plain.row(0), "{file}");
    }

    // A primer of another gene, and one without a sequence, get a note instead.
    let other = model::build(
        gene,
        "sample",
        &hits,
        None,
        Some(&primer("1 hsp65_TB-11.ab1")),
    )
    .unwrap();
    assert!(other.primer.is_none());
    assert!(
        other
            .primer_note
            .as_deref()
            .unwrap()
            .starts_with("does not bind"),
        "{:?}",
        other.primer_note
    );
    let unknown = model::build(
        gene,
        "sample",
        &hits,
        None,
        Some(&primer("1 rpoB_xyz-primer.ab1")),
    )
    .unwrap();
    assert_eq!(
        unknown.primer_note.as_deref(),
        Some("no sequence in primers.tsv")
    );
}
