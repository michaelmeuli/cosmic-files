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
    let primer = primer_from_filename("2026900099 erm_erm41f2.ab1").expect("known primer");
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
    let primer = primer_from_filename("2026900088 pncA_pncA-Ber-fw.ab1").expect("known primer");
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
    let reference = &rrl::RRL_REFS
        .iter()
        .find(|e| e.origin == crate::RefOrigin::NtmDb && e.description.contains("abscessus"))
        .expect("ntm-db M. abscessus rrl")
        .sequence;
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
    // Without a named primer the window still spans the amplicon, both primers included.
    let amplicon = plain.amplicon.as_ref().expect("TR1/TR2b amplicon");
    assert_eq!(amplicon.name, "rpoB_TR1_TR2b");
    assert_eq!(amplicon.span(), (1118, 1529));
    let columns: Vec<usize> = plain.matrix.ref_pos.iter().flatten().copied().collect();
    assert!(columns.contains(&1118) && columns.contains(&1528));

    for (file, start, end, reverse) in [
        ("2026900076 rpoB_TR1.ab1", 1118, 1138, false),
        ("2026900076 rpoB_TR2b.ab1", 1510, 1529, true),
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
        // The read's own columns are the same with and without the primer.
        let (read_columns, plain_columns) = (model.read_columns(), plain.read_columns());
        assert_eq!(
            &model.row(1)[read_columns.clone()],
            &plain.row(1)[plain_columns.clone()],
            "{file}"
        );
        assert_eq!(
            &model.row(0)[read_columns],
            &plain.row(0)[plain_columns],
            "{file}"
        );
        // The sequencing primer is one of the amplicon's, so it is drawn once.
        assert_eq!(model.primer_sites().len(), 2, "{file}");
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

/// H37Rv's record (`GCF_000195955.2`) of the bundle amplicon `name`, uppercase.
fn h37rv_amplicon(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../res/sequences/references/{name}.fasta",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    super::super::parse_multi_fasta(&text)
        .into_iter()
        .find(|(acc, _, _)| acc == "GCF_000195955.2")
        .map(|(_, _, seq)| seq.to_ascii_uppercase())
        .unwrap_or_else(|| panic!("{name}: no H37Rv record"))
}

/// Every gene's amplicons are in the bundle's primer-pair table, and every record of the
/// gene's reference amplicons names one of them.
#[test]
fn amplicon_names_cover_the_reference_amplicons() {
    use super::super::{
        REF_AMPLICON_ATPE, REF_AMPLICON_DDN, REF_AMPLICON_EMBB, REF_AMPLICON_ETHA,
        REF_AMPLICON_GYRA, REF_AMPLICON_HSP65, REF_AMPLICON_INHA, REF_AMPLICON_INHA_PROM,
        REF_AMPLICON_KATG, REF_AMPLICON_PNCA, REF_AMPLICON_RPOB, REF_AMPLICON_RPOB_5PRIME,
        REF_AMPLICON_RPOB_RRDR, REF_AMPLICON_RPOB_XPERT, REF_AMPLICON_RPSL, REF_AMPLICON_RRL,
        REF_AMPLICON_RRL_MTB, REF_AMPLICON_RRS, REF_AMPLICON_RRS_MTB, REF_AMPLICON_RRS3END,
        REF_AMPLICON_RV0678, REF_AMPLICON_TLYA,
    };
    for gene in Ab1Gene::ALL {
        for name in model::amplicon_names(gene) {
            assert!(
                super::super::ab1_filename::amplicon_primers(name).is_some(),
                "{name} not in tables/amplicons.tsv"
            );
        }
    }
    for (gene, fasta) in [
        (Ab1Gene::Hsp65, REF_AMPLICON_HSP65),
        (Ab1Gene::RpoB(RpoBRegion::Ntm), REF_AMPLICON_RPOB),
        (Ab1Gene::RpoB(RpoBRegion::MtbRrdr), REF_AMPLICON_RPOB_RRDR),
        (
            Ab1Gene::RpoB(RpoBRegion::Mtb5Prime),
            REF_AMPLICON_RPOB_5PRIME,
        ),
        (Ab1Gene::RpoB(RpoBRegion::MtbXpert), REF_AMPLICON_RPOB_XPERT),
        (Ab1Gene::Rrs16S, REF_AMPLICON_RRS),
        (Ab1Gene::Rrs3End, REF_AMPLICON_RRS3END),
        (Ab1Gene::RrsMtb, REF_AMPLICON_RRS_MTB),
        (Ab1Gene::Rrl, REF_AMPLICON_RRL),
        (Ab1Gene::RrlMtb, REF_AMPLICON_RRL_MTB),
        (Ab1Gene::PncA, REF_AMPLICON_PNCA),
        (Ab1Gene::InhA, REF_AMPLICON_INHA),
        (Ab1Gene::InhA, REF_AMPLICON_INHA_PROM),
        (Ab1Gene::KatG, REF_AMPLICON_KATG),
        (Ab1Gene::Rv0678, REF_AMPLICON_RV0678),
        (Ab1Gene::AtpE, REF_AMPLICON_ATPE),
        (Ab1Gene::EthA, REF_AMPLICON_ETHA),
        (Ab1Gene::Ddn, REF_AMPLICON_DDN),
        (Ab1Gene::EmbB, REF_AMPLICON_EMBB),
        (Ab1Gene::GyrA, REF_AMPLICON_GYRA),
        (Ab1Gene::RpsL, REF_AMPLICON_RPSL),
        (Ab1Gene::TlyA, REF_AMPLICON_TLYA),
    ] {
        for header in fasta.lines().filter(|l| l.starts_with('>')) {
            let amplicon = header.split('|').nth(1).unwrap();
            assert!(
                model::amplicon_names(gene).contains(&amplicon),
                "{gene:?}: {amplicon} missing from amplicon_names"
            );
        }
    }
}

/// On every gene's coordinate reference, a read inside one of its H37Rv amplicons gets that
/// amplicon, both primers at its ends, when sequenced with a primer only that amplicon has.
#[test]
fn locate_amplicon_finds_both_primers_on_each_reference() {
    let hsp65 = parse_fasta_seq(include_str!(
        "../../../res/sequences/hsp65/hsp65_h37rv.fasta"
    ));
    let rpob = parse_fasta_seq(REF_RPOB_H37RV);
    let rrs = parse_fasta_seq(REF_RRS_H37RV);
    let rrl = parse_fasta_seq(REF_RRL_H37RV);
    let cases: Vec<(Ab1Gene, Vec<u8>)> = vec![
        (Ab1Gene::Hsp65, hsp65),
        (Ab1Gene::RpoB(RpoBRegion::Ntm), rpob.clone()),
        (Ab1Gene::RpoB(RpoBRegion::MtbRrdr), rpob.clone()),
        (Ab1Gene::RpoB(RpoBRegion::Mtb5Prime), rpob.clone()),
        (Ab1Gene::RpoB(RpoBRegion::MtbXpert), rpob),
        (Ab1Gene::Rrs16S, rrs.clone()),
        (Ab1Gene::Rrs3End, rrs.clone()),
        (Ab1Gene::RrsMtb, rrs),
        (Ab1Gene::Rrl, rrl.clone()),
        (Ab1Gene::RrlMtb, rrl),
        (Ab1Gene::InhA, parse_fasta_seq(super::super::REF_INHA_H37RV)),
        (Ab1Gene::KatG, parse_fasta_seq(super::super::REF_KATG_H37RV)),
        (
            Ab1Gene::Rv0678,
            parse_fasta_seq(super::super::REF_RV0678_H37RV),
        ),
        (Ab1Gene::AtpE, parse_fasta_seq(super::super::REF_ATPE_H37RV)),
        (Ab1Gene::EthA, parse_fasta_seq(super::super::REF_ETHA_H37RV)),
        (Ab1Gene::Ddn, parse_fasta_seq(super::super::REF_DDN_H37RV)),
        (Ab1Gene::EmbB, parse_fasta_seq(super::super::REF_EMBB_H37RV)),
        (Ab1Gene::GyrA, parse_fasta_seq(super::super::REF_GYRA_H37RV)),
        (Ab1Gene::RpsL, parse_fasta_seq(super::super::REF_RPSL_H37RV)),
        (Ab1Gene::TlyA, parse_fasta_seq(super::super::REF_TLYA_H37RV)),
    ];
    for (gene, reference) in cases {
        let reference = reference.to_ascii_uppercase();
        let names = model::amplicon_names(gene);
        for name in names {
            let amplicon = h37rv_amplicon(name);
            let start = reference
                .windows(amplicon.len())
                .position(|w| w == amplicon.as_slice())
                .unwrap_or_else(|| panic!("{name} not in the {gene:?} reference"));
            let end = start + amplicon.len();
            let pair = super::super::ab1_filename::amplicon_primers(name).unwrap();
            // A primer of this pair only, among the gene's amplicons.
            let own = [&pair.forward, &pair.reverse].into_iter().find(|p| {
                names
                    .iter()
                    .filter(|other| *other != name)
                    .filter_map(|other| super::super::ab1_filename::amplicon_primers(other))
                    .all(|o| o.forward.name != p.name && o.reverse.name != p.name)
            });
            let site = model::locate_amplicon(&reference, gene, (start + 30, end - 30), own)
                .unwrap_or_else(|| panic!("{name}: no amplicon"));
            assert!(!site.forward.reverse && site.reverse.reverse, "{name}");
            if own.is_some() {
                assert_eq!(site.name, *name, "{gene:?}");
                assert_eq!(site.span(), (start, end), "{name}");
            } else {
                // No primer tells the products apart (Xpert F2 with R or R2): the shortest
                // one holding the read.
                let (lo, hi) = site.span();
                assert!(
                    lo <= start + 30 && end - 30 <= hi,
                    "{name}: {:?}",
                    site.span()
                );
            }
        }
    }
    // erm(41) and pncA draw on their amplicon: the primers are its ends.
    for (gene, (seq, _)) in [
        (Ab1Gene::Erm41, erm41::ERM41_AMPLICON_ABSCESSUS.clone()),
        (Ab1Gene::PncA, pnca::PNCA_AMPLICON_H37RV.clone()),
    ] {
        let site = model::locate_amplicon(&seq, gene, (100, seq.len() - 100), None).unwrap();
        assert_eq!(site.span(), (0, seq.len()), "{gene:?}");
    }
}

/// A hsp65 read sequenced with TB-11 is drawn on the whole TB-11/TB-12w product, the read's
/// own stretch unchanged.
#[test]
fn hsp65_window_spans_the_amplicon() {
    use super::super::hsp65::identify_sequence_hsp65;
    let reference = parse_fasta_seq(include_str!(
        "../../../res/sequences/hsp65/hsp65_h37rv.fasta"
    ))
    .to_ascii_uppercase();
    let amplicon = h37rv_amplicon("hsp65_TB11_TB12w");
    let start = reference
        .windows(amplicon.len())
        .position(|w| w == amplicon.as_slice())
        .unwrap();
    let end = start + amplicon.len();
    let query = read(&reference, start + 40, end - 60, &[]);
    let hits = identify_sequence_hsp65(&query);
    let model = model::build(
        Ab1Gene::Hsp65,
        "sample",
        &hits,
        Some(&query),
        Some(&primer("2026900076 hsp65_TB-11.ab1")),
    )
    .unwrap();
    let site = model.amplicon.as_ref().expect("amplicon");
    assert_eq!(site.span(), (start, end));
    assert_eq!(model.covered, (start + 40, end - 60));
    let columns: Vec<usize> = model.matrix.ref_pos.iter().flatten().copied().collect();
    assert_eq!(columns.first(), Some(&start));
    assert_eq!(columns.last(), Some(&(end - 1)));
    assert_eq!(site.name, "hsp65_TB11_TB12w");
    // TB-11 is the amplicon's forward primer: drawn once.
    assert_eq!(model.primer_sites().len(), 2);
}

#[test]
fn amplicon_overhang_adds_the_ends_past_the_gene() {
    let gene = b"ACGTTGCAAGGCTTACCGATGCATGCCATTGGACCTTAGGCATCGATCGGATCCATGACT".to_vec();
    let amplicon = [b"TTTGGG".as_slice(), &gene, b"CCCAAA"].concat();
    assert_eq!(
        model::amplicon_overhang(&gene, &amplicon),
        (b"TTTGGG".to_vec(), b"CCCAAA".to_vec())
    );
    // Reverse strand, and an amplicon inside the gene adds nothing.
    assert_eq!(
        model::amplicon_overhang(&gene, &reverse_complement(&amplicon)),
        (b"TTTGGG".to_vec(), b"CCCAAA".to_vec())
    );
    assert_eq!(
        model::amplicon_overhang(&gene, &gene[2..50]),
        (Vec::new(), Vec::new())
    );
}

/// The ntm-db *M. avium* 16S ends before the Mbak283f and the #261 / Bact-1525a sites; padded
/// with its GTDB amplicons' overhangs, both bind.
#[test]
fn short_m_avium_16s_reference_is_extended_to_the_primers() {
    use super::model::locate_primer;
    let pool = |refs: &super::super::RefPool| -> Vec<u8> {
        refs.iter()
            .find(|e| e.accession.starts_with("CP000479.1:"))
            .map(|e| e.sequence.to_ascii_uppercase())
            .expect("ntm-db M. avium rrs")
    };
    let binds = |seq: &[u8], name: &str| {
        let p = super::super::ab1_filename::Primer {
            name: name.to_string(),
            direction: None,
        };
        locate_primer(seq, p.sequence().unwrap(), (0, seq.len())).is_some()
    };
    let gene = pool(&super::super::rrs::RRS_REFS);
    assert!(!binds(&gene, "Mbak283f") && !binds(&gene, "Bact-1525a"));
    let (seq, left) = model::with_amplicon_overhang(
        gene.clone(),
        "Mycobacterium avium",
        &[],
        &super::super::rrs::RRS_REFS,
    );
    assert!(left > 0 && binds(&seq, "Mbak283f"), "5' end not extended");
    assert_eq!(&seq[left..left + gene.len()], gene.as_slice());
    let (seq, _) = model::with_amplicon_overhang(
        gene,
        "Mycobacterium avium",
        &[],
        &super::super::rrs3end::RRS_REFS,
    );
    assert!(binds(&seq, "Bact-1525a"), "3' end not extended");
}
