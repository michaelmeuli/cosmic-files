//! Golden snapshot of the calls the pipeline makes for a fixed set of reads.
//!
//! The reads are cut from the committed references, some with a mutation planted at a position
//! the gene module's own tests verify, and are run through the same path as a scan:
//! [`hits_for_read`](super::batch::hits_for_read) → [`record_from_hits`](super::batch::record_from_hits)
//! → [`ab1_csv_row`](super::batch::ab1_csv_row), the row of the CSV report. The result is
//! compared with `testdata/golden_calls.txt`.
//!
//! What this catches that `res/sequences/references.lock` cannot: a reference or catalogue
//! change that alters a *verdict* — a species call that moves to another name, a resistance
//! call that appears or disappears, an identity that shifts. The lock says the data changed;
//! this says what the change does to the reports. When a diff here is the intended effect of a
//! reviewed change, rewrite the snapshot (`just golden-calls`) and commit it with that change —
//! and bump [`ANALYSIS_VERSION`](super::batch::ANALYSIS_VERSION) if the calls themselves moved,
//! since cached records would otherwise keep the old ones.

use super::ab1_filename::{Ab1Gene, RpoBRegion};
use super::batch::{ab1_csv_row, hits_for_read, record_from_hits};
use super::{parse_fasta_seq, parse_multi_fasta, reverse_complement};

/// Where the snapshot lives, relative to the crate root.
const SNAPSHOT: &str = "src/testdata/golden_calls.txt";

/// A reference record of `pool` (a multi-FASTA) by accession prefix and exact description.
fn reference(pool: &str, accession: &str, description: &str) -> Vec<u8> {
    parse_multi_fasta(pool)
        .into_iter()
        .find(|(acc, desc, _)| acc.starts_with(accession) && desc == description)
        .map(|(_, _, seq)| seq.to_ascii_uppercase())
        .unwrap_or_else(|| {
            panic!(
                "no reference {accession} \"{description}\" — a reference the golden snapshot \
                 reads from is gone, which is itself the finding: check `git diff res/sequences`"
            )
        })
}

/// 1-based inclusive region of a sequence.
fn region(seq: &[u8], first: usize, last: usize) -> Vec<u8> {
    seq[first - 1..last].to_vec()
}

/// `read` (cut from a reference starting at 1-based `offset`) with `(1-based reference position,
/// base)` substitutions, each checked against the base it replaces.
fn mutate(read: &[u8], offset: usize, changes: &[(usize, u8, u8)]) -> Vec<u8> {
    let mut read = read.to_vec();
    for &(pos, wt, alt) in changes {
        let i = pos - offset;
        assert_eq!(
            read[i], wt,
            "position {pos} of the reference is {}, not the {} the snapshot plants a mutation \
             over: the reference moved under these coordinates",
            read[i] as char, wt as char
        );
        read[i] = alt;
    }
    read
}

/// The reads of the snapshot: `(what it is, gene, read)`. Mutations are the ones the gene
/// modules' own tests verify against the WHO catalogue and H37Rv.
fn cases() -> Vec<(&'static str, Ab1Gene, Vec<u8>)> {
    let rpob_h37rv = parse_fasta_seq(super::REF_RPOB_H37RV).to_ascii_uppercase();
    let rrs_h37rv = parse_fasta_seq(super::REF_RRS_H37RV).to_ascii_uppercase();
    let rrl_h37rv = parse_fasta_seq(super::REF_RRL_H37RV).to_ascii_uppercase();
    let (pnca_amplicon, pnca_offset) = &*super::pnca::PNCA_AMPLICON_H37RV;
    let inha_h37rv = &*super::inha::INHA_H37RV;
    let katg_h37rv = &*super::katg::KATG_H37RV;
    let rv0678_h37rv = &*super::rv0678::RV0678_H37RV;
    let atpe_h37rv = &*super::atpe::ATPE_H37RV;
    let etha_h37rv = &*super::etha::ETHA_H37RV;
    let ddn_h37rv = &*super::ddn::DDN_H37RV;
    let embb_h37rv = &*super::embb::EMBB_H37RV;
    let gyra_h37rv = &*super::gyra::GYRA_H37RV;
    let rpsl_h37rv = &*super::rpsl::RPSL_H37RV;
    let tlya_h37rv = &*super::tlya::TLYA_H37RV;

    // rpoB RRDR reads: codons 400–520 of the CDS, i.e. bases (400-1)*3+1 .. 520*3.
    let rpob_rrdr = region(&rpob_h37rv, 399 * 3 + 1, 520 * 3);
    // Codon 450 (Ser, TCG) → TTG (Leu), the S450L of `rpob::tests::s450l_is_resistant`.
    let rpob_s450l = mutate(
        &rpob_rrdr,
        399 * 3 + 1,
        &[(449 * 3 + 2, b'C', b'T')], // second base of codon 450
    );
    // The Tb176-f/Tb176-r product of the 5' region, CDS bases 276–640, i.e. from the third base
    // of codon 92 into codon 214. The p.Val170Phe of
    // `rpob::tests::partial_rrdr_or_5prime_read_gives_no_susceptible_verdict` (GTC → TTC, the
    // codon's first base) is the one catalogued site this product reaches; wild type it is, so
    // the region gets no susceptible verdict, the RRDR being out of its reach.
    let rpob_5prime = region(&rpob_h37rv, 276, 640);
    let rpob_v170f = mutate(&rpob_5prime, 276, &[(169 * 3 + 1, b'G', b'T')]);
    // The rpoB-F1/-R product of the GeneXpert region, CDS bases 1206–1397, which does reach the
    // RRDR: the same S450L, through this region's own reference pool and `Ab1Gene` value.
    let rpob_xpert = region(&rpob_h37rv, 1206, 1397);
    let rpob_xpert_s450l = mutate(&rpob_xpert, 1206, &[(449 * 3 + 2, b'C', b'T')]);
    // The #289/#261 rrs product, positions 1324–1535.
    let rrs_mtb = region(&rrs_h37rv, 1324, 1535);
    // The SP1 F / SP2 R mod rrl product, positions 2199–2926.
    let rrl_mtb = region(&rrl_h37rv, 2199, 2926);
    // pncA codon 102 (Ala, GCG) → CCG (Pro): the pncA promoter flank sits before the CDS, and
    // the gene itself starts at `pnca_offset` in the amplicon.
    let pnca_codon102 =
        pnca_offset + usize::try_from(super::pnca::UPSTREAM_FLANK).unwrap() + 101 * 3;
    let pnca_a102p = mutate(pnca_amplicon, 1, &[(pnca_codon102 + 1, b'G', b'C')]);

    // The inhAprom-for/-rev product, inhA c.-877 .. c.-427 (the fabG1 promoter), and the
    // c.-777C>T of `inha::tests::promoter_c_minus_777_t_is_resistant`.
    let inha_flank = super::inha::UPSTREAM_FLANK;
    let inha_prom = region(inha_h37rv, inha_flank - 877 + 1, inha_flank - 427 + 1);
    let inha_prom_c777t = mutate(
        &inha_prom,
        inha_flank - 877 + 1,
        &[(inha_flank - 777 + 1, b'C', b'T')],
    );
    // The other inhA pair, inhA-for/-rev over the gene itself: `c.-84 .. c.960`, 150 bases past
    // the stop codon, and the p.Ser94Ala of `inha::tests::ser94ala_is_resistant` (TCG → GCG, the
    // codon's first base). The two products don't overlap, so this is the gene's second product,
    // not a longer read of the promoter one; both are called in the one frame of `INHA_H37RV`.
    let inha_gene = region(inha_h37rv, inha_flank - 84 + 1, inha_flank + 960);
    let inha_s94a = mutate(
        &inha_gene,
        inha_flank - 84 + 1,
        &[(flank_codon(inha_flank, 94), b'T', b'G')],
    );
    // The katG core product, codons 291-523, and the p.Ser315Thr of
    // `katg::tests::ser315thr_is_resistant` (AGC -> ACC, the codon's second base).
    let katg_flank = super::katg::UPSTREAM_FLANK;
    let katg_core = region(
        katg_h37rv,
        flank_codon(katg_flank, 291),
        flank_codon(katg_flank, 524) - 1,
    );
    let katg_s315t = mutate(
        &katg_core,
        flank_codon(katg_flank, 291),
        &[(flank_codon(katg_flank, 315) + 1, b'G', b'C')],
    );

    // The Rv0678-F4/-R1 product, c.-64 .. c.496, and the p.Leu117Arg of
    // `rv0678::tests::a_catalogued_resistance_codon_is_resistant` (CTG -> CGG, second base).
    let rv0678_flank = super::rv0678::UPSTREAM_FLANK;
    let rv0678_product = region(rv0678_h37rv, rv0678_flank - 64 + 1, rv0678_flank + 496);
    let rv0678_l117r = mutate(
        &rv0678_product,
        rv0678_flank - 64 + 1,
        &[(rv0678_flank + 116 * 3 + 2, b'T', b'G')],
    );
    // The atpE Forward/Reverse product, c.3 .. c.246, and the p.Asp28Gly of
    // `atpe::tests::asp28gly_is_resistant` (GAC -> GGC, second base).
    let atpe_flank = super::atpe::UPSTREAM_FLANK;
    let atpe_product = region(atpe_h37rv, atpe_flank + 3, atpe_flank + 246);
    let atpe_d28g = mutate(
        &atpe_product,
        atpe_flank + 3,
        &[(atpe_flank + 27 * 3 + 2, b'A', b'G')],
    );

    // The ethA-f1/-r1 product, c.-73 .. c.766, with the p.Arg207Gly of
    // `etha::tests::a_catalogued_resistance_codon_is_resistant` (CGC -> GGC, first base) and the
    // unlisted premature stop of `etha::tests::an_unlisted_premature_stop_is_a_loss_of_function`
    // (codon 153, GGC -> TAA), which the catalogue's loss-of-function class grades.
    let etha_flank = super::etha::UPSTREAM_FLANK;
    let etha_codon = |codon: usize| etha_flank + (codon - 1) * 3 + 1;
    let etha_product = region(etha_h37rv, etha_flank - 73 + 1, etha_flank + 766);
    let etha_r207g = mutate(
        &etha_product,
        etha_flank - 73 + 1,
        &[(etha_codon(207), b'C', b'G')],
    );
    let etha_stop153 = mutate(
        &etha_product,
        etha_flank - 73 + 1,
        &[
            (etha_codon(153), b'G', b'T'),
            (etha_codon(153) + 1, b'G', b'A'),
            (etha_codon(153) + 2, b'C', b'A'),
        ],
    );
    // The Rv3547_F/_R product, c.-196 .. c.650, and the p.Leu49Pro of
    // `ddn::tests::a_catalogued_resistance_codon_is_resistant` (CTG -> CCG, second base).
    let ddn_flank = super::ddn::UPSTREAM_FLANK;
    let ddn_product = region(ddn_h37rv, ddn_flank - 196 + 1, ddn_flank + 650);
    let ddn_l49p = mutate(
        &ddn_product,
        ddn_flank - 196 + 1,
        &[(ddn_flank + 48 * 3 + 2, b'T', b'C')],
    );

    // The two embB products, c.477 .. c.1154 and c.1074 .. c.1596. The reference is the CDS
    // alone (flank 0), so a `c.` position is its 1-based position. The p.Met306Val of
    // `embb::tests::a_catalogued_resistance_codon_is_resistant` (ATG -> GTG, first base) sits in
    // the first product, its p.Gln497Arg (CAG -> CGG, second base) in the second.
    let embb_codon = |codon: usize| (codon - 1) * 3 + 1;
    let embb_product_1 = region(embb_h37rv, 477, 1154);
    let embb_product_2 = region(embb_h37rv, 1074, 1596);
    let embb_m306v = mutate(&embb_product_1, 477, &[(embb_codon(306), b'A', b'G')]);
    let embb_q497r = mutate(&embb_product_2, 1074, &[(embb_codon(497) + 1, b'A', b'G')]);

    // The one gyrA product, c.-308 .. c.787 (gyrA 174-f1 / gyrA 72-r2). The reference carries a
    // 400 bp flank, so c.1 is reference position 401 and c.-308 is position 93. p.Asp94Gly, the
    // commonest fluoroquinolone mutation, changes the second base of codon 94 (GAC -> GGC).
    let gyra_product = region(gyra_h37rv, 93, 1187);
    let gyra_d94g = mutate(
        &gyra_product,
        93,
        &[(flank_codon(super::gyra::UPSTREAM_FLANK, 94) + 1, b'A', b'G')],
    );

    // The one rpsL product, c.-46 .. c.458 (S13 / S16), which covers the whole 375 bp gene. The
    // reference carries a 300 bp flank, so c.1 is reference position 301 and c.-46 is position
    // 255. p.Lys43Arg, the commonest streptomycin mutation, changes the second base of codon 43
    // (AAG -> AGG).
    let rpsl_product = region(rpsl_h37rv, 255, 758);
    let rpsl_k43r = mutate(
        &rpsl_product,
        255,
        &[(flank_codon(super::rpsl::UPSTREAM_FLANK, 43) + 1, b'A', b'G')],
    );

    // The routine tlyA product, c.-81 .. c.900 (tlyAF3 / tlyAR3). The reference carries a 300 bp
    // flank, so c.1 is reference position 301 and c.-81 is position 220. p.Asn236Lys, the one
    // "Assoc w R" missense of the gene, changes the third base of codon 236 (AAT -> AAA).
    let tlya_product = region(tlya_h37rv, 220, 1200);
    let tlya_n236k = mutate(
        &tlya_product,
        220,
        &[(
            flank_codon(super::tlya::UPSTREAM_FLANK, 236) + 2,
            b'T',
            b'A',
        )],
    );

    vec![
        // Species identification.
        (
            "hsp65 TB11/TB12, M. kansasii",
            Ab1Gene::Hsp65,
            reference(
                super::REF_AMPLICON_HSP65,
                "GCF_000157895",
                "Mycobacterium kansasii",
            ),
        ),
        (
            "hsp65 TB11/TB12, M. tuberculosis, reverse strand",
            Ab1Gene::Hsp65,
            reverse_complement(&reference(
                super::REF_AMPLICON_HSP65,
                "GCF_000195955",
                "Mycobacterium tuberculosis",
            )),
        ),
        (
            "hsp65 TB11/TB12, M. abscessus",
            Ab1Gene::Hsp65,
            reference(
                super::REF_AMPLICON_HSP65,
                "GCF_000069185",
                "Mycobacterium abscessus",
            ),
        ),
        (
            "16S Mbak283f/264r, M. intracellulare",
            Ab1Gene::Rrs16S,
            reference(
                super::REF_AMPLICON_RRS,
                "GCF_000277125",
                "Mycobacterium intracellulare",
            ),
        ),
        // The read class of lab-comparison/02: a 5'-part 16S read of M. intracellulare subsp.
        // chimaera, which M. spongiae NR_178462.1 outranked while alignment end trimming could
        // cut the 74 columns in which spongiae disagrees and leave them out of the denominator
        // too. Cut from the chimaera record itself, so what it pins is the ranking among the
        // NCBI 16S pool, not the original flip: reproducing that needed the real read's own
        // mismatches against chimaera, and the rule that caused it is gone.
        (
            "16S 5' part, M. intracellulare subsp. chimaera (lab-comparison/02)",
            Ab1Gene::Rrs16S,
            region(
                &reference(
                    super::REF_MYCO_RRS,
                    "NR_117228",
                    "Mycobacterium intracellulare subsp. chimaera",
                ),
                1,
                500,
            ),
        ),
        // lab-comparison/05: a 16S read of the M. fortuitum group whose top hits tie between
        // M. farcinogenes, M. senegalense and M. houstonense. M. farcinogenes is in no NCBI group,
        // so until its curated override row it counted as a taxon of its own and the tie gave
        // "Mycobacterium sp.". Cut from the type strain's record, as the other 16S cases are.
        (
            "16S, M. farcinogenes NCTC 10955 (lab-comparison/05)",
            Ab1Gene::Rrs16S,
            reference(
                super::REF_MYCO_RRS,
                "NR_042923",
                "Mycobacterium farcinogenes",
            ),
        ),
        (
            "16S Mbak283f/264r, M. avium",
            Ab1Gene::Rrs16S,
            reference(
                super::REF_AMPLICON_RRS,
                "GCF_009741445",
                "Mycobacterium avium",
            ),
        ),
        (
            "16S 3'-end Bact1098s/1525a, M. marinum",
            Ab1Gene::Rrs3End,
            reference(
                super::REF_AMPLICON_RRS3END,
                "GCF_003391395",
                "Mycobacterium marinum",
            ),
        ),
        (
            "rpoB 2573f/3337r, M. abscessus",
            Ab1Gene::RpoB(RpoBRegion::Ntm),
            reference(
                super::REF_AMPLICON_RPOB,
                "GCF_000069185",
                "Mycobacterium abscessus",
            ),
        ),
        // lab-comparison/04: an rpoB read of the senegalense-farcinogenes lineage. The two records
        // the laboratory's BLAST reports for such a read, KU240545.1 (M. senegalense) and
        // KY947149.1 (M. farcinogenes), are identical over the 684 bases they share and 21-26
        // differences from every other M. senegalense record, so they tie and the call is the
        // group they share, "M. fortuitum complex", rather than either name. Cut from the first of
        // them, so what it pins is that the two stay tied: with only one of the names in the pool
        // the read was named by pool composition instead.
        (
            "rpoB 2573f/3337r, the senegalense-farcinogenes lineage (lab-comparison/04)",
            Ab1Gene::RpoB(RpoBRegion::Ntm),
            reference(
                super::REF_MYCO_RPOB,
                "KU240545",
                "Mycolicibacterium senegalense",
            ),
        ),
        // Macrolide resistance.
        (
            "erm(41) reference of M. abscessus subsp. abscessus ATCC 19977 (T28)",
            Ab1Gene::Erm41,
            parse_fasta_seq(super::REF_ERM41_ABSCESSUS).to_ascii_uppercase(),
        ),
        (
            "erm(41) reference of M. abscessus subsp. massiliense CCUG 48898",
            Ab1Gene::Erm41,
            parse_fasta_seq(super::REF_ERM41_MASSILENSE).to_ascii_uppercase(),
        ),
        (
            "rrl MCLR19F/21R, M. abscessus, wild type",
            Ab1Gene::Rrl,
            reference(
                super::REF_AMPLICON_RRL,
                "GCF_000069185",
                "Mycobacterium abscessus",
            ),
        ),
        ("rrl MCLR19F/21R, M. abscessus, A2058G", Ab1Gene::Rrl, {
            // The base right after the left anchor is E. coli 2058 (see `rrl::RRL_ANCHOR_L`).
            let mut read = reference(
                super::REF_AMPLICON_RRL,
                "GCF_000069185",
                "Mycobacterium abscessus",
            );
            let anchor = read
                .windows(super::RRL_ANCHOR_L.len())
                .position(|w| w == super::RRL_ANCHOR_L)
                .expect("the MCLR amplicon of M. abscessus holds the 2058/2059 anchor");
            let i = anchor + super::RRL_ANCHOR_L.len();
            assert_eq!(read[i], b'A', "position 2058 of the amplicon");
            read[i] = b'G';
            read
        }),
        // M. tuberculosis complex resistance.
        (
            "rpoB RRDR TR1/TR2b, H37Rv codons 400-520, wild type",
            Ab1Gene::RpoB(RpoBRegion::MtbRrdr),
            rpob_rrdr.clone(),
        ),
        (
            "rpoB RRDR TR1/TR2b, H37Rv codons 400-520, S450L",
            Ab1Gene::RpoB(RpoBRegion::MtbRrdr),
            rpob_s450l,
        ),
        (
            "rpoB 5' Tb176-f/Tb176-r, H37Rv CDS 276-640, wild type",
            Ab1Gene::RpoB(RpoBRegion::Mtb5Prime),
            rpob_5prime.clone(),
        ),
        (
            "rpoB 5' Tb176-f/Tb176-r, H37Rv CDS 276-640, V170F",
            Ab1Gene::RpoB(RpoBRegion::Mtb5Prime),
            rpob_v170f,
        ),
        (
            "rpoB Xpert F1/R, H37Rv CDS 1206-1397, wild type",
            Ab1Gene::RpoB(RpoBRegion::MtbXpert),
            rpob_xpert.clone(),
        ),
        (
            "rpoB Xpert F1/R, H37Rv CDS 1206-1397, S450L",
            Ab1Gene::RpoB(RpoBRegion::MtbXpert),
            rpob_xpert_s450l,
        ),
        (
            "rrs #289/#261, H37Rv 1324-1535, wild type",
            Ab1Gene::RrsMtb,
            rrs_mtb.clone(),
        ),
        (
            "rrs #289/#261, H37Rv 1324-1535, A1401G",
            Ab1Gene::RrsMtb,
            mutate(&rrs_mtb, 1324, &[(1401, b'A', b'G')]),
        ),
        (
            "rrl SP1F/SP2Rmod, H37Rv 2199-2926, wild type",
            Ab1Gene::RrlMtb,
            rrl_mtb.clone(),
        ),
        (
            "rrl SP1F/SP2Rmod, H37Rv 2199-2926, G2814T",
            Ab1Gene::RrlMtb,
            mutate(&rrl_mtb, 2199, &[(2814, b'G', b'T')]),
        ),
        (
            "pncA-Ber, H37Rv amplicon, wild type",
            Ab1Gene::PncA,
            pnca_amplicon.clone(),
        ),
        (
            "pncA-Ber, H37Rv amplicon, p.Ala102Pro",
            Ab1Gene::PncA,
            pnca_a102p,
        ),
        (
            // Half the product: wild type where it reads, but it ends in front of graded
            // catalogue sites, so the gene gets no verdict and the read says which sites
            // (read-trimming/06).
            "pncA-Ber, H37Rv amplicon 5' half, wild type but cut short",
            Ab1Gene::PncA,
            pnca_amplicon[..pnca_amplicon.len() / 2].to_vec(),
        ),
        (
            // Reference 0..596 of the called region: short of codon 183 and `c.560`, both
            // ungraded, and of no graded site, so the gene is susceptible all the same and the
            // read carries no cut-site warning (mtbc-assays/14).
            "pncA-Ber, H37Rv amplicon to c.546, two ungraded sites short",
            Ab1Gene::PncA,
            pnca_amplicon[..pnca_offset + 596].to_vec(),
        ),
        (
            "inhAprom-for/-rev, H37Rv c.-877..c.-427, wild type",
            Ab1Gene::InhA,
            inha_prom.clone(),
        ),
        (
            "inhAprom-for/-rev, H37Rv c.-877..c.-427, c.-777C>T",
            Ab1Gene::InhA,
            inha_prom_c777t,
        ),
        (
            "inhA-for/-rev, H37Rv c.-84..c.960, wild type",
            Ab1Gene::InhA,
            inha_gene.clone(),
        ),
        (
            "inhA-for/-rev, H37Rv c.-84..c.960, p.Ser94Ala",
            Ab1Gene::InhA,
            inha_s94a,
        ),
        (
            "katG core, H37Rv codons 291-523, wild type",
            Ab1Gene::KatG,
            katg_core.clone(),
        ),
        (
            "katG core, H37Rv codons 291-523, p.Ser315Thr",
            Ab1Gene::KatG,
            katg_s315t,
        ),
        (
            "Rv0678-F4/-R1, H37Rv c.-64..c.496, wild type",
            Ab1Gene::Rv0678,
            rv0678_product.clone(),
        ),
        (
            "Rv0678-F4/-R1, H37Rv c.-64..c.496, p.Leu117Arg",
            Ab1Gene::Rv0678,
            rv0678_l117r,
        ),
        (
            "atpE Forward/Reverse, H37Rv c.3..c.246, wild type",
            Ab1Gene::AtpE,
            atpe_product.clone(),
        ),
        (
            "atpE Forward/Reverse, H37Rv c.3..c.246, p.Asp28Gly",
            Ab1Gene::AtpE,
            atpe_d28g,
        ),
        (
            "ethA-f1/-r1, H37Rv c.-73..c.766, wild type",
            Ab1Gene::EthA,
            etha_product.clone(),
        ),
        (
            "ethA-f1/-r1, H37Rv c.-73..c.766, p.Arg207Gly",
            Ab1Gene::EthA,
            etha_r207g,
        ),
        (
            "ethA-f1/-r1, H37Rv c.-73..c.766, unlisted stop at codon 153",
            Ab1Gene::EthA,
            etha_stop153,
        ),
        (
            "ddn Rv3547_F/_R, H37Rv c.-196..c.650, wild type",
            Ab1Gene::Ddn,
            ddn_product.clone(),
        ),
        (
            "ddn Rv3547_F/_R, H37Rv c.-196..c.650, p.Leu49Pro",
            Ab1Gene::Ddn,
            ddn_l49p,
        ),
        (
            "embB-1f_mod2/-1r, H37Rv c.477..c.1154, wild type",
            Ab1Gene::EmbB,
            embb_product_1.clone(),
        ),
        (
            "embB-1f_mod2/-1r, H37Rv c.477..c.1154, p.Met306Val",
            Ab1Gene::EmbB,
            embb_m306v,
        ),
        (
            "embB-2f/-2r, H37Rv c.1074..c.1596, wild type",
            Ab1Gene::EmbB,
            embb_product_2.clone(),
        ),
        (
            "embB-2f/-2r, H37Rv c.1074..c.1596, p.Gln497Arg",
            Ab1Gene::EmbB,
            embb_q497r,
        ),
        (
            "gyrA 174-f1/72-r2, H37Rv c.-308..c.787, wild type",
            Ab1Gene::GyrA,
            gyra_product.clone(),
        ),
        (
            "gyrA 174-f1/72-r2, H37Rv c.-308..c.787, p.Asp94Gly",
            Ab1Gene::GyrA,
            gyra_d94g,
        ),
        (
            "rpsL S13/S16, H37Rv c.-46..c.458, wild type",
            Ab1Gene::RpsL,
            rpsl_product.clone(),
        ),
        (
            "rpsL S13/S16, H37Rv c.-46..c.458, p.Lys43Arg",
            Ab1Gene::RpsL,
            rpsl_k43r,
        ),
        (
            "tlyA F3/R3, H37Rv c.-81..c.900, wild type",
            Ab1Gene::TlyA,
            tlya_product.clone(),
        ),
        (
            "tlyA F3/R3, H37Rv c.-81..c.900, p.Asn236Lys",
            Ab1Gene::TlyA,
            tlya_n236k,
        ),
    ]
}

/// 1-based position, as [`region`] and [`mutate`] count, of the first base of `codon` in a
/// reference whose CDS starts behind `flank` bases of promoter.
fn flank_codon(flank: usize, codon: usize) -> usize {
    flank + (codon - 1) * 3 + 1
}

/// The snapshot text: for each case its name, then the non-empty cells of its CSV row
/// (`column = value`), in the report's column order.
fn snapshot() -> String {
    use rayon::prelude::*;
    use std::fmt::Write as _;

    // One read against a whole reference pool is a serial scan, so the cases run in parallel;
    // the output stays in the order of `cases`.
    let blocks: Vec<String> = cases()
        .into_par_iter()
        .map(|(name, gene, read)| {
            let record = record_from_hits(
                "golden".to_owned(),
                Some(gene),
                format!("{name}.ab1"),
                std::path::PathBuf::from("golden.ab1"),
                None,
                None,
                hits_for_read(gene, &read),
            );
            let mut block = format!("\n[{name}]\n");
            for (column, value) in super::batch::AB1_CSV_HEADER
                .iter()
                .zip(ab1_csv_row(&record))
            {
                // The file name and sample id are this test's own, and file_created is unset.
                if value.is_empty() || matches!(*column, "file_name" | "sample_id" | "file_created")
                {
                    continue;
                }
                let _ = writeln!(block, "  {column} = {value}");
            }
            block
        })
        .collect();

    let mut out = String::from(
        "# Calls the pipeline makes for reads cut from the committed references; see\n\
         # tb-sequencing/src/golden_calls.rs. Cells of the CSV report's row, empty ones left out.\n\
         # Rewrite after a reviewed reference or catalogue change: `just golden-calls`.\n",
    );
    out.extend(blocks);
    out
}

/// The calls for the snapshot's reads must be the ones that were last reviewed. With
/// `UPDATE_GOLDEN_CALLS` set (`just golden-calls`), the snapshot is rewritten instead.
#[test]
fn golden_calls_are_current() {
    let built = snapshot();
    let committed = include_str!("testdata/golden_calls.txt").replace('\r', "");
    if built == committed {
        return;
    }
    if std::env::var("UPDATE_GOLDEN_CALLS").is_ok_and(|v| {
        let v = v.trim();
        !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
    }) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SNAPSHOT);
        std::fs::write(&path, &built).expect("write the golden snapshot");
        eprintln!("rewrote {SNAPSHOT}");
        return;
    }

    // Line-by-line, so the diff names the case and the column that moved.
    let mut diff = Vec::new();
    let (mut old, mut new) = (committed.lines(), built.lines());
    loop {
        match (old.next(), new.next()) {
            (None, None) => break,
            (a, b) if a == b => {}
            (a, b) => diff.push(format!(
                "- {}\n+ {}",
                a.unwrap_or("(end)"),
                b.unwrap_or("(end)")
            )),
        }
    }
    panic!(
        "the calls differ from {SNAPSHOT}:\n{}\n\
         If a reviewed reference or catalogue change caused this, rewrite the snapshot with \
         `just golden-calls`, commit it with that change, and bump ANALYSIS_VERSION when the \
         calls moved.",
        diff.join("\n")
    );
}
