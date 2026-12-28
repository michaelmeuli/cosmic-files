//! What one read's alignment PDF shows: the gene's coordinate reference, the sequences
//! aligned to it, the gene's annotation and its relevant sites.

use tb_refs::bundle::compact_primer_name;

use super::super::ab1_filename::{Ab1Gene, Primer, RpoBRegion, amplicon_primers};
use super::super::atpe;
use super::super::catalogue_cds::CdsSnpCall;
use super::super::ddn;
use super::super::embb;
use super::super::erm41::{self, Erm41Position28};
use super::super::etha;
use super::super::gyra;
use super::super::inha;
use super::super::katg;
use super::super::pnca::{self, PncaCallKind};
use super::super::rpob::{RRDR_CODONS, RpobCallKind, is_susceptible_rpob};
use super::super::rpsl;
use super::super::rv0678;
use super::super::tlya;
use super::super::{
    DESC_ABSCESSUS, DESC_BOLLETII, DESC_MASSILIENSE, MIN_SEQ_ID_IDENTITY, REF_ERM41_ABSCESSUS,
    REF_ERM41_BOLLETII, REF_ERM41_MASSILENSE, REF_RPOB_H37RV, REF_RRL_H37RV, REF_RRS_H37RV,
    RRS3END_ANCHOR_L, RRS3END_ANCHOR_R, RRS403_ANCHOR_L, RRS403_ANCHOR_R, RefPool, RefSource,
    Scoring, SeqIdHit, best_snp_hit, canonical_binomial, ecoli_prefix,
    find_base_between_anchors_tolerant, is_m_intracellulare, iupac_bases, parse_fasta_seq,
    reverse_complement, rrl, rrs, rrs3end, species_group,
};
use super::msa::{Matrix, Placed, UNCOVERED};
use crate::localize::Lang;

/// H37Rv groEL2 (Rv0440): the numbering of hsp65 alignments.
const REF_HSP65_H37RV: &str = include_str!("../../../res/sequences/hsp65/hsp65_h37rv.fasta");

/// Most species rows next to the coordinate reference.
const MAX_SPECIES_ROWS: usize = 6;
/// The kansasii complex has seven species, all of which are worth showing.
const MAX_COMPLEX_ROWS: usize = 7;
const KANSASII_COMPLEX: &str = "M. kansasii complex";

/// H37Rv position = *E. coli* position + this, around 23S 2058/2059.
const RRL_H37RV_MINUS_ECOLI: usize = 238;
/// *E. coli* position = H37Rv position + this, around 16S 1406–1409.
const RRS_ECOLI_MINUS_H37RV: usize = 7;

/// What the read shows at a relevant site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// A resistance mutation.
    Resistant,
    /// Differs from wild type without being a resistance call, or can't be decided.
    Variant,
    WildType,
    /// The read doesn't tell: not covered, in a primer or unreadable.
    NotRead,
    /// A base that separates species, not a resistance site.
    Marker,
}

/// One relevant position (or codon, or indel) of the gene.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Site {
    /// First reference index.
    pub start: usize,
    /// One past the last reference index.
    pub end: usize,
    /// Short text of the flag above the alignment.
    pub label: String,
    pub status: Status,
    /// Longer text for the table below it.
    pub note: String,
}

/// An annotated stretch of the coordinate reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Feature {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub kind: FeatureKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FeatureKind {
    Gene,
    /// A region inside the gene, e.g. the rpoB RRDR.
    Region,
}

/// How reference indices are numbered on the ruler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Numbering {
    /// First base is 1.
    Plain,
    /// HGVS `c.` numbering of a coding gene whose `c.1` sits at index `cds_start`: bases
    /// before the start codon count down from -1, there is no 0. Bases after the stop codon go
    /// on counting up (pncA: c.562, ...). Used for pncA, inhA and katG.
    Cds { cds_start: usize },
    /// The gene starts at index `start` and its first base is 1; bases before it count down
    /// from -1, there is no 0. No prefix (erm(41): `T28`, `-12A>G`).
    Offset { start: usize },
}

impl Numbering {
    pub fn number(self, index: usize) -> isize {
        match self {
            Self::Plain => index as isize + 1,
            Self::Cds { cds_start } => counted_from(index, cds_start as isize),
            Self::Offset { start } => counted_from(index, start as isize),
        }
    }

    /// The position as written in a variant name: `c.-11` for pncA, `1401` otherwise.
    pub fn name(self, index: usize) -> String {
        let prefix = match self {
            Self::Plain | Self::Offset { .. } => "",
            Self::Cds { .. } => "c.",
        };
        format!("{prefix}{}", self.number(index))
    }
}

/// Number of reference index `index` when the base at `start` is 1 and the ones before it
/// count down from -1.
fn counted_from(index: usize, start: isize) -> isize {
    let from_start = index as isize - start;
    if from_start >= 0 {
        from_start + 1
    } else {
        from_start
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DifferenceKind {
    Substitution,
    /// A mixed basecall (IUPAC code other than `N`).
    Mixed,
    Indel,
}

/// One place where the read differs from the row it is compared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Difference {
    /// First reference index; an insertion's is the base it follows.
    pub start: usize,
    /// One past the last reference index.
    pub end: usize,
    /// E.g. `c.169C>G`, `c.-5delG`, `1400_1401insT`.
    pub text: String,
    pub kind: DifferenceKind,
}

/// How much of one annotated feature the read covers and whether it differs there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegionSummary {
    pub name: String,
    pub start: usize,
    pub end: usize,
    /// Reference stretch of the feature the read covers.
    pub read: Option<(usize, usize)>,
    pub differences: usize,
    /// `N` bases of the read in the feature.
    pub unread: usize,
    pub status: Status,
}

/// One catalogue site of the gene and what the read shows there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogueSite {
    pub start: usize,
    /// E.g. `p.His57`, `c.-11A`.
    pub label: String,
    /// The read's base or amino acid; empty if the read doesn't reach the site.
    pub read: String,
    pub status: Status,
}

/// Where the read's sequencing primer binds the coordinate reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrimerSite {
    /// The lab's name, e.g. `TB-11`.
    pub name: String,
    /// First reference index.
    pub start: usize,
    /// One past the last reference index.
    pub end: usize,
    /// Binds as a reverse primer: its 3' end, and the arrow, point to the gene's start.
    pub reverse: bool,
    /// Primer bases that don't match the reference.
    pub mismatches: usize,
    /// Within [`PRIMER_SLACK`] bases of the read, so the alignment blocks show it.
    pub in_alignment: bool,
}

/// The PCR product the read was sequenced from, on the coordinate reference: both its primers'
/// binding sites. The alignment window always spans it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AmpliconSite {
    /// Stem of the amplicon's FASTA in the reference bundle, e.g. `hsp65_TB11_TB12`.
    pub name: String,
    pub forward: PrimerSite,
    pub reverse: PrimerSite,
}

impl AmpliconSite {
    /// Reference stretch from the first primer base to the last.
    pub fn span(&self) -> (usize, usize) {
        (
            self.forward.start.min(self.reverse.start),
            self.forward.end.max(self.reverse.end),
        )
    }
}

/// Most bases between the read and its primer site for the alignment to be widened to the
/// site. Reads start some 20-60 bases after their primer.
const PRIMER_SLACK: usize = 150;
/// Longest product [`locate_amplicon`] accepts.
const MAX_AMPLICON_LEN: usize = 2000;
/// Read bases outside an amplicon that still count as inside it (low-quality ends that run on
/// past the product's end).
const AMPLICON_SLACK: usize = 20;

/// The amplicons (FASTA stems of the reference bundle) reads of `gene` can come from: those of
/// the gene's `REF_AMPLICON_*` references, plus the other erm(41) pairs. [`locate_amplicon`]
/// gives a tie to the later one, so the routine pair comes last (TB-12w, not the fallback
/// TB-12).
pub(crate) fn amplicon_names(gene: Ab1Gene) -> &'static [&'static str] {
    match gene {
        Ab1Gene::Erm41 => &["erm41_f2_r2", "erm41_f_r", "erm41prom_for_rev"],
        Ab1Gene::Hsp65 => &["hsp65_TB11_TB12", "hsp65_TB11_TB12w"],
        Ab1Gene::RpoB(RpoBRegion::Ntm) => &["rpoB_2573f_3337r"],
        Ab1Gene::RpoB(RpoBRegion::MtbRrdr) => &["rpoB_TR1_TR2b"],
        Ab1Gene::RpoB(RpoBRegion::Mtb5Prime) => &["rpoB_Tb176f_Tb176r"],
        Ab1Gene::RpoB(RpoBRegion::MtbXpert) => {
            &["rpoB_Xpert_F1_R", "rpoB_Xpert_F2_R", "rpoB_Xpert_F2_R2"]
        }
        Ab1Gene::Rrs16S => &[
            "16S_Mbak283f_Mbak264r",
            "16S_Mbak283f_Mbak259r",
            "16S_IMMF_IMMR2",
        ],
        Ab1Gene::Rrs3End => &["16S_Bact1098s_Bact1525a"],
        Ab1Gene::RrsMtb => &["rrs_289_261"],
        Ab1Gene::Rrl => &["23S_MCLR19F_MCLR21R"],
        Ab1Gene::RrlMtb => &["23S_SP1F_SP2Rmod"],
        Ab1Gene::PncA => &["pncA_Ber"],
        Ab1Gene::InhA => &["inhAprom_for_rev", "inhA_for_rev"],
        Ab1Gene::KatG => &["katG_core"],
        Ab1Gene::Rv0678 => &["Rv0678_F4_R1", "Rv0678_F1_R2", "Rv0678_F2_R2"],
        Ab1Gene::AtpE => &["atpE_F_R"],
        Ab1Gene::EthA => &["ethA_f1_r1", "ethA_f2_r2"],
        Ab1Gene::Ddn => &["ddn_Rv3547_F_R"],
        Ab1Gene::EmbB => &["embB_1f_1r", "embB_2f_2r"],
        Ab1Gene::GyrA => &["gyrA_174f1_72r2"],
        Ab1Gene::RpsL => &["rpsL_S13_S16"],
        Ab1Gene::TlyA => &[
            "tlyA_F3_R3",
            "tlyA_1f_1r",
            "tlyA_1fmod_1r",
            "tlyA_2f_2r",
            "tlyA_2fmod_2rmod",
        ],
    }
}

/// The site of `primer` on `reference` nearest `near`, if it has a sequence and binds.
fn primer_site(reference: &[u8], primer: &Primer, near: (usize, usize)) -> Option<PrimerSite> {
    let (start, end, reverse, mismatches) = locate_primer(reference, primer.sequence()?, near)?;
    Some(PrimerSite {
        name: primer.name.clone(),
        start,
        end,
        reverse,
        mismatches,
        in_alignment: true,
    })
}

/// The amplicon of `gene` the read (reference stretch `read`) comes from, with both primers
/// bound to `reference` on opposite strands, facing each other, at most [`MAX_AMPLICON_LEN`]
/// apart and overlapping the read. Preferred: an amplicon of the sequencing primer, then
/// the read lying inside it, then the shortest.
pub(crate) fn locate_amplicon(
    reference: &[u8],
    gene: Ab1Gene,
    read: (usize, usize),
    sequencing: Option<&Primer>,
) -> Option<AmpliconSite> {
    amplicon_names(gene)
        .iter()
        .filter_map(|name| amplicon_primers(name))
        .filter_map(|pair| {
            let forward = primer_site(reference, &pair.forward, read)?;
            let reverse = primer_site(reference, &pair.reverse, read)?;
            // Facing each other: the forward primer reads towards the reverse one.
            let facing = if forward.reverse {
                reverse.end <= forward.start && !reverse.reverse
            } else {
                forward.end <= reverse.start && reverse.reverse
            };
            let site = AmpliconSite {
                name: pair.name.to_string(),
                forward,
                reverse,
            };
            let (lo, hi) = site.span();
            (facing && hi - lo <= MAX_AMPLICON_LEN && lo < read.1 && read.0 < hi).then_some(site)
        })
        .max_by_key(|site| {
            let (lo, hi) = site.span();
            let own = sequencing.is_some_and(|p| {
                let name = compact_primer_name(&p.name);
                [&site.forward.name, &site.reverse.name]
                    .iter()
                    .any(|n| compact_primer_name(n) == name)
            });
            let outside = lo.saturating_sub(read.0) + read.1.saturating_sub(hi);
            (
                own,
                std::cmp::Reverse(outside.saturating_sub(AMPLICON_SLACK)),
                std::cmp::Reverse(hi - lo),
            )
        })
}

/// Bases between the stretch `start..end` and `near`; 0 if they overlap.
fn gap(start: usize, end: usize, near: (usize, usize)) -> usize {
    if end <= near.0 {
        near.0 - end
    } else {
        start.saturating_sub(near.1)
    }
}

/// The best binding site of `primer` (5'->3', IUPAC codes possible) on `reference`, either
/// strand: the fewest mismatches, at most a fifth of the primer, then the site nearest `near`
/// (the read's stretch). `(start, end, reverse, mismatches)`.
pub(crate) fn locate_primer(
    reference: &[u8],
    primer: &[u8],
    near: (usize, usize),
) -> Option<(usize, usize, bool, usize)> {
    let len = primer.len();
    if len == 0 || len > reference.len() {
        return None;
    }
    let max = len / 5;
    let matches = |p: u8, r: u8| {
        let (p, r) = (p.to_ascii_uppercase(), r.to_ascii_uppercase());
        p == b'N' || p == r || iupac_bases(p).iter().any(|b| iupac_bases(r).contains(b))
    };
    // (mismatches, distance to the read, start, reverse)
    let mut best: Option<(usize, usize, usize, bool)> = None;
    for (reverse, seq) in [(false, primer.to_vec()), (true, reverse_complement(primer))] {
        for start in 0..=reference.len() - len {
            let mut mismatches = 0;
            for (&p, &r) in seq.iter().zip(&reference[start..start + len]) {
                if !matches(p, r) {
                    mismatches += 1;
                    if mismatches > max {
                        break;
                    }
                }
            }
            if mismatches > max {
                continue;
            }
            let key = (mismatches, gap(start, start + len, near), start, reverse);
            if best.is_none_or(|b| (key.0, key.1) < (b.0, b.1)) {
                best = Some(key);
            }
        }
    }
    best.map(|(mismatches, _, start, reverse)| (start, start + len, reverse, mismatches))
}

/// The sequence positions are counted on.
struct Coordinates {
    label: String,
    gene_name: String,
    seq: Vec<u8>,
    numbering: Numbering,
    features: Vec<Feature>,
    /// See [`Model::called`].
    called: Option<(usize, usize)>,
    /// Index of [`Self::seq`] the rrl/rrs catalogue calls' positions count from: where the
    /// gene starts when the reference was extended upstream ([`with_amplicon_overhang`]).
    calls_offset: usize,
}

impl Coordinates {
    /// A reference that is one gene from end to end.
    fn whole_gene(label: impl Into<String>, gene_name: &str, seq: Vec<u8>) -> Self {
        let features = vec![Feature {
            name: gene_name.to_string(),
            start: 0,
            end: seq.len(),
            kind: FeatureKind::Gene,
        }];
        Self {
            label: label.into(),
            gene_name: gene_name.to_string(),
            seq: seq.to_ascii_uppercase(),
            numbering: Numbering::Plain,
            features,
            called: None,
            calls_offset: 0,
        }
    }
}

/// Everything the drawing needs about one read.
#[derive(Debug, Clone)]
pub(crate) struct Model {
    /// E.g. `rpoB (H37Rv numbering)`.
    pub gene_name: String,
    pub ref_len: usize,
    pub numbering: Numbering,
    pub features: Vec<Feature>,
    /// Row labels: the coordinate reference, other references, the sample last.
    pub labels: Vec<String>,
    /// The alignment, over the stretch the sample read covers. Its rows are `labels[1..]`.
    pub matrix: Matrix,
    /// Reference stretch the sample covers.
    pub covered: (usize, usize),
    /// Identity of the sample to the coordinate reference, percent.
    pub identity: f32,
    /// Sorted by position.
    pub sites: Vec<Site>,
    /// The sample's aligned bases, in the reference's orientation.
    pub read: Vec<u8>,
    /// Row of [`Self::labels`] the others are compared with when shading differences: the
    /// reference for resistance genes, the sample where the reference only numbers.
    pub baseline: usize,
    /// The line under the alignment when [`Self::sites`] is empty.
    pub no_sites_note: String,
    /// Row of [`Self::labels`] the read is judged against: the closest one other than the
    /// sample.
    pub compare_row: usize,
    /// Where the read differs from [`Self::compare_row`], in alignment order.
    pub differences: Vec<Difference>,
    /// Reference stretch the analysis calls on, where it is narrower than the reference
    /// (pncA: c.-50..c.561; erm(41): the gene in its amplicon). [`Self::verdict`] judges the
    /// read there only;
    /// [`Self::outside_note`] lists the rest.
    pub called: Option<(usize, usize)>,
    /// Reference indices of the read's `N` bases.
    pub unread: Vec<usize>,
    /// One per [`Self::features`].
    pub regions: Vec<RegionSummary>,
    /// Every catalogue site of the gene, read or not (pncA only), sorted by position.
    pub catalogue: Vec<CatalogueSite>,
    /// Where the read's sequencing primer binds, if the file name names one with a known
    /// sequence and it binds the coordinate reference. The alignment window is widened to
    /// it when [`PrimerSite::in_alignment`].
    pub primer: Option<PrimerSite>,
    /// Why there is no [`Self::primer`] although the file name names a primer.
    pub primer_note: Option<String>,
    /// The PCR product the read comes from, if both its primers bind the coordinate
    /// reference. The alignment window spans it.
    pub amplicon: Option<AmpliconSite>,
    /// The graded catalogue sites inside the read's product that it ended in front of, so that
    /// the PDF names what a repeat would cover
    /// ([`crate::batch::cut_catalogue_sites`]). Empty where the read reached them all.
    pub cut_sites: Vec<String>,
}

impl Model {
    /// The matrix columns of the stretch the read covers: all of them unless the window was
    /// widened to the primer site.
    pub fn read_columns(&self) -> std::ops::Range<usize> {
        let (lo, hi) = self.covered;
        let from = self.matrix.column_of(lo).unwrap_or(0);
        let to = self
            .matrix
            .column_of(hi - 1)
            .map_or(self.matrix.len(), |c| c + 1);
        from..to
    }

    /// Every primer site to draw: the amplicon's primers, then the sequencing primer unless it
    /// is one of them.
    pub fn primer_sites(&self) -> Vec<&PrimerSite> {
        let mut sites: Vec<&PrimerSite> = self
            .amplicon
            .iter()
            .flat_map(|a| [&a.forward, &a.reverse])
            .collect();
        if let Some(p) = &self.primer
            && !sites
                .iter()
                .any(|s| (s.start, s.end, s.reverse) == (p.start, p.end, p.reverse))
        {
            sites.push(p);
        }
        sites
    }

    /// Row `i` of [`Self::labels`].
    pub fn row(&self, i: usize) -> &[u8] {
        if i == 0 {
            &self.matrix.reference
        } else {
            &self.matrix.rows[i - 1]
        }
    }

    /// The sample's characters at a site; empty if it doesn't reach it.
    pub fn sample_at(&self, site: &Site) -> String {
        let Some(sample) = self.matrix.rows.last() else {
            return String::new();
        };
        (site.start..site.end)
            .filter_map(|p| self.matrix.column_of(p))
            .map(|c| sample[c])
            .filter(|&b| b != UNCOVERED)
            .map(char::from)
            .collect()
    }

    /// Whether reference index `pos` is in [`Self::called`] (always, without one).
    fn is_called(&self, pos: usize) -> bool {
        self.called.is_none_or(|(lo, hi)| (lo..hi).contains(&pos))
    }

    /// `"-50 to 561, 611 bp"`.
    fn stretch(&self, lo: usize, hi: usize) -> String {
        tr!(
            "alnpdf-stretch",
            from = self.numbering.number(lo).to_string(),
            to = self.numbering.number(hi - 1).to_string(),
            length = (hi - lo).to_string()
        )
    }

    /// One line on whether the read matches [`Self::compare_row`], and its status: over the
    /// whole read, or over the part of [`Self::called`] it covers.
    pub fn verdict(&self) -> (String, Status) {
        let (mut lo, mut hi) = self.covered;
        let read_name = if let Some((from, to)) = self.called {
            (lo, hi) = (lo.max(from), hi.min(to));
            if lo >= hi {
                return (
                    tr!(
                        "alnpdf-verdict-not-reached",
                        stretch = self.stretch(from, to)
                    ),
                    Status::NotRead,
                );
            }
            tr!("alnpdf-subject-called")
        } else {
            tr!("alnpdf-subject-whole")
        };
        let stretch = self.stretch(lo, hi);
        let other = self.labels[self.compare_row].as_str();
        let wild_type = self.compare_row == 0 && self.baseline == 0;
        let differences: Vec<&Difference> = self
            .differences
            .iter()
            .filter(|d| self.is_called(d.start))
            .collect();
        let unread = unread_text(self.unread.iter().filter(|&&p| self.is_called(p)).count());
        if differences.is_empty() {
            let text = if !unread.is_empty() {
                tr!(
                    "alnpdf-verdict-no-difference",
                    other = other,
                    stretch = stretch,
                    unread = unread
                )
            } else if wild_type {
                tr!(
                    "alnpdf-verdict-identical-wt",
                    subject = read_name,
                    stretch = stretch,
                    other = other
                )
            } else {
                tr!(
                    "alnpdf-verdict-identical",
                    subject = read_name,
                    stretch = stretch,
                    other = other
                )
            };
            return (text, Status::WildType);
        }
        let status = if self.sites.iter().any(|s| s.status == Status::Resistant) {
            Status::Resistant
        } else {
            Status::Variant
        };
        let read_name = if self.called.is_some() {
            read_name
        } else {
            tr!("alnpdf-subject-read")
        };
        let mut text = tr!(
            "alnpdf-verdict-differs",
            subject = read_name,
            stretch = stretch,
            other = other,
            differences = listed(&differences)
        );
        push_sentence(&mut text, &unread);
        (text, status)
    }

    /// For a read that runs past [`Self::called`]: what it shows there, which the verdict
    /// leaves out. `None` without a called region or when the read stays inside it.
    pub fn outside_note(&self) -> Option<String> {
        let (from, to) = self.called?;
        let (lo, hi) = self.covered;
        let parts: Vec<String> = [(lo, hi.min(from)), (lo.max(to), hi)]
            .into_iter()
            .filter(|(a, b)| a < b)
            .map(|(a, b)| {
                tr!(
                    "alnpdf-range",
                    from = self.numbering.number(a).to_string(),
                    to = self.numbering.number(b - 1).to_string()
                )
            })
            .collect();
        if parts.is_empty() {
            return None;
        }
        let other = self.labels[self.compare_row].as_str();
        let differences: Vec<&Difference> = self
            .differences
            .iter()
            .filter(|d| !self.is_called(d.start))
            .collect();
        let unread = unread_text(self.unread.iter().filter(|&&p| !self.is_called(p)).count());
        let shows = if differences.is_empty() {
            tr!("alnpdf-outside-identical", other = other)
        } else {
            tr!(
                "alnpdf-outside-differs",
                other = other,
                differences = listed(&differences)
            )
        };
        let mut text = tr!(
            "alnpdf-outside-called",
            ranges = parts.join(&format!(" {} ", tr!("alnpdf-and"))),
            shows = shows
        );
        push_sentence(&mut text, &unread);
        Some(text)
    }
}

/// `"2 bases unread (N)."`, or empty.
fn unread_text(n: usize) -> String {
    if n == 0 {
        String::new()
    } else {
        tr!("alnpdf-unread", count = n)
    }
}

/// `sentence` after `text`, with a space between them; nothing if it is empty.
fn push_sentence(text: &mut String, sentence: &str) {
    if !sentence.is_empty() {
        text.push(' ');
        text.push_str(sentence);
    }
}

/// `"2 positions: c.1A>G, c.5delG"`, at most 12 named.
fn listed(differences: &[&Difference]) -> String {
    const MAX_LISTED: usize = 12;
    let n = differences.len();
    let mut texts: Vec<String> = differences
        .iter()
        .take(MAX_LISTED)
        .map(|d| d.text.clone())
        .collect();
    if n > MAX_LISTED {
        let more: usize = n - MAX_LISTED;
        texts.push(tr!("alnpdf-and-more", count = more));
    }
    tr!("alnpdf-positions", count = n, list = texts.join(", "))
}

fn ungapped(seq: &[u8]) -> Vec<u8> {
    seq.iter()
        .filter(|&&b| b != b'-')
        .map(u8::to_ascii_uppercase)
        .collect()
}

/// The sequence of `accession` in a reference pool.
fn pool_sequence(pool: &RefPool, accession: &str) -> Option<Vec<u8>> {
    pool.iter()
        .find(|e| e.accession == accession)
        .map(|e| e.sequence.clone())
}

/// The full-length reference the catalogue calls of an NTM rrl/rrs read refer to.
fn catalogue_reference(
    hits: &[SeqIdHit],
    pool: &RefPool,
    has_calls: impl Fn(&SeqIdHit) -> bool,
    gene_name: &str,
) -> Option<Coordinates> {
    let hit = best_snp_hit(hits, has_calls)?;
    let gene = pool_sequence(pool, &hit.accession)?.to_ascii_uppercase();
    let gene_len = gene.len();
    let (seq, left) = with_amplicon_overhang(gene, &species_of(hit), hits, pool);
    let mut coords = Coordinates::whole_gene(
        format!("{} {}", hit.description, hit.accession),
        &tr!(
            "alnpdf-gene-of",
            gene = gene_name,
            species = hit.description.as_str()
        ),
        seq,
    );
    if coords.seq.len() > gene_len {
        coords.features[0].start = left;
        coords.features[0].end = left + gene_len;
        coords.calls_offset = left;
        if left > 0 {
            coords.numbering = Numbering::Offset { start: left };
        }
    }
    Some(coords)
}

/// Length of the exact anchors [`amplicon_overhang`] places an amplicon's ends with.
const OVERHANG_ANCHOR: usize = 25;
/// Most bases an amplicon may add at either end of a gene.
const MAX_OVERHANG: usize = 300;

/// The stretches of `amplicon` that run past the start and past the end of `gene`, placed by
/// the first and last [`OVERHANG_ANCHOR`]-mers of the amplicon found once in the gene, either
/// strand of the amplicon. Empty stretches when the gene covers the amplicon or no anchor fits.
pub(super) fn amplicon_overhang(gene: &[u8], amplicon: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let k = OVERHANG_ANCHOR;
    let once = |kmer: &[u8]| {
        let mut found = gene.windows(k).enumerate().filter(|(_, w)| *w == kmer);
        match (found.next(), found.next()) {
            (Some((g, _)), None) => Some(g),
            _ => None,
        }
    };
    for amplicon in [amplicon.to_ascii_uppercase(), reverse_complement(amplicon)] {
        if amplicon.len() < k || gene.len() < k {
            break;
        }
        let first =
            (0..=amplicon.len() - k).find_map(|i| once(&amplicon[i..i + k]).map(|g| (i, g)));
        let last = (k..=amplicon.len())
            .rev()
            .find_map(|j| once(&amplicon[j - k..j]).map(|g| (j, g + k)));
        let (Some((i, g)), Some((j, g_end))) = (first, last) else {
            continue;
        };
        let left = if i > g { &amplicon[..i - g] } else { &[][..] };
        let after = gene.len() - g_end;
        let right = if amplicon.len() - j > after {
            &amplicon[j + after..]
        } else {
            &[][..]
        };
        return (
            left[left.len().saturating_sub(MAX_OVERHANG)..].to_vec(),
            right[..right.len().min(MAX_OVERHANG)].to_vec(),
        );
    }
    (Vec::new(), Vec::new())
}

/// `gene` with the overhangs ([`amplicon_overhang`]) of the GTDB amplicons of `species` in
/// `pool` added, so the primers of a full-length reference cut short (some ntm-db genes)
/// bind it; the longest overhang at each end wins, from the read's own GTDB hits first.
/// `(sequence, bases added before the gene)`.
pub(super) fn with_amplicon_overhang(
    gene: Vec<u8>,
    species: &str,
    hits: &[SeqIdHit],
    pool: &RefPool,
) -> (Vec<u8>, usize) {
    let hit_accessions: Vec<&str> = hits
        .iter()
        .filter(|h| h.source == RefSource::Gtdb && species_of(h) == species)
        .map(|h| h.accession.as_str())
        .collect();
    let amplicons = pool.iter().filter(|e| {
        e.source() == RefSource::Gtdb
            && canonical_binomial(&e.description).unwrap_or_else(|| e.description.clone())
                == species
    });
    // The read's own genomes, else every genome of the species.
    let (own, other): (Vec<_>, Vec<_>) =
        amplicons.partition(|e| hit_accessions.contains(&e.accession.as_str()));
    let candidates = if own.is_empty() { other } else { own };
    let (mut left, mut right) = (Vec::new(), Vec::new());
    for entry in candidates {
        let (l, r) = amplicon_overhang(&gene, &entry.sequence);
        if l.len() > left.len() {
            left = l;
        }
        if r.len() > right.len() {
            right = r;
        }
    }
    let start = left.len();
    let mut seq = left;
    seq.extend_from_slice(&gene);
    seq.extend_from_slice(&right);
    (seq, start)
}

fn h37rv(fasta: &str, gene_name: &str) -> Coordinates {
    Coordinates::whole_gene(
        "M. tuberculosis H37Rv",
        &tr!("alnpdf-h37rv-numbering", gene = gene_name),
        parse_fasta_seq(fasta),
    )
}

fn coordinates(gene: Ab1Gene, hits: &[SeqIdHit]) -> Coordinates {
    match gene {
        // The whole erm41f2/erm41r2 amplicon, so the primers and the read's ends are on it.
        Ab1Gene::Erm41 => {
            let (seq, offset) = erm41::ERM41_AMPLICON_ABSCESSUS.clone();
            let end = offset + parse_fasta_seq(REF_ERM41_ABSCESSUS).len();
            Coordinates {
                label: format!("{DESC_ABSCESSUS} ATCC 19977"),
                gene_name: "erm(41)".to_string(),
                numbering: Numbering::Offset { start: offset },
                features: vec![Feature {
                    name: "erm(41)".to_string(),
                    start: offset,
                    end,
                    kind: FeatureKind::Gene,
                }],
                // The stretch `identify_sequence_erm41` calls on: the gene.
                called: Some((offset, end)),
                calls_offset: offset,
                seq,
            }
        }
        // The whole pncA-Ber amplicon, so the primers and the read's ends are on it.
        Ab1Gene::PncA => {
            let (seq, offset) = pnca::PNCA_AMPLICON_H37RV.clone();
            Coordinates {
                label: "M. tuberculosis H37Rv".to_string(),
                gene_name: tr!("alnpdf-pnca-numbering"),
                numbering: Numbering::Cds {
                    cds_start: offset + pnca::UPSTREAM_FLANK as usize,
                },
                features: vec![Feature {
                    name: "pncA".to_string(),
                    start: offset + pnca::UPSTREAM_FLANK as usize,
                    end: offset + pnca::PNCA_H37RV.len(),
                    kind: FeatureKind::Gene,
                }],
                // The stretch `identify_sequence_pnca` calls on: c.-50..c.561.
                called: Some((offset, offset + pnca::PNCA_H37RV.len())),
                calls_offset: offset,
                seq,
            }
        }
        Ab1Gene::RpoB(_) => {
            let mut c = h37rv(REF_RPOB_H37RV, "rpoB");
            c.features.push(Feature {
                name: tr!(
                    "alnpdf-rrdr-codons",
                    from = RRDR_CODONS.start().to_string(),
                    to = RRDR_CODONS.end().to_string()
                ),
                start: (RRDR_CODONS.start() - 1) * 3,
                end: RRDR_CODONS.end() * 3,
                kind: FeatureKind::Region,
            });
            c
        }
        // The whole gene (promoter flank + CDS), the frame the WHO catalogue numbers in: the
        // read and both primers of either amplicon sit on it.
        Ab1Gene::InhA => cds_gene(
            &inha::INHA_H37RV,
            inha::UPSTREAM_FLANK,
            810,
            "inhA",
            tr!("alnpdf-inha-numbering"),
        ),
        Ab1Gene::KatG => cds_gene(
            &katg::KATG_H37RV,
            katg::UPSTREAM_FLANK,
            2223,
            "katG",
            tr!("alnpdf-katg-numbering"),
        ),
        Ab1Gene::Rv0678 => cds_gene(
            &rv0678::RV0678_H37RV,
            rv0678::UPSTREAM_FLANK,
            498,
            "Rv0678",
            tr!("alnpdf-rv0678-numbering"),
        ),
        Ab1Gene::AtpE => cds_gene(
            &atpe::ATPE_H37RV,
            atpe::UPSTREAM_FLANK,
            246,
            "atpE",
            tr!("alnpdf-atpe-numbering"),
        ),
        Ab1Gene::EthA => cds_gene(
            &etha::ETHA_H37RV,
            etha::UPSTREAM_FLANK,
            1470,
            "ethA",
            tr!("alnpdf-etha-numbering"),
        ),
        Ab1Gene::Ddn => cds_gene(
            &ddn::DDN_H37RV,
            ddn::UPSTREAM_FLANK,
            456,
            "ddn",
            tr!("alnpdf-ddn-numbering"),
        ),
        Ab1Gene::EmbB => cds_gene(
            &embb::EMBB_H37RV,
            embb::UPSTREAM_FLANK,
            embb::CDS_LEN,
            "embB",
            tr!("alnpdf-embb-numbering"),
        ),
        Ab1Gene::GyrA => cds_gene(
            &gyra::GYRA_H37RV,
            gyra::UPSTREAM_FLANK,
            gyra::CDS_LEN,
            "gyrA",
            tr!("alnpdf-gyra-numbering"),
        ),
        Ab1Gene::RpsL => cds_gene(
            &rpsl::RPSL_H37RV,
            rpsl::UPSTREAM_FLANK,
            rpsl::CDS_LEN,
            "rpsL",
            tr!("alnpdf-rpsl-numbering"),
        ),
        Ab1Gene::TlyA => cds_gene(
            &tlya::TLYA_H37RV,
            tlya::UPSTREAM_FLANK,
            tlya::CDS_LEN,
            "tlyA",
            tr!("alnpdf-tlya-numbering"),
        ),
        Ab1Gene::Hsp65 => h37rv(REF_HSP65_H37RV, "hsp65 (groEL2)"),
        Ab1Gene::RrsMtb => h37rv(REF_RRS_H37RV, "rrs (16S rRNA)"),
        Ab1Gene::RrlMtb => h37rv(REF_RRL_H37RV, "rrl (23S rRNA)"),
        Ab1Gene::Rrl => catalogue_reference(
            hits,
            &rrl::RRL_REFS,
            |h| !h.rrl_snp_calls.is_empty(),
            "rrl (23S rRNA)",
        )
        .unwrap_or_else(|| h37rv(REF_RRL_H37RV, "rrl (23S rRNA)")),
        Ab1Gene::Rrs16S => catalogue_reference(
            hits,
            &rrs::RRS_REFS,
            |h| !h.rrs_snp_calls.is_empty(),
            "rrs (16S rRNA)",
        )
        .unwrap_or_else(|| h37rv(REF_RRS_H37RV, "rrs (16S rRNA)")),
        Ab1Gene::Rrs3End => catalogue_reference(
            hits,
            &rrs3end::RRS_REFS,
            |h| !h.rrs_snp_calls_3end.is_empty(),
            "rrs (16S rRNA)",
        )
        .unwrap_or_else(|| h37rv(REF_RRS_H37RV, "rrs (16S rRNA)")),
    }
}

/// Species of a hit, for one row per species.
fn species_of(hit: &SeqIdHit) -> String {
    canonical_binomial(&hit.description).unwrap_or_else(|| hit.description.clone())
}

fn row_label(hit: &SeqIdHit) -> String {
    format!("{} {}", hit.description, hit.accession)
}

/// The best hit of each species, best species first. A read of the *M. kansasii* complex
/// gets the complex's species only.
fn species_hits(hits: &[SeqIdHit]) -> Vec<&SeqIdHit> {
    let mut sorted: Vec<&SeqIdHit> = hits.iter().collect();
    sorted.sort_by(|a, b| {
        b.identity
            .total_cmp(&a.identity)
            .then_with(|| b.ref_span().cmp(&a.ref_span()))
    });
    let in_complex = |h: &&SeqIdHit| species_group(&h.description) == Some(KANSASII_COMPLEX);
    let complex = sorted.first().is_some_and(in_complex);
    if complex {
        sorted.retain(in_complex);
    }
    let mut seen = Vec::new();
    sorted.retain(|h| {
        let species = species_of(h);
        let new = !seen.contains(&species);
        seen.push(species);
        new
    });
    let close = sorted
        .iter()
        .filter(|h| h.identity >= MIN_SEQ_ID_IDENTITY)
        .count();
    sorted.truncate(close.max(1).min(if complex {
        MAX_COMPLEX_ROWS
    } else {
        MAX_SPECIES_ROWS
    }));
    sorted
}

/// The rows between the coordinate reference and the sample: `(label, sequence)`.
fn other_rows(gene: Ab1Gene, hits: &[SeqIdHit]) -> Vec<(String, Vec<u8>)> {
    match gene {
        Ab1Gene::Erm41 => vec![
            (
                format!("{DESC_BOLLETII} CIP 108541"),
                parse_fasta_seq(REF_ERM41_BOLLETII),
            ),
            (
                format!("{DESC_MASSILIENSE} CCUG 48898"),
                parse_fasta_seq(REF_ERM41_MASSILENSE),
            ),
        ],
        Ab1Gene::Hsp65 | Ab1Gene::Rrs16S | Ab1Gene::Rrl | Ab1Gene::RpoB(RpoBRegion::Ntm) => {
            species_hits(hits)
                .into_iter()
                .map(|h| (row_label(h), ungapped(&h.aligned_ref)))
                .collect()
        }
        // The two species position 1248 separates.
        Ab1Gene::Rrs3End => ["marinum", "ulcerans"]
            .iter()
            .filter_map(|epithet| {
                hits.iter()
                    .filter(|h| species_of(h).ends_with(epithet))
                    .max_by(|a, b| {
                        a.identity
                            .total_cmp(&b.identity)
                            .then_with(|| a.ref_span().cmp(&b.ref_span()))
                    })
            })
            .map(|h| (row_label(h), ungapped(&h.aligned_ref)))
            .collect(),
        Ab1Gene::PncA
        | Ab1Gene::InhA
        | Ab1Gene::KatG
        | Ab1Gene::Rv0678
        | Ab1Gene::AtpE
        | Ab1Gene::EthA
        | Ab1Gene::Ddn
        | Ab1Gene::EmbB
        | Ab1Gene::GyrA
        | Ab1Gene::RpsL
        | Ab1Gene::TlyA
        | Ab1Gene::RpoB(_)
        | Ab1Gene::RrsMtb
        | Ab1Gene::RrlMtb => Vec::new(),
    }
}

/// Status of a catalogue site with a single read base.
fn base_status(query: Option<u8>, wt: u8, resistant: bool, deleted: bool) -> Status {
    match query {
        _ if resistant => Status::Resistant,
        Some(b) if b.eq_ignore_ascii_case(&wt) => Status::WildType,
        Some(b) if b.eq_ignore_ascii_case(&b'N') => Status::NotRead,
        Some(_) => Status::Variant,
        None if deleted => Status::Variant,
        None => Status::NotRead,
    }
}

/// `E.coli A2058 wt`, `E.coli A2058G R`, ...
fn catalogue_label(site: &str, query: Option<u8>, status: Status, deleted: bool) -> String {
    let base = query.map_or(String::new(), |b| (b as char).to_string());
    match status {
        Status::Resistant => format!("{site}{base} R"),
        Status::WildType | Status::Marker => format!("{site} wt"),
        Status::Variant if deleted => format!("{site}del"),
        Status::Variant => format!("{site}{base}"),
        Status::NotRead => format!("{site}?"),
    }
}

fn or_wild_type(tag: String, status: Status) -> String {
    match status {
        Status::WildType => tr!("alnpdf-wild-type"),
        Status::NotRead => tr!("alnpdf-not-read"),
        _ => tag,
    }
}

fn erm41_sites(model: &Model, hits: &[SeqIdHit]) -> Vec<Site> {
    let Some(top) = hits.first() else {
        return Vec::new();
    };
    // Calls are placed on the gene, which starts at this index of the PDF's reference.
    let offset = erm41::ERM41_AMPLICON_ABSCESSUS.1;
    let massiliense = top.description == DESC_MASSILIENSE;
    let susceptible = |base: &str| tr!("alnpdf-erm41-susceptible", base = base);
    let (mut status, mut note) = match top.erm41_position_28_opt {
        Some(Erm41Position28::T28) => (Status::Resistant, tr!("alnpdf-erm41-t28")),
        Some(Erm41Position28::C28) => (Status::WildType, susceptible("C")),
        Some(Erm41Position28::G28) => (Status::WildType, susceptible("G")),
        Some(Erm41Position28::A28) => (Status::WildType, susceptible("A")),
        Some(Erm41Position28::MixedT28) => (Status::Variant, tr!("alnpdf-erm41-mixed-t28")),
        Some(Erm41Position28::Undetermined) | None => {
            (Status::NotRead, tr!("alnpdf-erm41-28-not-read"))
        }
    };
    if massiliense {
        status = Status::Marker;
        note = tr!("alnpdf-erm41-massiliense");
    }
    let label = match top.erm41_position_28_opt {
        Some(
            p @ (Erm41Position28::T28
            | Erm41Position28::C28
            | Erm41Position28::G28
            | Erm41Position28::A28),
        ) => p.to_string(),
        // The anchors of the call carry massiliense variants, so show the aligned base.
        _ if massiliense => {
            let base = model.sample_at(&Site {
                start: offset + 27,
                end: offset + 28,
                label: String::new(),
                status,
                note: String::new(),
            });
            format!("{base}28")
        }
        _ => tr!("alnpdf-erm41-pos-28"),
    };
    let mut sites = vec![Site {
        start: offset + 27,
        end: offset + 28,
        label,
        status,
        note,
    }];
    let loss_of_function = tr!("alnpdf-loss-of-function");
    sites.extend(top.erm41_snp_calls.iter().map(|c| {
        let name = c
            .lof_alts
            .values()
            .next()
            .map_or_else(|| c.call_tag_in(Lang::app()), |(label, _)| label.clone());
        let status = match c.query_base {
            _ if c.is_lof => Status::Variant,
            None => Status::NotRead,
            Some(b) if b.eq_ignore_ascii_case(&c.wt_base) => Status::WildType,
            Some(_) => Status::Variant,
        };
        let note = if c.in_primer {
            c.call_tag_in(Lang::app())
        } else {
            or_wild_type(c.call_tag_in(Lang::app()), status)
        };
        Site {
            start: offset + c.ref_pos,
            end: offset + c.ref_pos + 1,
            label: if c.is_lof {
                format!("{name} ({loss_of_function})")
            } else if status == Status::WildType {
                format!("{name} wt")
            } else {
                format!("{name} ?")
            },
            status,
            note: format!("{name} ({loss_of_function}): {note}"),
        }
    }));
    sites
}

/// Read bases at *E. coli* positions on H37Rv, for a species without a catalogue.
fn uncatalogued_sites(
    model: &Model,
    positions: &[(usize, usize)], // (E. coli, H37Rv), both 1-based
    reference: &[u8],
) -> Vec<Site> {
    positions
        .iter()
        .map(|&(ecoli, pos)| {
            let index = pos - 1;
            let wt = reference.get(index).copied().unwrap_or(b'N') as char;
            let mut site = Site {
                start: index,
                end: index + 1,
                label: String::new(),
                status: Status::NotRead,
                note: tr!("alnpdf-no-catalogue"),
            };
            let read = model.sample_at(&site);
            if !read.is_empty() {
                site.status = if read.starts_with(wt) {
                    Status::WildType
                } else {
                    Status::Variant
                };
            }
            site.label = format!(
                "E.coli {ecoli}: {}",
                if read.is_empty() { "?" } else { &read }
            );
            site
        })
        .collect()
}

/// The 16S aminoglycoside positions on H37Rv, for a species without a catalogue.
fn aminoglycoside_sites(model: &Model, reference: &[u8]) -> Vec<Site> {
    let positions = [1406, 1408, 1409].map(|e| (e, e - RRS_ECOLI_MINUS_H37RV));
    uncatalogued_sites(model, &positions, reference)
}

/// `offset`: [`Coordinates::calls_offset`].
fn rrl_sites(model: &Model, hits: &[SeqIdHit], reference: &[u8], offset: usize) -> Vec<Site> {
    let Some(hit) = best_snp_hit(hits, |h| !h.rrl_snp_calls.is_empty()) else {
        let positions = [2058, 2059].map(|e| (e, e + RRL_H37RV_MINUS_ECOLI));
        return uncatalogued_sites(model, &positions, reference);
    };
    hit.rrl_snp_calls
        .iter()
        .map(|c| {
            let name = c
                .resistance_bases
                .values()
                .find_map(|(_, nom)| ecoli_prefix(nom))
                .map_or_else(
                    || format!("{}{}", c.wt_base as char, c.ref_pos + 1),
                    |p| format!("E.coli {p}"),
                );
            let status = base_status(c.query_base, c.wt_base, c.resistance_alt().is_some(), false);
            Site {
                start: offset + c.ref_pos,
                end: offset + c.ref_pos + 1,
                label: catalogue_label(&name, c.query_base, status, false),
                status,
                note: or_wild_type(c.call_tag_in(Lang::app()), status),
            }
        })
        .collect()
}

/// `offset`: [`Coordinates::calls_offset`].
fn rrs_sites(calls: &[rrs::RrsSnpCall], offset: usize) -> Vec<Site> {
    calls
        .iter()
        .map(|c| {
            let name = c
                .resistance_bases
                .values()
                .find_map(|(_, nom)| ecoli_prefix(nom))
                .map_or_else(
                    || format!("{}{}", c.wt_base as char, c.ref_pos + 1),
                    |p| format!("E.coli {p}"),
                );
            let status = base_status(
                c.query_base,
                c.wt_base,
                c.resistance_alt().is_some(),
                c.deleted,
            );
            Site {
                start: offset + c.ref_pos,
                end: offset + c.ref_pos + 1,
                label: catalogue_label(&name, c.query_base, status, c.deleted),
                status,
                note: or_wild_type(c.call_tag_in(Lang::app()), status),
            }
        })
        .collect()
}

/// The species marker between two anchors of the read, as a site of the reference.
fn anchor_site(model: &Model, left: &[u8], right: &[u8]) -> Option<(usize, u8)> {
    // The read is in the reference's orientation, so only a forward match is meaningful.
    let (index, false) = find_base_between_anchors_tolerant(&model.read, left, right)? else {
        return None;
    };
    let sample = model.matrix.rows.last()?;
    let column = sample
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b != UNCOVERED && b != b'-')
        .nth(index)?
        .0;
    Some((model.matrix.ref_pos[column]?, model.read[index]))
}

/// Where [`pnca::PNCA_H37RV`], on which the calls are placed, starts in the PDF's reference.
fn pnca_offset() -> usize {
    pnca::PNCA_AMPLICON_H37RV.1
}

/// The coordinate reference of a WHO-catalogue coding gene: the whole gene as the catalogue
/// numbers it, promoter flank included, with the CDS as its one feature.
fn cds_gene(
    reference: &[u8],
    flank: usize,
    cds_len: usize,
    gene: &str,
    gene_name: String,
) -> Coordinates {
    Coordinates {
        label: "M. tuberculosis H37Rv".to_string(),
        gene_name,
        numbering: Numbering::Cds { cds_start: flank },
        features: vec![Feature {
            name: gene.to_string(),
            start: flank,
            end: flank + cds_len,
            kind: FeatureKind::Gene,
        }],
        // Every catalogued position: the promoter flank and the CDS, not a downstream flank.
        called: Some((0, flank + cds_len)),
        calls_offset: 0,
        seq: reference.to_vec(),
    }
}

/// The sites of one coding gene's calls, whose reference positions start at `offset` in the
/// PDF's coordinate reference.
fn cds_sites(calls: &[CdsSnpCall], offset: usize) -> Vec<Site> {
    calls
        .iter()
        .filter(|c| c.has_tag())
        .map(|c| {
            let len = match &c.kind {
                PncaCallKind::Nucleotide { .. } => 1,
                PncaCallKind::Codon { .. } => 3,
                PncaCallKind::Indel {
                    deletion, bases, ..
                } => {
                    if *deletion {
                        bases.len()
                    } else {
                        1
                    }
                }
            };
            let status = if c.is_resistant() {
                Status::Resistant
            } else {
                Status::Variant
            };
            Site {
                start: offset + c.ref_pos,
                end: offset + c.ref_pos + len,
                label: format!(
                    "{}{}",
                    c.site_label(),
                    if status == Status::Resistant {
                        " R"
                    } else {
                        ""
                    }
                ),
                status,
                note: c.call_tag_in(Lang::app()),
            }
        })
        .collect()
}

/// Every catalogued substitution site of the top hit with an allele graded "Assoc w R" or
/// "Assoc w R - Interim" (the grades the verdict calls resistant at), whether the read reaches
/// it or not. Indels, changes at unlisted positions and changes at sites graded only uncertain
/// or not associated are [`Site`]s, not catalogue sites.
fn pnca_catalogue(hits: &[SeqIdHit]) -> Vec<CatalogueSite> {
    let Some(top) = hits.first() else {
        return Vec::new();
    };
    let mut sites: Vec<CatalogueSite> = top
        .pnca_snp_calls
        .iter()
        .filter(|c| c.has_resistance_grade())
        .filter_map(|c| {
            let (label, read) = match &c.kind {
                PncaCallKind::Nucleotide {
                    wt_base,
                    query_base,
                } => (
                    format!(
                        "c.{}{}",
                        pnca::ref_idx_to_nt_pos(c.ref_pos)?,
                        *wt_base as char
                    ),
                    query_base.map(|b| (b as char).to_string()),
                ),
                PncaCallKind::Codon {
                    codon,
                    wt_aa,
                    query_aa,
                    ..
                } => (format!("p.{wt_aa}{codon}"), query_aa.clone()),
                PncaCallKind::Indel { .. } => return None,
            };
            let status = match (&read, pnca::is_susceptible_pnca(std::slice::from_ref(c))) {
                (None, _) => Status::NotRead,
                (_, Some(false)) => Status::Resistant,
                (_, Some(true)) => Status::WildType,
                (_, None) => Status::Variant,
            };
            Some(CatalogueSite {
                start: pnca_offset() + c.ref_pos,
                label,
                read: read.unwrap_or_default(),
                status,
            })
        })
        .collect();
    sites.sort_by_key(|s| s.start);
    sites
}

/// The row other than the sample that the read differs least from. Columns the row doesn't
/// reach count as differences, so a short row isn't preferred for being short. With a
/// [`Model::called`] region only its columns count: the other rows may be the gene alone
/// (erm(41)), and the flanks the reference adds must not count against them.
fn closest_row(model: &Model) -> usize {
    let sample = model.labels.len() - 1;
    let read = model.row(sample);
    // Whether each column is in the called region; an insertion column goes with the base
    // before it.
    let called: Vec<bool> = model
        .matrix
        .ref_pos
        .iter()
        .scan(None, |last, p| {
            *last = p.or(*last);
            Some(last.map_or(model.called.is_none(), |p| model.is_called(p)))
        })
        .collect();
    (0..sample)
        .min_by_key(|&i| {
            read.iter()
                .zip(model.row(i))
                .zip(&called)
                .filter(|&((&s, &o), &called)| called && s != UNCOVERED && s != o)
                .count()
        })
        .unwrap_or(0)
}

/// Where `sample` differs from `other` (rows of `matrix`), and the reference indices of the
/// sample's `N` bases. A base of `other` that isn't A, C, G or T is not compared.
fn read_differences(
    matrix: &Matrix,
    sample: &[u8],
    other: &[u8],
    numbering: Numbering,
) -> (Vec<Difference>, Vec<usize>) {
    // Reference index of each column; an insertion column takes the one of the base before it.
    let anchor: Vec<usize> = matrix
        .ref_pos
        .iter()
        .scan(0, |last, p| {
            *last = p.unwrap_or(*last);
            Some(*last)
        })
        .collect();
    let name = |p: usize| numbering.name(p);
    let mut differences = Vec::new();
    let mut unread = Vec::new();
    let mut c = 0;
    while c < matrix.len() {
        let (s, o) = (sample[c], other[c]);
        if s == UNCOVERED || o == UNCOVERED || s == o {
            c += 1;
            continue;
        }
        let pos = anchor[c];
        if s == b'-' || o == b'-' {
            let deletion = s == b'-';
            let mut bases = String::new();
            let mut last = pos;
            while c < matrix.len() {
                let (s, o) = (sample[c], other[c]);
                if s == b'-' && o == b'-' {
                    c += 1;
                    continue;
                }
                let in_run = if deletion {
                    s == b'-' && o != UNCOVERED
                } else {
                    o == b'-' && s != UNCOVERED
                };
                if !in_run {
                    break;
                }
                bases.push(char::from(if deletion { o } else { s }));
                last = anchor[c];
                c += 1;
            }
            let (text, end) = if !deletion {
                (
                    format!("{}_{}ins{bases}", name(pos), name(pos + 1)),
                    pos + 1,
                )
            } else if bases.len() == 1 {
                (format!("{}del{bases}", name(pos)), pos + 1)
            } else {
                (format!("{}_{}del{bases}", name(pos), name(last)), last + 1)
            };
            differences.push(Difference {
                start: pos,
                end,
                text,
                kind: DifferenceKind::Indel,
            });
            continue;
        }
        c += 1;
        if s == b'N' {
            unread.push(pos);
            continue;
        }
        if !b"ACGT".contains(&o) {
            continue;
        }
        let mixed = !b"ACGT".contains(&s);
        differences.push(Difference {
            start: pos,
            end: pos + 1,
            text: format!(
                "{}{}>{}{}",
                name(pos),
                o as char,
                s as char,
                if mixed {
                    format!(" ({})", tr!("alnpdf-mixed"))
                } else {
                    String::new()
                }
            ),
            kind: if mixed {
                DifferenceKind::Mixed
            } else {
                DifferenceKind::Substitution
            },
        });
    }
    (differences, unread)
}

/// Coverage and differences of the read per annotated feature.
fn region_summaries(model: &Model) -> Vec<RegionSummary> {
    let (lo, hi) = model.covered;
    model
        .features
        .iter()
        .map(|f| {
            let (from, to) = (lo.max(f.start), hi.min(f.end));
            let read = (from < to).then_some((from, to));
            let inside = |p: usize| (f.start..f.end).contains(&p);
            let differences = model.differences.iter().filter(|d| inside(d.start)).count();
            let unread = model.unread.iter().filter(|&&p| inside(p)).count();
            let resistant = model
                .sites
                .iter()
                .any(|s| s.status == Status::Resistant && s.start < f.end && f.start < s.end);
            let status = if read.is_none() {
                Status::NotRead
            } else if resistant {
                Status::Resistant
            } else if differences > 0 {
                Status::Variant
            } else {
                Status::WildType
            };
            RegionSummary {
                name: f.name.clone(),
                start: f.start,
                end: f.end,
                read,
                differences,
                unread,
                status,
            }
        })
        .collect()
}

/// Every variant, plus the catalogued codons outside the RRDR whatever they show.
fn rpob_sites(hits: &[SeqIdHit]) -> Vec<Site> {
    let Some(top) = hits.first() else {
        return Vec::new();
    };
    top.rpob_snp_calls
        .iter()
        .filter_map(|c| {
            let tag = c.call_tag_in(Lang::app());
            let (len, outside_rrdr, query) = match &c.kind {
                RpobCallKind::Codon {
                    codon, query_aa, ..
                } => (3, !RRDR_CODONS.contains(codon), query_aa.is_some()),
                RpobCallKind::RrdrIndel {
                    deletion, bases, ..
                } => (if *deletion { bases.len() } else { 1 }, false, true),
            };
            if tag.is_empty() && !outside_rrdr {
                return None;
            }
            let status = if !query {
                Status::NotRead
            } else if tag.is_empty() {
                Status::WildType
            } else if is_susceptible_rpob(std::slice::from_ref(c)) == Some(false) {
                Status::Resistant
            } else {
                Status::Variant
            };
            let label = match status {
                Status::Resistant => format!("{} R", c.site_label()),
                Status::WildType => format!("{} wt", c.site_label()),
                _ => c.site_label(),
            };
            Some(Site {
                start: c.ref_pos,
                end: c.ref_pos + len,
                label,
                status,
                note: or_wild_type(tag, status),
            })
        })
        .collect()
}

/// `offset`: [`Coordinates::calls_offset`].
fn sites(
    gene: Ab1Gene,
    model: &Model,
    hits: &[SeqIdHit],
    reference: &[u8],
    offset: usize,
) -> Vec<Site> {
    let Some(top) = hits.first() else {
        return Vec::new();
    };
    let mut sites = match gene {
        Ab1Gene::Erm41 => erm41_sites(model, hits),
        Ab1Gene::PncA => cds_sites(&top.pnca_snp_calls, pnca_offset()),
        Ab1Gene::InhA => cds_sites(&top.inha_snp_calls, 0),
        Ab1Gene::KatG => cds_sites(&top.katg_snp_calls, 0),
        Ab1Gene::Rv0678 => cds_sites(&top.rv0678_snp_calls, 0),
        Ab1Gene::AtpE => cds_sites(&top.atpe_snp_calls, 0),
        Ab1Gene::EthA => cds_sites(&top.etha_snp_calls, 0),
        Ab1Gene::Ddn => cds_sites(&top.ddn_snp_calls, 0),
        Ab1Gene::EmbB => cds_sites(&top.embb_snp_calls, 0),
        Ab1Gene::GyrA => cds_sites(&top.gyra_snp_calls, 0),
        Ab1Gene::RpsL => cds_sites(&top.rpsl_snp_calls, 0),
        Ab1Gene::TlyA => cds_sites(&top.tlya_snp_calls, 0),
        Ab1Gene::RpoB(RpoBRegion::Ntm) | Ab1Gene::Hsp65 => Vec::new(),
        Ab1Gene::RpoB(_) => rpob_sites(hits),
        Ab1Gene::Rrl => rrl_sites(model, hits, reference, offset),
        Ab1Gene::Rrs16S => {
            let mut sites = match best_snp_hit(hits, |h| !h.rrs_snp_calls.is_empty()) {
                Some(hit) => rrs_sites(&hit.rrs_snp_calls, offset),
                None => aminoglycoside_sites(model, reference),
            };
            if is_m_intracellulare(&top.description)
                && let Some((pos, base)) = anchor_site(model, RRS403_ANCHOR_L, RRS403_ANCHOR_R)
            {
                let meaning = match base {
                    b'T' => tr!("alnpdf-sig403-t"),
                    b'C' => tr!("alnpdf-sig403-c"),
                    _ => tr!("alnpdf-sig403-other"),
                };
                sites.push(Site {
                    start: pos,
                    end: pos + 1,
                    label: tr!(
                        "alnpdf-signature",
                        position = "403",
                        base = (base as char).to_string()
                    ),
                    status: Status::Marker,
                    note: tr!("alnpdf-sig403-note", meaning = meaning),
                });
            }
            sites
        }
        Ab1Gene::Rrs3End => {
            let mut sites = match best_snp_hit(hits, |h| !h.rrs_snp_calls_3end.is_empty()) {
                Some(hit) => rrs_sites(&hit.rrs_snp_calls_3end, offset),
                None => aminoglycoside_sites(model, reference),
            };
            if let Some((pos, base)) = anchor_site(model, RRS3END_ANCHOR_L, RRS3END_ANCHOR_R) {
                let meaning = match base {
                    b'A' => tr!("alnpdf-sig1248-a"),
                    b'G' => tr!("alnpdf-sig1248-g"),
                    _ => tr!("alnpdf-sig1248-other"),
                };
                sites.push(Site {
                    start: pos,
                    end: pos + 1,
                    label: tr!(
                        "alnpdf-signature",
                        position = "1248",
                        base = (base as char).to_string()
                    ),
                    status: Status::Marker,
                    note: tr!("alnpdf-sig1248-note", meaning = meaning),
                });
            }
            sites
        }
        Ab1Gene::RrsMtb => top
            .rrs_mtb_snp_calls
            .iter()
            .map(|c| {
                let name = format!("{}{}", c.wt_base as char, c.ref_pos + 1);
                let status = base_status(
                    c.query_base,
                    c.wt_base,
                    c.resistance_alt().is_some(),
                    c.deleted,
                );
                Site {
                    start: c.ref_pos,
                    end: c.ref_pos + 1,
                    label: catalogue_label(&name, c.query_base, status, c.deleted),
                    status,
                    note: or_wild_type(c.call_tag_in(Lang::app()), status),
                }
            })
            .collect(),
        Ab1Gene::RrlMtb => top
            .rrl_mtb_snp_calls
            .iter()
            .map(|c| {
                let name = format!("{}{}", c.wt_base as char, c.ref_pos + 1);
                let status = if c.insertion_t {
                    Status::Resistant
                } else {
                    base_status(
                        c.query_base,
                        c.wt_base,
                        c.resistance_alt().is_some(),
                        c.deleted,
                    )
                };
                Site {
                    start: c.ref_pos,
                    end: c.ref_pos + 1,
                    label: catalogue_label(&name, c.query_base, status, c.deleted),
                    status,
                    note: or_wild_type(c.call_tag_in(Lang::app()), status),
                }
            })
            .collect(),
    };
    sites.sort_by_key(|s| (s.start, s.end));
    sites
}

/// Builds the model of one read from its alignment hits (best first), or says why not.
/// `query` is the read as the analysis got it (Q20-trimmed basecalls): every read is drawn from
/// it whole, since the hits' alignments end where their reference does (short amplicon
/// references, [`pnca::identify_sequence_pnca`]'s cut to c.-50..c.561,
/// [`erm41::identify_sequence_erm41`]'s to the gene) or where the ends were trimmed. The
/// alignment window spans the read, the amplicon it comes from ([`locate_amplicon`]) and
/// its sequencing primer.
pub(crate) fn build(
    gene: Ab1Gene,
    sample_label: &str,
    hits: &[SeqIdHit],
    query: Option<&[u8]>,
    primer: Option<&Primer>,
) -> Result<Model, String> {
    // The longest aligned stretch of any hit is the read; short references cut it.
    let aligned = hits
        .iter()
        .map(|h| ungapped(&h.aligned_query))
        .max_by_key(Vec::len)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| tr!("alnpdf-no-match"))?;
    let read = match query {
        Some(q) if q.len() > aligned.len() => q.to_ascii_uppercase(),
        _ => aligned,
    };
    let coords = coordinates(gene, hits);
    // IUPAC-aware like the analysis when `set_iupac_alignment` is on.
    let scoring = if gene == Ab1Gene::Erm41 {
        Scoring::LONG_DELETIONS
    } else {
        Scoring::STANDARD
    }
    .with_current_iupac();
    let sample = Placed::align(&read, &coords.seq, scoring)
        .ok_or_else(|| tr!("alnpdf-no-align", reference = coords.label.as_str()))?;

    let others: Vec<(String, Placed)> = other_rows(gene, hits)
        .into_iter()
        .filter_map(|(label, seq)| Some((label, Placed::align(&seq, &coords.seq, scoring)?)))
        .collect();
    let mut placed: Vec<&Placed> = others.iter().map(|(_, p)| p).collect();
    placed.push(&sample);

    let read_stretch = (sample.start, sample.end);
    let amplicon = locate_amplicon(&coords.seq, gene, read_stretch, primer);
    let (primer, primer_note) = match primer.map(|p| (p, p.sequence())) {
        None => (None, None),
        Some((_, None)) => (None, Some(tr!("alnpdf-primer-no-sequence"))),
        Some((p, Some(seq))) => match locate_primer(&coords.seq, seq, read_stretch) {
            None => (
                None,
                Some(tr!(
                    "alnpdf-primer-no-bind",
                    reference = coords.label.as_str()
                )),
            ),
            Some((start, end, reverse, mismatches)) => (
                Some(PrimerSite {
                    name: p.name.clone(),
                    start,
                    end,
                    reverse,
                    mismatches,
                    in_alignment: gap(start, end, read_stretch) <= PRIMER_SLACK
                        || amplicon.as_ref().is_some_and(|a| {
                            let (lo, hi) = a.span();
                            lo <= start && end <= hi
                        }),
                }),
                None,
            ),
        },
    };
    let (mut lo, mut hi) = read_stretch;
    if let Some(p) = primer.as_ref().filter(|p| p.in_alignment) {
        (lo, hi) = (lo.min(p.start), hi.max(p.end));
    }
    if let Some((from, to)) = amplicon.as_ref().map(AmpliconSite::span) {
        (lo, hi) = (lo.min(from), hi.max(to));
    }
    let matrix = Matrix::build(&coords.seq, lo, hi, &placed);

    let mut labels = vec![coords.label.clone()];
    labels.extend(others.iter().map(|(l, _)| l.clone()));
    labels.push(sample_label.to_string());

    let labels_len = labels.len();
    let mut model = Model {
        gene_name: coords.gene_name,
        ref_len: coords.seq.len(),
        numbering: coords.numbering,
        features: coords.features,
        labels,
        matrix,
        covered: (sample.start, sample.end),
        identity: sample.identity,
        sites: Vec::new(),
        read: sample.sequence(),
        baseline: match gene {
            Ab1Gene::Hsp65
            | Ab1Gene::RpoB(RpoBRegion::Ntm)
            | Ab1Gene::Rrs16S
            | Ab1Gene::Rrs3End => labels_len - 1,
            _ => 0,
        },
        no_sites_note: match gene {
            Ab1Gene::PncA => tr!("alnpdf-no-sites-pnca"),
            Ab1Gene::RpoB(RpoBRegion::Ntm) | Ab1Gene::Hsp65 => tr!("alnpdf-no-sites-defined"),
            _ => tr!("alnpdf-no-sites"),
        },
        compare_row: 0,
        differences: Vec::new(),
        called: coords.called,
        unread: Vec::new(),
        regions: Vec::new(),
        catalogue: Vec::new(),
        primer,
        primer_note,
        amplicon,
        // Re-derived from the same hits rather than read from the record, which the PDF
        // builder does not have: it agrees with `SampleSusceptibilityRecord::cut_sites` as
        // long as the caller passes the record's hits, whose order `retain_cacheable` keeps.
        cut_sites: crate::batch::cut_catalogue_sites(
            Some(gene),
            hits,
            &crate::batch::susceptibility_from_hits(hits).1,
        ),
    };
    model.sites = sites(gene, &model, hits, &coords.seq, coords.calls_offset);
    model.compare_row = closest_row(&model);
    let (differences, unread) = read_differences(
        &model.matrix,
        model.row(labels_len - 1),
        model.row(model.compare_row),
        model.numbering,
    );
    model.differences = differences;
    model.unread = unread;
    model.regions = region_summaries(&model);
    if gene == Ab1Gene::PncA {
        model.catalogue = pnca_catalogue(hits);
    }
    Ok(model)
}
