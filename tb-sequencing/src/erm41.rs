//! erm(41) for the *M. abscessus* complex: subspecies identification and macrolide resistance
//! calls ([`identify_sequence_erm41`]).
//!
//! erm(41) confers inducible macrolide (clarithromycin/azithromycin) resistance unless it has
//! been inactivated. Two independent lines of evidence feed [`is_susceptible_erm41`]:
//!
//! - **Position 28** ([`Erm41Position28`]): a single well-known codon whose base alone predicts
//!   function — C28/G28/A28 are susceptible, T28 is the classic inducible-resistance allele.
//! - **Loss-of-function SNPs** ([`Erm41LofCall`]): amino-acid substitutions that TBProfiler's
//!   ntm-db catalogue annotates as knocking erm(41) out (`p.<Wt><pos><Alt>` rows, stop codons
//!   included), which override position 28 and force susceptibility. A call needs the read's
//!   whole codon to translate to the catalogued amino acid, not just one matching base.
//!
//! Loss-of-function positions are *M. abscessus* (ATCC 19977) reference coordinates, and every
//! read is checked on its alignment to that reference, whichever subspecies it matches best.
//! Sites inside a primer binding region can't be tested: the amplicon carries the primer's base
//! there whatever the genome has.

use super::{ERM41_ANCHOR_L, ERM41_ANCHOR_R, ERM41_FWD_END, ERM41_FWD_START};
use super::{
    GappedAlignment, SeqIdHit, align_to_ref, base_at_ref_pos, parse_fasta_seq, trim_alignment_ends,
};
use super::{iupac_bases, reverse_complement};
use crate::fl_in;
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

/// One catalogued loss-of-function amino-acid change reachable from a reference base.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LofAlt {
    /// HGVS protein annotation as written in the catalogue, e.g. `"p.Arg7*"`.
    label: String,
    /// The catalogue's `drug` column (a label only; it doesn't affect the verdict).
    drug: Option<String>,
    /// One-letter amino acid (or `*`) the codon must translate to.
    target_aa: u8,
}

/// One reference base where a single substitution gives a catalogued loss-of-function change.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LofSite {
    /// The reference base.
    wt_base: u8,
    /// 0-based reference index of the first base of the codon holding this base.
    codon_start: usize,
    /// Alt base → the change it gives.
    alts: BTreeMap<u8, LofAlt>,
    /// The base lies in a primer binding region, so a read can't show the mutation.
    in_primer: bool,
}

/// Loss-of-function sites keyed by 0-based position in the *M. abscessus* erm(41) reference.
type Erm41LofSnpMap = BTreeMap<usize, LofSite>;

/// The base observed at erm(41) codon position 28, the single site that predicts macrolide
/// susceptibility on its own (see [module docs](self)).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Erm41Position28 {
    /// Cytosine — susceptible reference allele in some strains.
    C28,
    /// Thymine — inducible macrolide resistance (ATCC 19977 type).
    T28,
    /// Guanine — susceptible.
    G28,
    /// Adenine — susceptible.
    A28,
    /// Both anchors were found but the base between them is not A, C, G or T (e.g. an `N`
    /// basecall). Item metadata also shows a missing call (anchors not found) as `Undetermined`.
    Undetermined,
    /// A mixed basecall that includes T (e.g. `Y` = C/T): no verdict, but a warning.
    MixedT28,
}

impl std::fmt::Display for Erm41Position28 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::C28 => write!(f, "C28"),
            Self::T28 => write!(f, "T28"),
            Self::G28 => write!(f, "G28"),
            Self::A28 => write!(f, "A28"),
            Self::Undetermined => write!(f, "Position 28 undetermined"),
            Self::MixedT28 => write!(f, "Position 28 mixed, includes T"),
        }
    }
}

impl Erm41Position28 {
    /// The call as the preview and the PDFs show it, in `lang`. [`Display`](std::fmt::Display)
    /// is the English one the CSV report writes.
    #[must_use]
    pub fn label(&self, lang: Lang) -> String {
        match self {
            Self::Undetermined => fl_in!(lang, "call-position-undetermined", position = "28"),
            Self::MixedT28 => fl_in!(lang, "call-erm41-position-mixed-t"),
            _ => self.to_string(),
        }
    }
}

/// Returns susceptibility for an erm(41) call given the observed loss-of-function variant calls.
///
/// Returns `Some(true)` if any call is a loss-of-function change ([`Erm41LofCall::is_lof`]) — a
/// single one is sufficient to render erm(41) non-functional, making the organism susceptible.
/// Otherwise delegates to `pos_opt.is_susceptible()`, preserving `None` for ambiguous,
/// undetermined, or absent positions. `pos_opt: None` (anchor not found) still allows
/// loss-of-function variants to return `Some(true)`.
pub fn is_susceptible_erm41(
    pos_opt: Option<&Erm41Position28>,
    snp_calls: &[Erm41LofCall],
) -> Option<bool> {
    is_susceptible_erm41_by_lof_snps(snp_calls).or_else(|| pos_opt.and_then(|p| p.is_susceptible()))
}

/// Returns `Some(true)` if any call is a loss-of-function change (erm(41) inactivated →
/// susceptible), or `None` if there is none.
pub fn is_susceptible_erm41_by_lof_snps(snp_calls: &[Erm41LofCall]) -> Option<bool> {
    snp_calls.iter().any(|c| c.is_lof).then_some(true)
}

/// All erm(41) susceptibility evidence for one sample, ready for UI display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Erm41SusceptibilityCalls {
    /// Position 28 call, or `None` if the anchor wasn't found in any read.
    pub position_28: Option<Erm41Position28>,
    /// Every known loss-of-function SNP position, with whatever base (if any) was observed.
    pub lof_snp_calls: Vec<Erm41LofCall>,
    /// Combined verdict from [`is_susceptible_erm41`]: position 28 overridden by any observed
    /// loss-of-function variant.
    pub is_susceptible: Option<bool>,
}

impl Erm41SusceptibilityCalls {
    /// Warns when position 28 is a mixed basecall including T and nothing else (a
    /// loss-of-function call, *massiliense*) gives a verdict.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        (self.is_susceptible.is_none() && self.position_28 == Some(Erm41Position28::MixedT28))
            .then(|| fl_in!(lang, "call-warning-erm41-mixed"))
    }
}

impl Erm41Position28 {
    /// Returns `Some(true)` for susceptible alleles (C28, G28, A28), `Some(false)` for T28
    /// (inducible resistance), and `None` when the call is ambiguous or undetermined.
    pub fn is_susceptible(&self) -> Option<bool> {
        match self {
            Self::C28 | Self::G28 | Self::A28 => Some(true),
            Self::T28 => Some(false),
            Self::Undetermined | Self::MixedT28 => None,
        }
    }

    /// Returns the uppercase nucleotide byte (`b'C'`, `b'T'`, `b'G'`, `b'A'`) at erm41
    /// position 28, located by bracketing it between `ERM41_ANCHOR_L` and `ERM41_ANCHOR_R`.
    /// Returns `None` if either anchor is absent or the read is too short.
    fn call_position28(read: &[u8]) -> Option<u8> {
        let anchor_len = ERM41_ANCHOR_L.len();
        let hit = read
            .windows(anchor_len)
            .position(|w| w.eq_ignore_ascii_case(ERM41_ANCHOR_L))?;
        let pos28 = hit + anchor_len;
        let base = read.get(pos28).copied()?.to_ascii_uppercase();
        let right_start = pos28 + 1;
        let right_end = right_start + ERM41_ANCHOR_R.len();
        if right_end > read.len() {
            return None;
        }
        let right_ok = read[right_start..right_end].eq_ignore_ascii_case(ERM41_ANCHOR_R);
        if !right_ok {
            return None;
        }
        Some(base)
    }

    /// Converts a base found between the anchors by [`call_position28`](Self::call_position28)
    /// into the corresponding variant; a mixed basecall including T is
    /// [`MixedT28`](Self::MixedT28), any other byte besides `C`, `T`, `G` or `A` is
    /// [`Undetermined`](Self::Undetermined).
    fn from_base(base: u8) -> Self {
        match base {
            b'C' => Self::C28,
            b'T' => Self::T28,
            b'G' => Self::G28,
            b'A' => Self::A28,
            _ if iupac_bases(base).contains(&b'T') => Self::MixedT28,
            _ => Self::Undetermined,
        }
    }

    /// Calls erm41 position 28 from a single read, in the forward orientation and in the
    /// reverse complement; a definite base in either wins over an ambiguous one. Returns `None`
    /// if the anchors are not found in either orientation.
    pub fn from_single_read(read: &[u8]) -> Option<Self> {
        let fwd = Self::call_position28(read).map(Self::from_base);
        if fwd.is_some_and(|c| c.is_susceptible().is_some()) {
            return fwd;
        }
        let rc = Self::call_position28(&reverse_complement(read)).map(Self::from_base);
        match rc {
            Some(c) if c.is_susceptible().is_some() => Some(c),
            // Without a definite call, a mixed one says more than an undetermined one.
            Some(Self::MixedT28) => rc,
            _ => fwd.or(rc),
        }
    }
}

/// Translates a single DNA codon (case-insensitive) to its one-letter amino acid code, or `*`
/// for a stop codon. Returns `0` for a codon shorter than 3 bases or containing unknown bases.
fn translate_codon(codon: &[u8]) -> u8 {
    if codon.len() < 3 {
        return 0;
    }
    let c = [
        codon[0].to_ascii_uppercase(),
        codon[1].to_ascii_uppercase(),
        codon[2].to_ascii_uppercase(),
    ];
    match &c[..] {
        b"TTT" | b"TTC" => b'F',
        b"TTA" | b"TTG" | b"CTT" | b"CTC" | b"CTA" | b"CTG" => b'L',
        b"ATT" | b"ATC" | b"ATA" => b'I',
        b"ATG" => b'M',
        b"GTT" | b"GTC" | b"GTA" | b"GTG" => b'V',
        b"TCT" | b"TCC" | b"TCA" | b"TCG" | b"AGT" | b"AGC" => b'S',
        b"CCT" | b"CCC" | b"CCA" | b"CCG" => b'P',
        b"ACT" | b"ACC" | b"ACA" | b"ACG" => b'T',
        b"GCT" | b"GCC" | b"GCA" | b"GCG" => b'A',
        b"TAT" | b"TAC" => b'Y',
        b"TAA" | b"TAG" | b"TGA" => b'*',
        b"CAT" | b"CAC" => b'H',
        b"CAA" | b"CAG" => b'Q',
        b"AAT" | b"AAC" => b'N',
        b"AAA" | b"AAG" => b'K',
        b"GAT" | b"GAC" => b'D',
        b"GAA" | b"GAG" => b'E',
        b"TGT" | b"TGC" => b'C',
        b"TGG" => b'W',
        b"CGT" | b"CGC" | b"CGA" | b"CGG" | b"AGA" | b"AGG" => b'R',
        b"GGT" | b"GGC" | b"GGA" | b"GGG" => b'G',
        _ => 0,
    }
}

/// Converts a 3-letter amino acid code (e.g. `"Trp"`, case-insensitive) as used in HGVS protein
/// annotations to its one-letter code (`"Ter"` → `*`). Returns `0` for an unrecognized code.
fn three_letter_to_one(aa3: &str) -> u8 {
    match aa3.to_ascii_uppercase().as_str() {
        "ALA" => b'A',
        "ARG" => b'R',
        "ASN" => b'N',
        "ASP" => b'D',
        "CYS" => b'C',
        "GLN" => b'Q',
        "GLU" => b'E',
        "GLY" => b'G',
        "HIS" => b'H',
        "ILE" => b'I',
        "LEU" => b'L',
        "LYS" => b'K',
        "MET" => b'M',
        "PHE" => b'F',
        "PRO" => b'P',
        "SER" => b'S',
        "THR" => b'T',
        "TRP" => b'W',
        "TYR" => b'Y',
        "VAL" => b'V',
        "TER" => b'*',
        _ => 0,
    }
}

/// Deserializes a CSV field as `None` if missing or blank/whitespace-only, `Some` otherwise.
fn empty_string_as_none<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = Option::<String>::deserialize(de)?;
    Ok(s.filter(|s| !s.trim().is_empty()))
}

/// One row of the ntm-db `variants.csv` resistance catalogue.
#[derive(Debug, Deserialize)]
struct Erm41LofRow {
    #[serde(rename = "Gene")]
    gene: String,
    #[serde(rename = "Mutation")]
    mutation: String,
    /// Only rows where this is `"loss_of_function"` are relevant here.
    #[serde(rename = "type")]
    variant_type: String,
    /// The catalogue's drug column. Kept as a label on the call; it doesn't affect any verdict.
    #[serde(rename = "drug", default, deserialize_with = "empty_string_as_none")]
    drug: Option<String>,
}

/// Parses an HGVS protein substitution such as `p.Trp10Arg`, `p.Arg7*` or `p.Trp10Ter` into
/// `(protein_position, wt_aa, target_aa)` (one-letter codes, `*` for stop). Returns `None` for
/// anything else (frameshifts, deletions, nucleotide-level `c.` rows, malformed text).
fn parse_protein_substitution(mutation: &str) -> Option<(usize, u8, u8)> {
    let rest = mutation.strip_prefix("p.")?;
    let wt_aa = three_letter_to_one(rest.get(..3)?);
    let after_wt = rest.get(3..)?;
    let digits_end = after_wt
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after_wt.len());
    let prot_pos: usize = after_wt.get(..digits_end)?.parse().ok()?;
    let target = after_wt.get(digits_end..)?;
    let target_aa = if target == "*" {
        b'*'
    } else if target.len() == 3 {
        three_letter_to_one(target)
    } else {
        return None;
    };
    (wt_aa != 0 && target_aa != 0 && prot_pos > 0).then_some((prot_pos, wt_aa, target_aa))
}

/// Reference ranges (0-based, half-open) where the amplicon's primers bind: the forward
/// primer `ERM41_FWD_START` and the reverse primer's site `ERM41_FWD_END`.
fn primer_ranges(refseq: &[u8]) -> Vec<Range<usize>> {
    [ERM41_FWD_START, ERM41_FWD_END]
        .into_iter()
        .filter_map(|primer| {
            refseq
                .windows(primer.len())
                .position(|w| w.eq_ignore_ascii_case(primer))
                .map(|start| start..start + primer.len())
        })
        .collect()
}

/// Parse loss-of-function SNPs for erm(41) from a ntm-db resistance CSV.
///
/// Returns a map keyed by **0-based nucleotide position** in `refseq`, holding every base where
/// a single substitution turns the reference codon into a catalogued loss-of-function amino
/// acid (synonymous and other changes are skipped). Sites inside `primers` are kept but marked
/// [`in_primer`](LofSite::in_primer). erm(41) `loss_of_function` rows that aren't a protein
/// substitution, or whose wild-type amino acid doesn't match the reference codon, are skipped
/// with a warning.
fn parse_erm41_lof_snps(csv: &str, refseq: &[u8], primers: &[Range<usize>]) -> Erm41LofSnpMap {
    let mut rdr = csv::Reader::from_reader(csv.as_bytes());
    let mut map: Erm41LofSnpMap = BTreeMap::new();
    let mut unreadable = 0usize;
    for row in rdr.deserialize::<Erm41LofRow>() {
        let Ok(row) = row else {
            unreadable += 1;
            continue;
        };
        if row.gene.trim() != "erm(41)" || row.variant_type.trim() != "loss_of_function" {
            continue;
        }
        let m = row.mutation.trim();
        let Some((prot_pos, wt_aa, target_aa)) = parse_protein_substitution(m) else {
            log::warn!(
                "erm(41): loss-of-function row {m:?} is not a protein substitution, skipped"
            );
            continue;
        };
        let codon_start = (prot_pos - 1) * 3;
        let Some(ref_codon) = refseq.get(codon_start..codon_start + 3) else {
            log::warn!("erm(41): loss-of-function row {m:?} is past the reference end, skipped");
            continue;
        };
        let ref_codon: [u8; 3] = std::array::from_fn(|i| ref_codon[i].to_ascii_uppercase());
        if translate_codon(&ref_codon) != wt_aa {
            log::warn!(
                "erm(41): loss-of-function row {m:?} doesn't match reference codon {}, skipped",
                String::from_utf8_lossy(&ref_codon)
            );
            continue;
        }
        let mut reachable = false;
        for codon_pos in 0..3usize {
            let wt_base = ref_codon[codon_pos];
            for &alt in b"ACGT" {
                if alt == wt_base {
                    continue;
                }
                let mut alt_codon = ref_codon;
                alt_codon[codon_pos] = alt;
                if translate_codon(&alt_codon) != target_aa {
                    continue;
                }
                reachable = true;
                let ref_pos = codon_start + codon_pos;
                map.entry(ref_pos)
                    .or_insert_with(|| LofSite {
                        wt_base,
                        codon_start,
                        alts: BTreeMap::new(),
                        in_primer: primers.iter().any(|r| r.contains(&ref_pos)),
                    })
                    .alts
                    .entry(alt)
                    .or_insert_with(|| LofAlt {
                        label: m.to_string(),
                        drug: row.drug.clone(),
                        target_aa,
                    });
            }
        }
        if !reachable {
            log::warn!(
                "erm(41): loss-of-function row {m:?} needs more than one base change, skipped"
            );
        }
    }
    if unreadable > 0 {
        log::warn!("erm(41): {unreadable} unreadable row(s) in variants.csv skipped");
    }
    map
}

/// Assembly of the *M. abscessus* ATCC 19977 entry in [`super::REF_AMPLICON_ERM41`].
const ATCC_19977_ASSEMBLY: &str = "GCF_000069185.1";

/// The ATCC 19977 erm41f2/erm41r2 amplicon (uppercase, primer to primer) and the index at
/// which [`super::REF_ERM41_ABSCESSUS`] starts in it: the reference of the erm(41) alignment
/// PDFs, which covers the primers' binding sites and the whole read.
pub(super) static ERM41_AMPLICON_ABSCESSUS: LazyLock<(Vec<u8>, usize)> = LazyLock::new(|| {
    let amplicon = super::parse_multi_fasta(super::REF_AMPLICON_ERM41)
        .into_iter()
        .find(|(acc, _, _)| acc == ATCC_19977_ASSEMBLY)
        .map(|(_, _, seq)| seq.to_ascii_uppercase())
        .expect("erm41_f2_r2.fasta has the ATCC 19977 amplicon");
    let gene = parse_fasta_seq(super::REF_ERM41_ABSCESSUS).to_ascii_uppercase();
    let offset = amplicon
        .windows(gene.len())
        .position(|w| w == gene.as_slice())
        .expect("the ATCC 19977 erm41_f2_r2 amplicon contains erm(41)");
    (amplicon, offset)
});

/// Loss-of-function sites from the ntm-db *M. abscessus* `variants.csv`, in
/// [`super::REF_ERM41_ABSCESSUS`] coordinates, parsed once. Only *M. abscessus* has a
/// catalogue; reads of every subspecies are checked against it (see
/// [`identify_sequence_erm41`]).
static ERM41_LOF_SNPS: LazyLock<Erm41LofSnpMap> = LazyLock::new(|| {
    let refseq = parse_fasta_seq(super::REF_ERM41_ABSCESSUS);
    parse_erm41_lof_snps(
        include_str!("../../res/sequences/ntm-db/db/Mycobacterium_abscessus/variants.csv"),
        &refseq,
        &primer_ranges(&refseq),
    )
});

/// One known loss-of-function SNP position, with the base observed in the query (if covered).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Erm41LofCall {
    /// 0-based position in the erm(41) reference sequence.
    pub ref_pos: usize,
    /// Base observed in the query at this position, or `None` if not covered by the alignment.
    pub query_base: Option<u8>,
    /// Wild-type base at this position.
    pub wt_base: u8,
    /// Maps each loss-of-function alt base to `(mutation_label, drug)`.
    #[serde(with = "super::serde_helpers::u8_btree_map")]
    pub lof_alts: BTreeMap<u8, (String, Option<String>)>,
    /// The read's codon translates to the catalogued amino acid for `query_base`: erm(41) is
    /// knocked out. A listed alt base in a codon that translates otherwise is not a call.
    #[serde(default)]
    pub is_lof: bool,
    /// The site lies in a primer binding region, so the read can't show the mutation and
    /// `query_base` is `None`.
    #[serde(default)]
    pub in_primer: bool,
}

impl Erm41LofCall {
    /// [`Self::call_tag`] for the reports: empty for a wild-type base and for a site that
    /// wasn't read (inside a primer, or not covered).
    pub fn report_tag(&self) -> String {
        self.report_tag_in(Lang::english())
    }

    /// [`Self::report_tag`] in `lang`.
    pub fn report_tag_in(&self, lang: Lang) -> String {
        match self.query_base {
            None => String::new(),
            Some(b) if b.eq_ignore_ascii_case(&self.wt_base) && !self.is_lof => String::new(),
            Some(_) => self.call_tag_in(lang),
        }
    }

    /// Human-readable HGVS-ish tag, e.g. `T28C (p.Trp10Arg: loss of function)` for a
    /// loss-of-function call, `C19? (p.Arg7*: in primer, not testable)` for a site inside a
    /// primer, or plain `T28C`/`T28?` otherwise.
    pub fn call_tag(&self) -> String {
        self.call_tag_in(Lang::english())
    }

    /// [`Self::call_tag`] in `lang`.
    pub fn call_tag_in(&self, lang: Lang) -> String {
        let site = format!("{}{}", self.wt_base as char, self.ref_pos + 1);
        if self.in_primer {
            let mut labels: Vec<&str> = self.lof_alts.values().map(|(l, _)| l.as_str()).collect();
            labels.dedup();
            let note = fl_in!(lang, "call-in-primer", labels = labels.join(", "));
            return format!("{site}? ({note})");
        }
        match self.query_base {
            None => format!("{site}?"),
            Some(b) => match self.lof_alts.get(&b) {
                Some((label, _)) if self.is_lof => {
                    let note = fl_in!(lang, "call-lof", label = label.as_str());
                    format!("{site}{} ({note})", b as char)
                }
                Some((label, _)) if b != self.wt_base => {
                    let note = fl_in!(lang, "call-other-in-codon", label = label.as_str());
                    format!("{site}{} ({note})", b as char)
                }
                _ => format!("{site}{}", b as char),
            },
        }
    }
}

/// Calls each known loss-of-function site on `ga`, the read's alignment to the reference the
/// sites' positions refer to. A site is a loss-of-function call when the read's base there is a
/// listed alt and the read's whole codon translates to that alt's catalogued amino acid. Sites
/// inside a primer get no base.
fn call_erm41_lof_snps(snps: &Erm41LofSnpMap, ga: &GappedAlignment) -> Vec<Erm41LofCall> {
    let base_at = |pos| base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, pos);
    snps.iter()
        .map(|(&ref_pos, site)| {
            let query_base = if site.in_primer {
                None
            } else {
                base_at(ref_pos)
            };
            let is_lof = query_base
                .and_then(|b| site.alts.get(&b))
                .is_some_and(|alt| {
                    let codon: Option<Vec<u8>> = (site.codon_start..site.codon_start + 3)
                        .map(base_at)
                        .collect();
                    codon.is_some_and(|c| translate_codon(&c) == alt.target_aa)
                });
            Erm41LofCall {
                ref_pos,
                query_base,
                wt_base: site.wt_base,
                lof_alts: site
                    .alts
                    .iter()
                    .map(|(&b, alt)| (b, (alt.label.clone(), alt.drug.clone())))
                    .collect(),
                is_lof,
                in_primer: site.in_primer,
            }
        })
        .collect()
}

/// Locates the chromatogram window to display around erm(41) position 28.
///
/// Searches `bases` for `ERM41_ANCHOR_L` in the forward orientation, then for the reverse
/// complement of `ERM41_ANCHOR_R` (i.e. the reverse-complement orientation), and converts the
/// hit position to a peak-index window via [`super::scan_window`]. Returns
/// `(start, end, is_reverse, position_28_index)`, or `None` if neither anchor is found.
pub(super) fn find_erm41_display_window(
    bases: &[u8],
    peak_locs: &[u16],
) -> Option<(u16, u16, bool, u16)> {
    // Flanking bases to show: 9 before position 28 and 11 after it, 21 in all (scan_window's
    // end index is inclusive). The reverse orientation mirrors this.
    const LEFT: usize = 9;
    const RIGHT: usize = 11;

    let anchor_len: u16 = ERM41_ANCHOR_L.len() as u16;

    // --- Forward orientation: ANCHOR_L directly in PBAS ---
    if let Some(hit) = bases
        .windows(anchor_len as usize)
        .position(|w| w.eq_ignore_ascii_case(ERM41_ANCHOR_L))
    {
        let pos28 = hit + anchor_len as usize;
        if let Some(window) = super::scan_window(pos28, LEFT, RIGHT, peak_locs) {
            return Some((window.0, window.1, false, pos28 as u16));
        }
    }

    let rc_anchor_r: Vec<u8> = reverse_complement(ERM41_ANCHOR_R);
    if let Some(hit) = bases
        .windows(rc_anchor_r.len())
        .position(|w| w.eq_ignore_ascii_case(&rc_anchor_r))
    {
        let pos28_comp = hit + rc_anchor_r.len();
        if let Some(window) = super::scan_window(pos28_comp, RIGHT, LEFT, peak_locs) {
            return Some((window.0, window.1, true, pos28_comp as u16));
        }
    }

    None
}

/// Identifies the closest-matching *M. abscessus* complex subspecies for an erm(41) read, and
/// attaches position-28 and loss-of-function SNP calls to every hit.
///
/// Unlike [`identify_sequence_hsp65`](super::hsp65::identify_sequence_hsp65), this only aligns
/// against the three subspecies references extracted via `sequences.toml` (`build.rs`), not the
/// broader NCBI-fetched database — erm(41) is used for loss-of-function and position-28
/// resistance calling within *M. abscessus* complex, not general species identification.
///
/// The hits are tagged [`RefSource::Ncbi`](super::RefSource::Ncbi); the record's GTDB call is
/// taken from the same hits (`batch::gtdb_hits_for`), and the erm41 amplicons of
/// `res/sequences/references/` are not used.
pub fn identify_sequence_erm41(query: &[u8]) -> Vec<SeqIdHit> {
    let query = super::trim_start_end(query, ERM41_FWD_START, ERM41_FWD_END);
    let rc = reverse_complement(query);
    let erm41_position_28_opt = Erm41Position28::from_single_read(query);

    let refs: &[(&str, &str, &str)] = &[
        (
            super::REF_ERM41_ABSCESSUS,
            "REF_ERM41_ABSCESSUS",
            super::DESC_ABSCESSUS,
        ),
        (
            super::REF_ERM41_BOLLETII,
            "REF_ERM41_BOLLETII",
            super::DESC_BOLLETII,
        ),
        (
            super::REF_ERM41_MASSILENSE,
            "REF_ERM41_MASSILENSE",
            super::DESC_MASSILIENSE,
        ),
    ];

    let aligned: Vec<_> = refs
        .iter()
        .map(|(fasta, accession, description)| {
            let refseq = parse_fasta_seq(fasta);
            let fwd = align_to_ref(query, &refseq);
            let rev = align_to_ref(&rc, &refseq);
            let (ga, is_reverse) = if rev.identity > fwd.identity {
                (rev, true)
            } else {
                (fwd, false)
            };
            (accession, description, trim_alignment_ends(ga), is_reverse)
        })
        .collect();
    // Only M. abscessus has a loss-of-function catalogue, in its reference's coordinates. The
    // sites are therefore read from the alignment to that reference and attached to every hit:
    // the bolletii and massiliense references differ in length (massiliense lacks a large
    // stretch), so the same coordinates would point at other bases there.
    let erm41_snp_calls = aligned
        .iter()
        .find(|(_, description, _, _)| **description == super::DESC_ABSCESSUS)
        .map(|(_, _, ga, _)| call_erm41_lof_snps(&ERM41_LOF_SNPS, ga))
        .unwrap_or_default();

    let mut hits: Vec<SeqIdHit> = aligned
        .into_iter()
        .map(|(accession, description, ga, is_reverse)| SeqIdHit {
            accession: accession.to_string(),
            description: description.to_string(),
            source: super::RefSource::Ncbi,
            identity: ga.identity,
            is_reverse,
            rrl_snp_calls: vec![],
            rrs_snp_calls: vec![],
            rrs_snp_calls_3end: vec![],
            rrs_mtb_snp_calls: vec![],
            rrl_mtb_snp_calls: vec![],
            erm41_snp_calls: erm41_snp_calls.clone(),
            pnca_snp_calls: vec![],
            inha_snp_calls: vec![],
            katg_snp_calls: vec![],
            rv0678_snp_calls: vec![],
            atpe_snp_calls: vec![],
            etha_snp_calls: Vec::new(),
            ddn_snp_calls: Vec::new(),
            embb_snp_calls: Vec::new(),
            gyra_snp_calls: Vec::new(),
            rpsl_snp_calls: Vec::new(),
            tlya_snp_calls: Vec::new(),
            rpob_snp_calls: vec![],
            aligned_query: ga.gapped_query,
            aligned_ref: ga.gapped_ref,
            ref_start: ga.ref_start,
            query_start: ga.query_start,
            erm41_position_28_opt,
            rrs3end_position_1248_opt: None,
            rrs_position_403_opt: None,
            rrl_position_2058_2059_opt: None,
            rrl_hidden_peak_opt: None,
        })
        .collect();
    hits.sort_by(|a, b| {
        b.identity
            .partial_cmp(&a.identity)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_position_28_warns_without_a_verdict() {
        let read = |b: u8| [ERM41_ANCHOR_L, &[b], ERM41_ANCHOR_R].concat();
        for r in [read(b'Y'), reverse_complement(&read(b'Y'))] {
            let position = Erm41Position28::from_single_read(&r);
            assert_eq!(position, Some(Erm41Position28::MixedT28));
            let calls = Erm41SusceptibilityCalls {
                position_28: position,
                ..Default::default()
            };
            assert_eq!(position.unwrap().is_susceptible(), None);
            assert!(calls.warning().is_some());
            // A loss-of-function or massiliense verdict leaves nothing to warn about.
            let decided = Erm41SusceptibilityCalls {
                is_susceptible: Some(true),
                ..calls
            };
            assert_eq!(decided.warning(), None);
        }
        // C/G has no T.
        assert_eq!(
            Erm41Position28::from_single_read(&read(b'S')),
            Some(Erm41Position28::Undetermined)
        );
    }

    fn abscessus_ref() -> Vec<u8> {
        parse_fasta_seq(super::super::REF_ERM41_ABSCESSUS)
    }

    /// A gapless alignment of `query` to the abscessus reference from position 0.
    fn alignment(query: Vec<u8>) -> GappedAlignment {
        let refseq = abscessus_ref();
        GappedAlignment {
            identity: 100.0,
            gapped_ref: refseq[..query.len()].to_vec(),
            gapped_query: query,
            ref_start: 0,
            query_start: 0,
            iupac: false,
        }
    }

    #[test]
    fn hgvs_parsing() {
        assert_eq!(
            parse_protein_substitution("p.Trp10Arg"),
            Some((10, b'W', b'R'))
        );
        assert_eq!(parse_protein_substitution("p.Arg7*"), Some((7, b'R', b'*')));
        assert_eq!(
            parse_protein_substitution("p.Trp10Ter"),
            Some((10, b'W', b'*'))
        );
        assert_eq!(parse_protein_substitution("p.Gly50AlafsTer3"), None);
        assert_eq!(parse_protein_substitution("p.Gly50fs"), None);
        assert_eq!(parse_protein_substitution("c.28T>C"), None);
        assert_eq!(parse_protein_substitution("p.Tr\u{2032}10Arg"), None);
        assert_eq!(parse_protein_substitution("p.Trp\u{2032}Arg"), None);
    }

    #[test]
    fn catalogue_sites() {
        let snps = &*ERM41_LOF_SNPS;
        // p.Arg7*: CGA → TGA needs C19T, inside the forward primer (positions 1–20).
        let arg7 = &snps[&18];
        assert!(arg7.in_primer);
        assert_eq!(arg7.alts[&b'T'].target_aa, b'*');
        // p.Trp10Arg: TGG → CGG / AGG at position 28.
        let trp10 = &snps[&27];
        assert!(!trp10.in_primer);
        assert_eq!(
            trp10.alts.keys().copied().collect::<Vec<_>>(),
            vec![b'A', b'C']
        );
    }

    #[test]
    fn lof_call_needs_the_whole_codon() {
        let mut read = abscessus_ref()[..60].to_vec();
        read[27] = b'C'; // T28C: TGG → CGG (Arg)
        let calls = call_erm41_lof_snps(&ERM41_LOF_SNPS, &alignment(read.clone()));
        let c28 = calls.iter().find(|c| c.ref_pos == 27).unwrap();
        assert!(c28.is_lof);
        assert_eq!(
            is_susceptible_erm41(Some(&Erm41Position28::T28), &calls),
            Some(true)
        );

        read[28] = b'A'; // G29A as well: CAG (Gln), not the catalogued Arg
        let calls = call_erm41_lof_snps(&ERM41_LOF_SNPS, &alignment(read));
        let c28 = calls.iter().find(|c| c.ref_pos == 27).unwrap();
        assert!(!c28.is_lof);
        assert!(c28.call_tag().contains("not p.Trp10Arg"));
        assert_eq!(is_susceptible_erm41_by_lof_snps(&calls), None);
    }

    #[test]
    fn primer_site_is_not_read() {
        let read = abscessus_ref()[..60].to_vec();
        let calls = call_erm41_lof_snps(&ERM41_LOF_SNPS, &alignment(read));
        let c19 = calls.iter().find(|c| c.ref_pos == 18).unwrap();
        assert_eq!(c19.query_base, None);
        assert!(!c19.is_lof);
        assert_eq!(c19.call_tag(), "C19? (p.Arg7*: in primer, not testable)");
        assert_eq!(c19.report_tag(), "");
    }

    #[test]
    fn report_lists_only_read_sites() {
        // Ends before position 28: that site is not covered.
        let short = abscessus_ref()[..25].to_vec();
        let calls = call_erm41_lof_snps(&ERM41_LOF_SNPS, &alignment(short));
        let t28 = calls.iter().find(|c| c.ref_pos == 27).unwrap();
        assert_eq!(t28.call_tag(), "T28?");
        assert_eq!(t28.report_tag(), "");

        let mut read = abscessus_ref()[..60].to_vec();
        read[27] = b'C';
        let calls = call_erm41_lof_snps(&ERM41_LOF_SNPS, &alignment(read));
        let c28 = calls.iter().find(|c| c.ref_pos == 27).unwrap();
        assert_eq!(c28.report_tag(), "T28C (p.Trp10Arg: loss of function)");
    }

    #[test]
    fn ambiguous_position_28_is_undetermined() {
        let mut read = ERM41_ANCHOR_L.to_vec();
        read.push(b'N');
        read.extend_from_slice(ERM41_ANCHOR_R);
        assert_eq!(
            Erm41Position28::from_single_read(&read),
            Some(Erm41Position28::Undetermined)
        );
        let n = ERM41_ANCHOR_L.len();
        read[n] = b'T';
        assert_eq!(
            Erm41Position28::from_single_read(&read),
            Some(Erm41Position28::T28)
        );
        assert_eq!(Erm41Position28::from_single_read(b"ACGTACGT"), None);
        let rc = reverse_complement(&read);
        assert_eq!(
            Erm41Position28::from_single_read(&rc),
            Some(Erm41Position28::T28)
        );
    }
}
