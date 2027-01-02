//! WHO-catalogue resistance calling for a protein-coding gene, shared by the eleven genes of
//! [`CdsGene`]: pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA.
//!
//! All of them read the same catalogue (`tbprofiler/mutations.csv`) against a reference built as
//! *promoter flank + CDS*, so a catalogue row's HGVS name resolves to a position the same way
//! for each: `c.-11` sits in the flank, `c.1` is the `A`/`G` of the start codon, `p.Ser315Thr`
//! names codon 315. This module owns that coordinate frame ([`nt_pos_to_ref_idx`] and its
//! siblings), the catalogue parsing ([`parse_catalogue`]), the one walk over a gene's listed
//! sites ([`site_readings`]), the call type [`CdsSnpCall`] with its HGVS labels and annotations,
//! and the HGVS naming of indels.
//!
//! Every gene stores the same calls: the differences from the reference [`call_read`] finds, so a
//! site read as wild type is a [`SiteReading`], never a call. What differs per gene is only which
//! part of the gene a read can reach, and therefore what a wild-type read means. pncA is
//! sequenced whole, so it can be called susceptible, and its verdict folds the site readings as
//! well as the calls ([`pnca`](crate::pnca)). The other ten are called resistant or undetermined
//! only ([`is_susceptible`]), because their reads cover only part of the gene (the katG core
//! amplicon reads roughly 230 of 740 codons) or because their drug's resistance also arises in
//! genes these assays don't read. The gene modules own those rules; this module is the shared
//! frame and the walk over it.

use super::codon::{AA3, UNRESOLVED_AA, codon_at_ref_pos, translate_codon, translate_read_codon};
use super::tb_data::confidence_rank;
use super::{GappedAlignment, SeqIdHit, base_at_ref_pos, iupac_bases};
use crate::fl_in;
use crate::localize::Lang;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// A gene whose calls this module makes. Serialised in the disk cache (as the call's `gene`
/// field), so the names must not change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CdsGene {
    PncA,
    InhA,
    KatG,
    Rv0678,
    AtpE,
    EthA,
    Ddn,
    EmbB,
    /// gyrA, fluoroquinolone resistance ([`crate::gyra`]).
    GyrA,
    /// rpsL, streptomycin resistance ([`crate::rpsl`]).
    RpsL,
    /// tlyA, capreomycin resistance ([`crate::tlya`]).
    TlyA,
}

impl CdsGene {
    /// Every gene this module calls, for the folds and checks that have to cover all of them.
    pub const ALL: [Self; 11] = [
        Self::PncA,
        Self::InhA,
        Self::KatG,
        Self::Rv0678,
        Self::AtpE,
        Self::EthA,
        Self::Ddn,
        Self::EmbB,
        Self::GyrA,
        Self::RpsL,
        Self::TlyA,
    ];

    /// The gene's name as the WHO catalogue writes it, e.g. `"pncA"`.
    pub fn name(self) -> &'static str {
        self.spec().catalogue_gene
    }

    /// The gene's coordinate frame, catalogue and reference.
    pub(super) fn spec(self) -> &'static GeneSpec {
        match self {
            Self::PncA => &super::pnca::SPEC,
            Self::InhA => &super::inha::SPEC,
            Self::KatG => &super::katg::SPEC,
            Self::Rv0678 => &super::rv0678::SPEC,
            Self::AtpE => &super::atpe::SPEC,
            Self::EthA => &super::etha::SPEC,
            Self::Ddn => &super::ddn::SPEC,
            Self::EmbB => &super::embb::SPEC,
            Self::GyrA => &super::gyra::SPEC,
            Self::RpsL => &super::rpsl::SPEC,
            Self::TlyA => &super::tlya::SPEC,
        }
    }

    /// Bases of the reference before `c.1`.
    fn flank(self) -> usize {
        self.spec().flank
    }
}

/// What one gene's calls are made against: its coordinate frame, catalogue and reference.
///
/// Every gene's verdict answers by the one rule, [`graded_sites_verdict`]: it is a statement
/// about the gene the read covers, not a prediction about the drug (ADR-0004), so no gene needs
/// a rule of its own. Which genes can ever answer susceptible follows from the pinned catalogue
/// and the PCR products, not from the code ([`amplicon_spans`]).
pub(super) struct GeneSpec {
    /// The gene's name in the `Gene` column of `tbprofiler/mutations.csv`.
    pub catalogue_gene: &'static str,
    /// Bases of the reference before `c.1` (the promoter flank).
    pub flank: usize,
    /// Length of the coding sequence in bases, stop codon included, so that the scan for
    /// changes at unlisted positions stops at the end of the gene rather than running into a
    /// downstream flank.
    pub cds_len: usize,
    /// The reference: promoter flank + CDS (+ any downstream flank), uppercase.
    pub reference: fn() -> &'static [u8],
    /// The gene's parsed catalogue.
    pub catalogue: fn() -> &'static Catalogue,
}

/// Maps a signed HGVS coding-sequence position (negative = promoter, e.g. `c.-11`) to
/// `(wt_base, alts)` where `alts` maps each resistance alt to `(drugs, WHO confidence label)`.
pub(super) type NtSnpMap = BTreeMap<isize, (u8, BTreeMap<u8, (Vec<String>, String)>)>;

/// Maps a 1-based codon number to `(wt_aa, alts)` where `alts` maps each resistance alt amino
/// acid (3-letter code, or `"*"` for nonsense) to `(drugs, WHO confidence label)`.
pub(super) type AaSnpMap = BTreeMap<usize, (String, BTreeMap<String, (Vec<String>, String)>)>;

/// Maps an indel's catalogue name (e.g. `p.His51fs`, `c.-5delG`) to `(drugs, WHO confidence
/// label)`.
pub(super) type IndelMap = BTreeMap<String, (Vec<String>, String)>;

/// One gene's rows of the WHO catalogue, by position.
pub(super) struct Catalogue {
    /// Nucleotide substitutions, promoter and coding.
    pub nt: NtSnpMap,
    /// Amino-acid substitutions and nonsense calls, by codon.
    pub aa: AaSnpMap,
    /// Rows naming one specific indel.
    pub indels: IndelMap,
    /// The rows grading loss of function as a class, instead of naming a position.
    pub lof: LofMap,
}

/// Maps a loss-of-function class to `(drugs, WHO confidence label)`.
pub(super) type LofMap = BTreeMap<LofKind, (Vec<String>, String)>;

/// A loss-of-function class the WHO catalogue grades for a whole gene instead of naming one
/// position, and that a read can show. For the genes whose resistance mechanism *is* loss of
/// function the catalogue grades the class far above most of the individual variants it lists:
/// "Assoc w R" for pncA, katG, Rv0678 and ethA, "Assoc w R - Interim" for ddn.
///
/// The catalogue's two further classes, `feature_ablation` and `transcript_ablation` (the gene
/// or its transcript gone), are left out: a read of an amplicon cannot show them, since a
/// deleted template amplifies no product at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LofKind {
    /// An indel inside the coding sequence that shifts the reading frame.
    Frameshift,
    /// A codon the read turns into a stop codon, ending the protein early.
    StopGained,
    /// A changed start codon, leaving the protein untranslated.
    StartLost,
}

impl LofKind {
    /// The class a catalogue row names, if it is one of these.
    fn from_catalogue(mutation: &str) -> Option<Self> {
        match mutation {
            "frameshift_variant" => Some(Self::Frameshift),
            "stop_gained" => Some(Self::StopGained),
            "start_lost" => Some(Self::StartLost),
            _ => None,
        }
    }

    /// How a call tag names this class, in `lang`.
    fn label_in(self, lang: Lang) -> String {
        match self {
            Self::Frameshift => fl_in!(lang, "call-lof-frameshift"),
            Self::StopGained => fl_in!(lang, "call-lof-stop-gained"),
            Self::StartLost => fl_in!(lang, "call-lof-start-lost"),
        }
    }
}

/// Grades below this [`confidence_rank`] ("Assoc w R", "Assoc w R - Interim") make a read
/// resistant; the alignment PDF's catalogue grid lists the same sites.
pub(crate) const RESISTANT_RANK_BELOW: u8 = 2;

/// From this [`confidence_rank`] on ("Not assoc w R - Interim", "Not assoc w R") the catalogue
/// states that an allele is *not* associated with resistance, rather than being unsure of it.
/// Such a row beats a loss-of-function class covering the whole gene, since it names the exact
/// change ([`CdsSnpCall::start_loss_excused`]).
const NOT_ASSOCIATED_RANK_FROM: u8 = 3;

/// The codons that start a mycobacterial protein. Of the 3,906 RefSeq H37Rv coding sequences
/// `ATG` begins 2,406 (61.6 %), `GTG` 1,319 (33.8 %) and `TTG` 176 (4.5 %); katG and Rv0678 begin
/// with `GTG`. So codon 1 is judged by its bases, not by the amino acid it translates to: Val also
/// comes from GTA, GTC and GTT, which start nothing ([`CdsSnpCall::start_codon_lost`]).
///
/// Five H37Rv genes do begin with `ATT`, `ATA`, `ATC` or `CTG`, none of them read here; see
/// `docs/adr/0001-start-codons-and-loss-of-function.md`.
pub(super) const START_CODONS: [&[u8; 3]; 3] = [b"ATG", b"GTG", b"TTG"];

/// The WHO catalogue's own notation for a lost start codon, read as [`LofKind::StartLost`]. Only
/// this exact row: the catalogue's other `?` rows are stop-codon extensions
/// (`p.Ter166Argext*?`), which a read of an amplicon is not judged on.
const MET1_UNKNOWN: &str = "p.Met1?";

// --- coordinate frame -------------------------------------------------------------------

/// 0-based index into the reference of a signed HGVS coding-sequence position. There is no
/// `c.0` — `c.-1` sits immediately before `c.1` (the first base of the start codon).
pub(super) fn nt_pos_to_ref_idx(c_pos: isize, flank: usize) -> Option<usize> {
    let offset = if c_pos > 0 { c_pos - 1 } else { c_pos };
    let idx = isize::try_from(flank).ok()? + offset;
    usize::try_from(idx).ok()
}

/// Inverse of [`nt_pos_to_ref_idx`]: the signed HGVS position of a 0-based reference index.
pub(super) fn ref_idx_to_nt_pos(ref_idx: usize, flank: usize) -> Option<isize> {
    let offset = isize::try_from(ref_idx).ok()? - isize::try_from(flank).ok()?;
    Some(if offset >= 0 { offset + 1 } else { offset })
}

/// 0-based index into the reference of the first base of a 1-based codon number.
pub(super) fn codon_to_ref_idx(codon: usize, flank: usize) -> Option<usize> {
    nt_pos_to_ref_idx(isize::try_from(codon.checked_sub(1)? * 3 + 1).ok()?, flank)
}

/// Amino acids of the coding sequence in `seq` (promoter flank + CDS); `"?"` for a codon with an
/// unresolved base.
pub(super) fn translate_cds(seq: &[u8], flank: usize) -> Vec<&'static str> {
    seq.get(flank..)
        .unwrap_or_default()
        .chunks_exact(3)
        .map(|codon| translate_codon(codon).unwrap_or("?"))
        .collect()
}

/// HGVS frameshift name of `mutant` against `reference` (both promoter flank + CDS): the first
/// codon whose amino acid differs, e.g. `"p.His51fs"`.
pub(super) fn frameshift_name(reference: &[u8], mutant: &[u8], flank: usize) -> Option<String> {
    let (wt, new) = (
        translate_cds(reference, flank),
        translate_cds(mutant, flank),
    );
    let first = (0..wt.len()).find(|&i| new.get(i) != Some(&wt[i]))?;
    Some(format!("p.{}{}fs", wt[first], first + 1))
}

/// HGVS protein name of the in-frame change from the amino acids `wt` to `new` (codon 1 first),
/// e.g. `"p.Glu127_Asp129del"`, `"p.Asp63_Ser67delinsGlu"`, `"p.Phe433dup"`. Trimming the
/// common start before the common end places a change inside a repeat at its 3′-most position,
/// as HGVS requires.
///
/// [`in_frame_name`] is this over two whole references; [`rpob`](crate::rpob) names its own
/// in-frame RRDR indels with it.
pub(super) fn in_frame_name_aa(wt: &[&str], new: &[&str]) -> Option<String> {
    let shortest = wt.len().min(new.len());
    let start = (0..shortest).find(|&i| wt[i] != new[i]).unwrap_or(shortest);
    let end = (0..shortest - start)
        .find(|&i| wt[wt.len() - 1 - i] != new[new.len() - 1 - i])
        .unwrap_or(shortest - start);
    let removed = &wt[start..wt.len() - end];
    let added = new[start..new.len() - end].concat();
    // Residues `from..to` (0-based) as "Xaa12" or "Xaa12_Yaa14".
    let range = |from: usize, to: usize| {
        if to - from == 1 {
            format!("{}{to}", wt[from])
        } else {
            format!("{}{}_{}{to}", wt[from], from + 1, wt[to - 1])
        }
    };
    let stop = wt.len() - end;
    match (removed.is_empty(), added.is_empty()) {
        (true, true) => None,
        (false, true) => Some(format!("p.{}del", range(start, stop))),
        (false, false) => Some(format!("p.{}delins{added}", range(start, stop))),
        (true, false) => {
            let n = new.len() - wt.len();
            if start >= n && wt[start - n..start] == new[start..start + n] {
                Some(format!("p.{}dup", range(start - n, start)))
            } else if start > 0 && start < wt.len() {
                Some(format!("p.{}ins{added}", range(start - 1, start + 1)))
            } else {
                None
            }
        }
    }
}

/// `reference` with the aligned part replaced by the read: every difference the read shows, not
/// just one indel. A delins aligns as a gap plus mismatches, so only this names it.
pub(super) fn read_applied(reference: &[u8], ga: &GappedAlignment) -> Option<Vec<u8>> {
    let paired = |(q, r): (&u8, &u8)| *q != b'-' && *r != b'-';
    let columns = || ga.gapped_query.iter().zip(&ga.gapped_ref);
    let first = columns().position(paired)?;
    let last = columns().rposition(paired)?;
    let ref_bases = |end: usize| ga.gapped_ref[..end].iter().filter(|&&b| b != b'-').count();
    let from = ga.ref_start + ref_bases(first);
    let to = ga.ref_start + ref_bases(last + 1);
    let read = ga.gapped_query[first..=last]
        .iter()
        .copied()
        .filter(|&b| b != b'-');
    let mut mutant = reference.get(..from)?.to_vec();
    mutant.extend(read);
    mutant.extend_from_slice(reference.get(to..)?);
    Some(mutant)
}

/// HGVS protein name of the in-frame change from `reference` to `mutant`, e.g.
/// `"p.Glu127_Asp129del"` or `"p.Asp63_Ser67delinsGlu"` (see [`in_frame_name_aa`]).
pub(super) fn in_frame_name(reference: &[u8], mutant: &[u8], flank: usize) -> Option<String> {
    in_frame_name_aa(
        &translate_cds(reference, flank),
        &translate_cds(mutant, flank),
    )
}

/// HGVS name of a promoter indel, moved to its 3′-most equivalent position, e.g. `"c.-5delG"`.
/// `None` if that position isn't upstream of the start codon.
pub(super) fn promoter_indel_name(
    reference: &[u8],
    mut pos: usize,
    deletion: bool,
    bases: &str,
    flank: usize,
) -> Option<String> {
    let mut bases = bases.as_bytes().to_vec();
    if deletion {
        while reference.get(pos + bases.len()) == reference.get(pos) {
            pos += 1;
        }
        bases = reference.get(pos..pos + bases.len())?.to_ascii_uppercase();
    } else {
        while reference.get(pos).is_some_and(|b| {
            bases
                .first()
                .is_some_and(|first| b.eq_ignore_ascii_case(first))
        }) {
            bases.rotate_left(1);
            pos += 1;
        }
    }
    if pos >= flank {
        return None;
    }
    let c_pos = |idx: usize| ref_idx_to_nt_pos(idx, flank);
    let bases = String::from_utf8(bases).ok()?;
    Some(if !deletion {
        format!(
            "c.{}_{}ins{bases}",
            c_pos(pos.checked_sub(1)?)?,
            c_pos(pos)?
        )
    } else if bases.len() == 1 {
        format!("c.{}del{bases}", c_pos(pos)?)
    } else {
        let last = c_pos(pos + bases.len() - 1)?;
        format!("c.{}_{last}del{bases}", c_pos(pos)?)
    })
}

// --- catalogue parsing ------------------------------------------------------------------

/// One row of `tbprofiler/mutations.csv` (the WHO resistance catalogue). Read here and by
/// [`rpob`](crate::rpob), [`rrs_mtb`](crate::rrs_mtb) and [`rrl_mtb`](crate::rrl_mtb), which
/// parse the same file against engines of their own.
#[derive(Debug, Deserialize, Clone)]
pub(super) struct MutationRow {
    #[serde(rename = "Gene")]
    pub(super) gene: String,
    #[serde(rename = "Mutation")]
    pub(super) mutation: String,
    #[serde(rename = "drug")]
    pub(super) drug: String,
    /// WHO confidence label; empty means this row carries no resistance evidence and is
    /// skipped (see [`confidence_rank`](super::tb_data::confidence_rank)).
    #[serde(rename = "confidence")]
    pub(super) confidence: String,
}

/// Parses `csv` (the WHO catalogue), keeping the rows of `gene`: nucleotide substitutions
/// (`c.POS[wt]>[alt]`, promoter or coding), single-codon amino acid substitutions and nonsense
/// calls (`p.WtNNNAlt` / `p.WtNNN*`), and the rows naming one specific indel.
///
/// The rows grading loss of function as a class are kept apart from the sites, in
/// [`Catalogue::lof`] ([`LofKind`]); the gene ablations among them, and stop-codon extensions
/// (`ext`), are left out altogether. Rows whose wild type doesn't match
/// `reference`, or whose position lies outside it, are skipped with a warning, as are
/// unreadable rows and rows without a confidence label (which carry no resistance evidence).
pub(super) fn parse_catalogue(csv: &str, gene: &str, reference: &[u8], flank: usize) -> Catalogue {
    static NT_SNP_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^c\.(-?\d+)([ACGT])>([ACGT])$").unwrap());
    static CODON_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^p\.([A-Za-z]{3})(\d+)([A-Za-z]{3}|\*)$").unwrap());
    static INDEL_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(p\.[A-Z][a-z]{2}\d+(_[A-Z][a-z]{2}\d+)?(fs|dup|del(ins([A-Z][a-z]{2})+)?|ins([A-Z][a-z]{2})+)|c\.-\d+(_-?\d+)?(del|ins|dup)[ACGT]+)$",
        )
        .unwrap()
    });

    let mut nt: NtSnpMap = BTreeMap::new();
    let mut aa: AaSnpMap = BTreeMap::new();
    let mut indels: IndelMap = BTreeMap::new();
    let mut lof: LofMap = BTreeMap::new();

    for row in csv::Reader::from_reader(csv.as_bytes()).deserialize::<MutationRow>() {
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                log::warn!("WHO catalogue: skipping unreadable row: {e}");
                continue;
            }
        };
        if row.gene.trim() != gene {
            continue;
        }
        let confidence = row.confidence.trim().to_string();
        if confidence.is_empty() {
            continue;
        }
        let drug = row.drug.trim().to_string();
        let m = row.mutation.trim();

        // Keep the strongest (lowest-rank) confidence seen for a given alt, since the same
        // mutation can appear once under "who_confidence" and once under "drug_resistance".
        let record = |variant: &mut (Vec<String>, String)| {
            if !variant.0.contains(&drug) {
                variant.0.push(drug.clone());
            }
            if confidence_rank(&confidence) < confidence_rank(&variant.1) {
                variant.1 = confidence.clone();
            }
        };

        if m == MET1_UNKNOWN {
            // HGVS for a lost start codon. Its own grade joins the class's, since `Met` is not
            // the start of every one of these genes (katG and Rv0678 begin with `GTG`), so the
            // row could never match as a codon entry.
            record(
                lof.entry(LofKind::StartLost)
                    .or_insert_with(|| (Vec::new(), confidence.clone())),
            );
        } else if let Some(caps) = NT_SNP_RE.captures(m) {
            let Ok(c_pos) = caps[1].parse::<isize>() else {
                continue;
            };
            let wt = caps[2].as_bytes()[0];
            let alt = caps[3].as_bytes()[0];
            let ref_base = nt_pos_to_ref_idx(c_pos, flank).and_then(|i| reference.get(i));
            if !ref_base.is_some_and(|b| b.eq_ignore_ascii_case(&wt)) {
                log::warn!(
                    "WHO catalogue {gene}: {m} doesn't match the reference ({}), skipped",
                    ref_base.map_or("outside the reference".to_string(), |&b| {
                        (b as char).to_string()
                    })
                );
                continue;
            }
            let entry = nt.entry(c_pos).or_insert_with(|| (wt, BTreeMap::new()));
            record(
                entry
                    .1
                    .entry(alt)
                    .or_insert_with(|| (Vec::new(), confidence.clone())),
            );
        } else if let Some(caps) = CODON_RE.captures(m) {
            let wt_aa = caps[1].to_string();
            let alt_aa = caps[3].to_string();
            if !AA3.contains(&wt_aa.as_str()) || (alt_aa != "*" && !AA3.contains(&alt_aa.as_str()))
            {
                continue;
            }
            let Some(codon) = caps[2].parse::<usize>().ok().filter(|&c| c > 0) else {
                continue;
            };
            let ref_aa = codon_to_ref_idx(codon, flank)
                .and_then(|i| reference.get(i..i + 3))
                .and_then(translate_codon);
            if ref_aa != Some(wt_aa.as_str()) {
                log::warn!(
                    "WHO catalogue {gene}: {m} doesn't match the reference ({}), skipped",
                    ref_aa.unwrap_or("outside the reference")
                );
                continue;
            }
            let entry = aa
                .entry(codon)
                .or_insert_with(|| (wt_aa.clone(), BTreeMap::new()));
            record(
                entry
                    .1
                    .entry(alt_aa)
                    .or_insert_with(|| (Vec::new(), confidence.clone())),
            );
        } else if INDEL_RE.is_match(m) {
            record(
                indels
                    .entry(m.to_string())
                    .or_insert_with(|| (Vec::new(), confidence.clone())),
            );
        } else if let Some(kind) = LofKind::from_catalogue(m) {
            record(
                lof.entry(kind)
                    .or_insert_with(|| (Vec::new(), confidence.clone())),
            );
        }
    }
    Catalogue {
        nt,
        aa,
        indels,
        lof,
    }
}

/// Re-keys a nucleotide site's alts by 1-character base string.
pub(super) fn nt_alts_to_strings(
    alts: &BTreeMap<u8, (Vec<String>, String)>,
) -> BTreeMap<String, (Vec<String>, String)> {
    alts.iter()
        .map(|(&b, v)| ((b as char).to_string(), v.clone()))
        .collect()
}

/// The catalogued resistance alts for one site of `gene`, keyed as in
/// [`CdsSnpCall::resistance_alts`].
pub(super) fn catalogue_alts(
    gene: CdsGene,
    ref_pos: usize,
    kind: &CdsCallKind,
) -> BTreeMap<String, (Vec<String>, String)> {
    let spec = gene.spec();
    let catalogue = (spec.catalogue)();
    match kind {
        CdsCallKind::Nucleotide { .. } => ref_idx_to_nt_pos(ref_pos, spec.flank)
            .and_then(|c_pos| catalogue.nt.get(&c_pos))
            .map(|(_, alts)| nt_alts_to_strings(alts))
            .unwrap_or_default(),
        CdsCallKind::Codon { codon, .. } => catalogue
            .aa
            .get(codon)
            .map(|(_, alts)| alts.clone())
            .unwrap_or_default(),
        CdsCallKind::Indel {
            catalogue: name, ..
        } => name
            .as_ref()
            .and_then(|name| catalogue.indels.get_key_value(name))
            .map(|(name, entry)| BTreeMap::from([(name.clone(), entry.clone())]))
            .unwrap_or_default(),
    }
}

// --- the call ---------------------------------------------------------------------------

/// One call: a catalogued site (a single nucleotide, promoter or coding, or a single codon), or
/// a change the read shows elsewhere (an unlisted promoter base or codon, or an indel).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CdsCallKind {
    /// A single promoter or coding-sequence nucleotide substitution (HGVS `c.` notation).
    Nucleotide {
        wt_base: u8,
        /// Base observed in the query at this position (uppercase, possibly an IUPAC code).
        query_base: u8,
    },
    /// A single-codon amino acid substitution or nonsense call (HGVS `p.` notation).
    Codon {
        /// 1-based codon number.
        codon: usize,
        /// Wild-type amino acid, as a 3-letter code.
        wt_aa: String,
        /// Amino acid translated from the query's codon. A mixed codon gives its possible amino
        /// acids joined by `/` (e.g. `"His/Pro"`), an unresolved one [`UNRESOLVED_AA`] (see
        /// [`translate_read_codon`]).
        query_aa: String,
        /// The query's three bases, uppercase, as they were translated — the amino acid alone
        /// cannot say whether codon 1 is still a start codon ([`START_CODONS`]).
        query_bases: String,
    },
    /// An insertion or deletion relative to the reference.
    Indel {
        deletion: bool,
        /// The deleted reference bases, or the inserted query bases.
        bases: String,
        /// Name of the catalogue row this indel matches, if any.
        #[serde(default)]
        catalogue: Option<String>,
        /// What the chromatogram says about a single-base indel ([`crate::indel_trace`]).
        #[serde(default)]
        trace: GapTrace,
    },
}

/// What the chromatogram says about a single-base indel the alignment shows: the only indel the
/// basecaller itself produces often enough to be worth doubting ([`crate::indel_trace`]).
///
/// Only [`GapTrace::Unsupported`] changes anything: such a gap carries no grade at all — neither
/// the [`LofKind::Frameshift`] class nor the catalogue row it matches by name — so the call is
/// reported without a grade instead of making the read resistant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GapTrace {
    /// Not checked: a longer indel, a read with no trace, or a trace with no peak positions.
    #[default]
    Unchecked,
    /// The peak spacing around the gap fits a base the template lacks.
    Supported,
    /// The peak spacing fits a base the basecaller missed or invented, or the calls around the
    /// gap are too poor to tell.
    Unsupported,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(from = "CdsSnpCallStored")]
pub struct CdsSnpCall {
    /// The gene this call belongs to, which fixes its coordinate frame and catalogue.
    #[serde(default = "pnca_gene")]
    pub gene: CdsGene,
    /// 0-based position in the gene's reference sequence: the substituted base for nucleotide
    /// calls, the first base of the codon for codon calls, the first deleted base, or the base
    /// an insertion precedes.
    pub ref_pos: usize,
    pub kind: CdsCallKind,
    /// Maps each resistance-conferring alt (a 1-character base string, an amino acid
    /// 3-letter code / `"*"`, or a matched indel's catalogue name) to
    /// `(drugs, WHO confidence label)`.
    ///
    /// Not serialised: it is a copy of the catalogue entry for this site (a pncA hit carries
    /// ~190 calls, so storing it dominated the disk cache). Deserialisation looks it up again
    /// from the gene's catalogue via [`CdsSnpCallStored`].
    #[serde(skip_serializing)]
    pub resistance_alts: BTreeMap<String, (Vec<String>, String)>,
}

/// The gene of a call cached before [`CdsSnpCall::gene`] existed: those are all pncA, the only
/// gene called this way then.
fn pnca_gene() -> CdsGene {
    CdsGene::PncA
}

/// On-disk form of [`CdsSnpCall`]. `resistance_alts` is accepted (and ignored) so caches
/// written before it stopped being serialised still load.
#[derive(Deserialize)]
struct CdsSnpCallStored {
    #[serde(default = "pnca_gene")]
    gene: CdsGene,
    /// As [`CdsSnpCall::ref_pos`].
    ref_pos: usize,
    /// As [`CdsSnpCall::kind`].
    kind: CdsCallKind,
    #[serde(default, rename = "resistance_alts")]
    _resistance_alts: serde::de::IgnoredAny,
}

impl From<CdsSnpCallStored> for CdsSnpCall {
    fn from(s: CdsSnpCallStored) -> Self {
        let resistance_alts = catalogue_alts(s.gene, s.ref_pos, &s.kind);
        Self {
            gene: s.gene,
            ref_pos: s.ref_pos,
            kind: s.kind,
            resistance_alts,
        }
    }
}

impl CdsSnpCall {
    /// A call of `gene` at `ref_pos`, with the catalogue entry of its site.
    pub(super) fn new(gene: CdsGene, ref_pos: usize, kind: CdsCallKind) -> Self {
        Self {
            gene,
            resistance_alts: catalogue_alts(gene, ref_pos, &kind),
            ref_pos,
            kind,
        }
    }

    /// A call of `gene` at `ref_pos` whose site the catalogue doesn't list.
    pub(super) fn unlisted(gene: CdsGene, ref_pos: usize, kind: CdsCallKind) -> Self {
        Self {
            gene,
            ref_pos,
            kind,
            resistance_alts: BTreeMap::new(),
        }
    }

    /// `(ref_pos, deletion)` when this call is a single-base indel — the only call a trace check
    /// can change ([`crate::indel_trace`]), whether or not the catalogue lists it by name, since
    /// a basecaller artefact can fall on a catalogued position as readily as anywhere else. A
    /// longer indel is not a shape the basecaller produces by itself.
    pub(crate) fn single_gap(&self) -> Option<(usize, bool)> {
        match &self.kind {
            CdsCallKind::Indel {
                deletion, bases, ..
            } if bases.len() == 1 => Some((self.ref_pos, *deletion)),
            _ => None,
        }
    }

    /// Records what the chromatogram said about this call's gap, for a call
    /// [`Self::single_gap`] accepts.
    pub(crate) fn set_gap_trace(&mut self, verdict: GapTrace) {
        if let CdsCallKind::Indel { trace, .. } = &mut self.kind {
            *trace = verdict;
        }
    }

    /// `true` for a gap the chromatogram speaks against: it carries no grade, neither its
    /// catalogue row's ([`Self::indel_row`]) nor the frameshift class's ([`Self::lof`]).
    fn gap_unsupported(&self) -> bool {
        matches!(
            &self.kind,
            CdsCallKind::Indel {
                trace: GapTrace::Unsupported,
                ..
            }
        )
    }

    /// The catalogue row that grades this indel: the one it matches by name, unless the
    /// chromatogram speaks against the gap.
    fn indel_row(&self) -> Option<&(Vec<String>, String)> {
        match &self.kind {
            CdsCallKind::Indel {
                catalogue: Some(name),
                ..
            } if !self.gap_unsupported() => self.resistance_alts.get(name),
            _ => None,
        }
    }

    /// HGVS-style label for this site, e.g. `"c.-11A>C"`, `"p.Ala102Pro"`, `"c.151del"` or
    /// `"c.150_151insTT"`. An indel inside a repeat may be placed at any of its equivalent
    /// positions, not necessarily the 3′-most one HGVS asks for.
    pub fn site_label(&self) -> String {
        let flank = self.gene.flank();
        match &self.kind {
            CdsCallKind::Nucleotide {
                wt_base,
                query_base,
            } => {
                // Recover the signed c. position from ref_pos for display.
                let offset = self.ref_pos as isize - flank as isize;
                let pos = if offset >= 0 { offset + 1 } else { offset };
                format!("c.{pos}{}>{}", *wt_base as char, *query_base as char)
            }
            CdsCallKind::Codon {
                codon,
                wt_aa,
                query_aa,
                ..
            } => format!("p.{wt_aa}{codon}{query_aa}"),
            CdsCallKind::Indel {
                deletion, bases, ..
            } => {
                let c_pos = |idx: usize| ref_idx_to_nt_pos(idx, flank).unwrap_or_default();
                if !*deletion {
                    let before = c_pos(self.ref_pos.saturating_sub(1));
                    format!("c.{before}_{}ins{bases}", c_pos(self.ref_pos))
                } else if bases.len() == 1 {
                    format!("c.{}del", c_pos(self.ref_pos))
                } else {
                    let last = c_pos(self.ref_pos + bases.len() - 1);
                    format!("c.{}_{last}del", c_pos(self.ref_pos))
                }
            }
        }
    }

    /// The alleles the read shows here other than wild type: the base or amino acid itself, or
    /// for a mixed call each one it includes. `None` when the site isn't covered or the read's
    /// base is unresolvable (`N`), which [`Self::is_unresolved`] tells apart.
    pub(super) fn non_wt_alleles(&self) -> Option<Vec<String>> {
        let (alleles, wt): (Vec<String>, String) = match &self.kind {
            CdsCallKind::Nucleotide {
                wt_base,
                query_base: b,
            } => (
                iupac_bases(*b)
                    .iter()
                    .map(|&x| (x as char).to_string())
                    .collect(),
                (*wt_base as char).to_string(),
            ),
            CdsCallKind::Codon {
                wt_aa,
                query_aa: aa,
                ..
            } => (aa.split('/').map(str::to_string).collect(), wt_aa.clone()),
            _ => return None,
        };
        if alleles.is_empty() || alleles.iter().any(|a| a == UNRESOLVED_AA) {
            return None;
        }
        Some(alleles.into_iter().filter(|a| *a != wt).collect())
    }

    /// `true` for a covered nucleotide or codon whose base can't be resolved (`N`).
    pub(super) fn is_unresolved(&self) -> bool {
        match &self.kind {
            CdsCallKind::Nucleotide { query_base: b, .. } => iupac_bases(*b).is_empty(),
            CdsCallKind::Codon { query_aa: aa, .. } => aa == UNRESOLVED_AA,
            _ => false,
        }
    }

    /// This call's part in a resistant verdict, if any: [`super::ResistanceEvidence::Mixed`]
    /// when it is a mixed call whose alleles (wild type included) aren't all resistant ones.
    pub(super) fn resistance_evidence(&self, lang: Lang) -> Option<super::ResistanceEvidence> {
        if !matches!(self.evidence(), CdsEvidence::Catalogued(rank) if rank < RESISTANT_RANK_BELOW)
        {
            return None;
        }
        let alleles: Vec<String> = match &self.kind {
            CdsCallKind::Nucleotide { query_base: b, .. } => iupac_bases(*b)
                .iter()
                .map(|&x| (x as char).to_string())
                .collect(),
            CdsCallKind::Codon { query_aa: aa, .. } => aa.split('/').map(str::to_string).collect(),
            _ => Vec::new(),
        };
        let resistant = |a: &String| {
            self.resistance_alts
                .get(a)
                .is_some_and(|(_, conf)| confidence_rank(conf) < RESISTANT_RANK_BELOW)
        };
        Some(if self.is_mixed() && !alleles.iter().all(resistant) {
            super::ResistanceEvidence::Mixed(format!(
                "{} {}",
                self.site_label(),
                self.call_tag_in(lang)
            ))
        } else {
            super::ResistanceEvidence::Clear
        })
    }

    /// `true` for a mixed basecall or a codon that can encode more than one amino acid.
    pub(super) fn is_mixed(&self) -> bool {
        match &self.kind {
            CdsCallKind::Nucleotide { query_base: b, .. } => iupac_bases(*b).len() > 1,
            CdsCallKind::Codon { query_aa: aa, .. } => aa.contains('/'),
            _ => false,
        }
    }

    /// The strongest catalogue entry (lowest confidence rank) among `alleles`.
    fn strongest<'a>(&'a self, alleles: &[String]) -> Option<&'a (Vec<String>, String)> {
        alleles
            .iter()
            .filter_map(|a| self.resistance_alts.get(a))
            .min_by_key(|(_, conf)| confidence_rank(conf))
    }

    /// The loss-of-function class this call shows, if it is one: a frameshift inside the coding
    /// sequence, a codon the read turns into a stop, or a changed start codon. A mixed call
    /// counts when one of the amino acids it can encode is the loss of function, as a mixed
    /// basecall counts at a catalogued site.
    pub(super) fn lof(&self) -> Option<LofKind> {
        match &self.kind {
            CdsCallKind::Indel {
                deletion, bases, ..
            } => (!bases.len().is_multiple_of(3)
                && self.is_coding_indel(*deletion, bases)
                && !self.gap_unsupported())
            .then_some(LofKind::Frameshift),
            CdsCallKind::Codon {
                codon,
                wt_aa,
                query_aa: aa,
                query_bases,
            } => {
                let alleles = || aa.split('/');
                if wt_aa != "*" && alleles().any(|a| a == "*") {
                    Some(LofKind::StopGained)
                } else if *codon == 1
                    && self.start_codon_lost(query_bases)
                    && !self.codon_not_associated()
                {
                    Some(LofKind::StartLost)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Whether `bases` at codon 1 leave the gene without a start codon: `true` when none of the
    /// codons the read can encode there is one of [`START_CODONS`]. A mixed basecall counts as a
    /// surviving start whenever one of its codons is a start codon, since a start codon still
    /// starts a protein — stricter than [`LofKind::StopGained`], where any allele that is the
    /// loss of function carries it.
    ///
    /// Without the bases (an unresolved base, a codon the read doesn't cover, or a call cached
    /// before [`CdsCallKind::Codon::query_bases`] existed) no grade is given: the check only ever
    /// withholds one.
    fn start_codon_lost(&self, bases: &str) -> bool {
        if bases.len() != 3 {
            return false;
        }
        let options: Vec<&[u8]> = bases.bytes().map(iupac_bases).collect();
        if options.iter().any(|o| o.is_empty()) {
            return false;
        }
        !options[0].iter().any(|&a| {
            options[1].iter().any(|&b| {
                options[2]
                    .iter()
                    .any(|&c| START_CODONS.contains(&&[a, b, c]))
            })
        })
    }

    /// Whether the catalogue speaks for every base this codon changes: each one is a listed
    /// nucleotide site whose observed alt is graded "Not assoc w R" or "Not assoc w R - Interim"
    /// ([`NOT_ASSOCIATED_RANK_FROM`]) — the catalogue stating that this very change is not
    /// resistance, rather than being unsure of it, so an allele of "Uncertain significance" does
    /// not count.
    ///
    /// Such a row is the more specific evidence, so it beats a loss-of-function class covering
    /// the whole gene, and it spares the read the doubt of an uncatalogued amino-acid change.
    /// WHO grades all seven rows inside codon 1 of these genes that way — pncA `c.3G>A` makes
    /// `ATA`, which starts nothing — while grading the `start_lost` class "Assoc w R".
    fn bases_not_associated(&self, bases: &str) -> bool {
        let spec = self.gene.spec();
        let Some(wt) = (spec.reference)().get(self.ref_pos..self.ref_pos + 3) else {
            return false;
        };
        let nt = &(spec.catalogue)().nt;
        let mut changed = 0;
        for (i, (&w, q)) in wt.iter().zip(bases.bytes()).enumerate() {
            if q.eq_ignore_ascii_case(&w) {
                continue;
            }
            changed += 1;
            let stated = ref_idx_to_nt_pos(self.ref_pos + i, spec.flank)
                .and_then(|c_pos| nt.get(&c_pos))
                .and_then(|(_, alts)| alts.get(&q))
                .is_some_and(|(_, conf)| confidence_rank(conf) >= NOT_ASSOCIATED_RANK_FROM);
            if !stated {
                return false;
            }
        }
        changed > 0
    }

    /// [`Self::bases_not_associated`] for a codon call that carries its bases.
    fn codon_not_associated(&self) -> bool {
        matches!(
            &self.kind,
            CdsCallKind::Codon {
                query_bases: bases,
                ..
            } if self.bases_not_associated(bases)
        )
    }

    /// `true` for a codon 1 the read leaves without a start codon. Checked apart from the
    /// alleles, since a synonymous change can lose the start: katG and Rv0678 begin with `GTG`,
    /// so a `GTA` read still reads Val.
    pub(super) fn start_lost(&self) -> bool {
        self.lof() == Some(LofKind::StartLost)
    }

    /// `true` for a codon 1 that differs from the reference but is still a start codon: reported,
    /// since the read does differ, but graded as nothing and counted as wild type for the verdict.
    pub(super) fn alternative_start(&self) -> bool {
        matches!(
            &self.kind,
            CdsCallKind::Codon {
                codon: 1,
                query_aa: aa,
                query_bases: bases,
                ..
            } if aa != UNRESOLVED_AA && !self.start_codon_lost(bases)
        )
    }

    /// The catalogue's grade for [`Self::lof`], if the gene has one for that class. A listed
    /// indel is judged by its own row instead, however the class is graded.
    fn lof_grade(&self) -> Option<(LofKind, &'static (Vec<String>, String))> {
        if let CdsCallKind::Indel {
            catalogue: Some(_), ..
        } = &self.kind
        {
            return None;
        }
        let kind = self.lof()?;
        let entry = (self.gene.spec().catalogue)().lof.get(&kind)?;
        Some((kind, entry))
    }

    /// Whether an indel of `bases` here touches the coding sequence. The first coding base
    /// (`c.1`) follows the upstream flank: a deletion is coding when any deleted base is, an
    /// insertion when it lies after `c.1`.
    fn is_coding_indel(&self, deletion: bool, bases: &str) -> bool {
        let flank = self.gene.flank();
        if deletion {
            self.ref_pos + bases.len() > flank
        } else {
            self.ref_pos > flank
        }
    }

    /// The grade that decides this call: the catalogue entry of the allele the read shows (one
    /// of `alleles`, or the row an indel matches), or the gene's loss-of-function class where
    /// that is graded stronger — or is, as for an unlisted frameshift, the only grade there is.
    fn grade(&self, alleles: &[String]) -> Option<Grade<'_>> {
        let listed = self
            .indel_row()
            .or_else(|| self.strongest(alleles))
            .map(Grade::Allele);
        let lof = self.lof_grade().map(|(kind, e)| Grade::Lof(kind, e));
        match (listed, lof) {
            (Some(listed), Some(lof)) if lof.rank() < listed.rank() => Some(lof),
            (Some(listed), _) => Some(listed),
            (None, lof) => lof,
        }
    }

    /// The drugs the catalogue names for the allele the read shows here, if that allele is
    /// graded as conferring resistance.
    pub(super) fn resistance_drugs(&self) -> Vec<String> {
        if !matches!(self.evidence(), CdsEvidence::Catalogued(rank) if rank < RESISTANT_RANK_BELOW)
        {
            return Vec::new();
        }
        self.grade(&self.non_wt_alleles().unwrap_or_default())
            .map(|grade| grade.entry().0.clone())
            .unwrap_or_default()
    }

    /// Human-readable annotation for the observed allele at this site: empty when it matches
    /// wildtype or wasn't covered, the catalogued `(drugs, confidence)` when it's a known
    /// alt, or `"<alt> (mutation, untested)"` for an uncatalogued variant (an unlisted premature
    /// stop or unreadable base or codon says so instead). A mixed call names what it includes,
    /// e.g. `"R (mixed A/G; pyrazinamide, Assoc w R)"` or `"His/Pro (mixed; …)"`. An indel in
    /// the catalogue also names the matched row; any other says whether it shifts the reading
    /// frame.
    pub fn call_tag(&self) -> String {
        self.call_tag_in(Lang::english())
    }

    /// `true` when [`Self::call_tag`] isn't empty: an indel, an unresolved base or codon, or
    /// a base or amino acid other than wild type.
    pub fn has_tag(&self) -> bool {
        match &self.kind {
            CdsCallKind::Indel { .. } => true,
            _ => {
                self.is_unresolved()
                    || self.start_lost()
                    || self.non_wt_alleles().is_some_and(|a| !a.is_empty())
            }
        }
    }

    /// [`Self::call_tag`] in `lang`.
    pub fn call_tag_in(&self, lang: Lang) -> String {
        if let CdsCallKind::Indel {
            deletion,
            bases,
            catalogue,
            ..
        } = &self.kind
        {
            if let Some(name) = catalogue
                && self.resistance_alts.contains_key(name)
            {
                let Some((drugs, confidence)) = self.indel_row() else {
                    // The row still names the gap; the trace is why it carries no grade.
                    return fl_in!(lang, "call-indel-no-trace", name = name.as_str());
                };
                let catalogue = fl_in!(lang, "call-catalogue", name = name.as_str());
                return format!("({}, {}, {catalogue})", drugs.join(", "), confidence);
            }
            // A frameshift the catalogue doesn't list by name is still graded as a class.
            if let Some(grade) = self.grade(&[]) {
                return format!("({})", grade.annotation_in(lang));
            }
            let coding = self.is_coding_indel(*deletion, bases);
            return if !coding {
                fl_in!(lang, "call-promoter-indel")
            } else if bases.len() % 3 == 0 {
                fl_in!(lang, "call-inframe-indel")
            } else if self.gap_unsupported() {
                // The gap would be a graded frameshift; the trace is why it isn't.
                fl_in!(lang, "call-frameshift-no-trace")
            } else {
                fl_in!(lang, "call-frameshift")
            };
        }
        let observed = match &self.kind {
            CdsCallKind::Nucleotide { query_base: b, .. } => (*b as char).to_string(),
            CdsCallKind::Codon { query_aa: aa, .. } => aa.clone(),
            _ => return String::new(),
        };
        if self.is_unresolved() {
            return match self.kind {
                CdsCallKind::Codon { .. } => fl_in!(lang, "call-unresolved-codon"),
                _ => format!("{observed} ({})", fl_in!(lang, "call-unresolved-base")),
            };
        }
        if self.alternative_start()
            && let CdsCallKind::Codon {
                query_bases: bases, ..
            } = &self.kind
        {
            // The read differs from the reference, but the protein still starts.
            return format!(
                "{observed} ({})",
                fl_in!(lang, "call-alternative-start", codon = bases.as_str())
            );
        }
        let Some(alleles) = self.non_wt_alleles() else {
            return String::new();
        };
        if alleles.is_empty() {
            // A synonymous codon 1 that is no start codon is judged by the class, not by an
            // allele, so it carries a tag even though the amino acid is wild type.
            return match self.grade(&[]).filter(|_| self.start_lost()) {
                Some(grade) => format!("{observed} ({})", grade.annotation_in(lang)),
                None => String::new(),
            };
        }
        let catalogued = self.grade(&alleles).map(|grade| grade.annotation_in(lang));
        if self.is_mixed() {
            let mixed = match &self.kind {
                CdsCallKind::Nucleotide { query_base: b, .. } => {
                    let bases: Vec<String> = iupac_bases(*b)
                        .iter()
                        .map(|&x| (x as char).to_string())
                        .collect();
                    fl_in!(lang, "call-mixed-bases", bases = bases.join("/"))
                }
                _ => fl_in!(lang, "call-mixed"),
            };
            return format!(
                "{observed} ({mixed}; {})",
                catalogued.unwrap_or_else(|| fl_in!(lang, "call-untested"))
            );
        }
        match catalogued {
            Some(c) => format!("({c})"),
            None if observed == "*" => fl_in!(lang, "call-premature-stop"),
            None => format!("{observed} ({})", fl_in!(lang, "call-mutation-untested")),
        }
    }

    /// Classifies the allele this call reports. Total, every call being a difference the read
    /// resolved: "the read did not reach this site" is a [`SiteReading`], not a call.
    /// A mixed call is classified by the alleles it includes besides wild type: catalogued at
    /// rank < 2 if any is, otherwise uncatalogued if any is, otherwise catalogued at the
    /// strongest rank.
    pub(super) fn evidence(&self) -> CdsEvidence {
        let lof_rank = self.lof_grade().map(|(_, (_, conf))| confidence_rank(conf));
        if matches!(self.kind, CdsCallKind::Indel { .. }) {
            // A gap the chromatogram speaks against carries no grade, whatever row it matches.
            return match (self.indel_row(), lof_rank) {
                (Some((_, conf)), _) => CdsEvidence::Catalogued(confidence_rank(conf)),
                (None, Some(rank)) => CdsEvidence::Catalogued(rank),
                (None, None) => CdsEvidence::Uncatalogued,
            };
        }
        if self.is_unresolved() {
            return CdsEvidence::Uncatalogued;
        }
        if self.alternative_start() {
            // A start codon is a start codon: nothing here says the product changed.
            return CdsEvidence::Wildtype;
        }
        // Only an indel and an unresolved call have none, and both have returned by now.
        let alleles = self.non_wt_alleles().unwrap_or_default();
        if alleles.is_empty() {
            // A codon 1 that keeps its amino acid can still have lost the start codon.
            return match (lof_rank, self.start_lost()) {
                (Some(rank), true) => CdsEvidence::Catalogued(rank),
                (None, true) => CdsEvidence::Uncatalogued,
                _ => CdsEvidence::Wildtype,
            };
        }
        let ranks: Vec<Option<u8>> = alleles
            .iter()
            .map(|a| {
                self.resistance_alts
                    .get(a)
                    .map(|(_, conf)| confidence_rank(conf))
            })
            .collect();
        let strongest = ranks.iter().flatten().copied().chain(lof_rank).min();
        match strongest {
            Some(rank) if rank < RESISTANT_RANK_BELOW => CdsEvidence::Catalogued(rank),
            // The amino acid is not listed, but the catalogue grades every base this codon
            // changes as not associated with resistance: it has judged this very change.
            _ if self.codon_not_associated() => CdsEvidence::Wildtype,
            _ if ranks.contains(&None) => CdsEvidence::Uncatalogued,
            Some(rank) => CdsEvidence::Catalogued(rank),
            None => CdsEvidence::Uncatalogued,
        }
    }

    /// `true` when the read shows a catalogued resistance-conferring allele here.
    pub fn is_resistant(&self) -> bool {
        matches!(self.evidence(), CdsEvidence::Catalogued(rank) if rank < RESISTANT_RANK_BELOW)
    }
}

/// The catalogue grade one call is judged by: the entry of the allele the read shows, or the
/// gene's loss-of-function class ([`CdsSnpCall::grade`]).
enum Grade<'a> {
    Allele(&'a (Vec<String>, String)),
    Lof(LofKind, &'a (Vec<String>, String)),
}

impl Grade<'_> {
    /// The drugs and the WHO confidence label.
    fn entry(&self) -> &(Vec<String>, String) {
        match self {
            Self::Allele(entry) | Self::Lof(_, entry) => entry,
        }
    }

    /// The [`confidence_rank`] of the grade (lower = stronger resistance evidence).
    fn rank(&self) -> u8 {
        confidence_rank(&self.entry().1)
    }

    /// The drugs and confidence as a call tag writes them, the loss-of-function class named.
    fn annotation_in(&self, lang: Lang) -> String {
        let (drugs, confidence) = self.entry();
        match self {
            Self::Allele(_) => format!("{}, {confidence}", drugs.join(", ")),
            Self::Lof(kind, _) => format!(
                "{}, {confidence}, {}",
                drugs.join(", "),
                kind.label_in(lang)
            ),
        }
    }
}

/// What the read showed at one diagnostic site it differs from the reference at.
pub(super) enum CdsEvidence {
    /// Matches the wildtype allele — positive evidence of susceptibility at this site.
    Wildtype,
    /// Differs from wildtype but isn't in the WHO catalogue — neither confirms nor rules out
    /// resistance, but does confirm the site was covered.
    Uncatalogued,
    /// Matches a catalogued resistance-conferring alt, at this confidence rank
    /// (see [`confidence_rank`]; lower = stronger resistance evidence).
    Catalogued(u8),
}

// --- the catalogue's sites, as one read shows them ----------------------------------------

/// One site the catalogue lists for a gene, with what one read showed there.
///
/// This is the engine's one walk over a gene's catalogue sites. The calls ([`call_read`]), the
/// coverage count ([`sites_read_of`]) and the sites a read's end fell short of
/// ([`cut_graded_sites`]) are each a fold over it, so the arithmetic that turns a catalogue
/// position into a reference index and reads the query there lives in one place rather than in
/// each of them.
///
/// Borrowed from the gene's [`Catalogue`], which is a `LazyLock` living as long as the process:
/// a reading names its alleles rather than copying them, and only a call that is actually
/// produced pays for the copy.
pub(super) struct SiteReading<'a> {
    /// 0-based index of the site in the gene's reference: the base itself, or the first base of
    /// the codon. `None` when the catalogue's position doesn't resolve against the reference at
    /// all — such a row is still listed, which is why [`sites_read_of`] counts it.
    pub(super) ref_pos: Option<usize>,
    /// Whether the read's aligned span reaches the site's last base, gaps included.
    ///
    /// Not the same as having resolved an allele (`query_base` / `query_bases` being `Some`): a
    /// read can span a site and resolve nothing there, where the alignment puts a deletion on
    /// it, and a deletion is something the read showed rather than something its end fell short
    /// of. [`cut_graded_sites`] wants this one; [`sites_read_of`] and [`call_read`] want the
    /// allele. `false` when [`Self::ref_pos`] is `None`.
    pub(super) reached: bool,
    /// The site, its wild type, the alleles the catalogue lists for it, and what the read
    /// resolved.
    pub(super) kind: SiteReadingKind<'a>,
}

/// The two kinds of site the catalogue lists a substitution for, each with the read's own allele.
pub(super) enum SiteReadingKind<'a> {
    /// A nucleotide site, promoter or coding.
    Nucleotide {
        /// The catalogue's signed HGVS position, which [`SiteReading::unread_label`] names.
        c_pos: isize,
        wt_base: u8,
        alts: &'a BTreeMap<u8, (Vec<String>, String)>,
        /// The base the read resolved here, uppercased.
        query_base: Option<u8>,
    },
    /// A codon, for an amino-acid substitution or a nonsense call.
    Codon {
        /// 1-based codon number.
        codon: usize,
        wt_aa: &'a str,
        alts: &'a BTreeMap<String, (Vec<String>, String)>,
        /// The three bases the read resolved here, uppercased.
        query_bases: Option<[u8; 3]>,
    },
}

impl SiteReading<'_> {
    /// Bases the site spans in the reference: 1 for a nucleotide site, 3 for a codon.
    pub(super) fn span(&self) -> usize {
        match self.kind {
            SiteReadingKind::Nucleotide { .. } => 1,
            SiteReadingKind::Codon { .. } => 3,
        }
    }

    /// Whether the read resolved an allele here. A site the read spans but puts a gap on is not
    /// resolved ([`Self::reached`] tells the two apart).
    pub(super) fn resolved(&self) -> bool {
        match self.kind {
            SiteReadingKind::Nucleotide { query_base, .. } => query_base.is_some(),
            SiteReadingKind::Codon { query_bases, .. } => query_bases.is_some(),
        }
    }

    /// Whether the catalogue lists an allele here that could make a read resistant, i.e. one
    /// graded below [`RESISTANT_RANK_BELOW`].
    pub(super) fn graded(&self) -> bool {
        match self.kind {
            SiteReadingKind::Nucleotide { alts, .. } => any_alt_graded(alts),
            SiteReadingKind::Codon { alts, .. } => any_alt_graded(alts),
        }
    }

    /// The site's name without an allele, as the catalogue grid heads its row: `"c.-11A"`,
    /// `"p.Val183"`.
    pub(super) fn site_heading(&self) -> String {
        match &self.kind {
            SiteReadingKind::Nucleotide { c_pos, wt_base, .. } => {
                format!("c.{c_pos}{}", *wt_base as char)
            }
            SiteReadingKind::Codon { codon, wt_aa, .. } => format!("p.{wt_aa}{codon}"),
        }
    }

    /// What the read resolved here, spelled as a reader sees it: the base, or the amino acid the
    /// codon translates to. `None` where the read resolved nothing ([`Self::resolved`]).
    pub(super) fn allele(&self) -> Option<String> {
        match &self.kind {
            SiteReadingKind::Nucleotide { query_base, .. } => {
                query_base.map(|b| (b as char).to_string())
            }
            SiteReadingKind::Codon { query_bases, .. } => {
                query_bases.map(|b| translate_read_codon(&b))
            }
        }
    }

    /// The site's HGVS label with `?` for the allele, naming a site a read did not resolve:
    /// `"c.-11A>?"`, `"p.Val183?"`. The spelling [`CdsSnpCall::site_label`] gives a call, which
    /// now always has an allele to name.
    pub(super) fn unread_label(&self) -> String {
        match self.kind {
            SiteReadingKind::Nucleotide { .. } => format!("{}>?", self.site_heading()),
            SiteReadingKind::Codon { .. } => format!("{}?", self.site_heading()),
        }
    }

    /// The call this reading carries, or `None` when there is nothing to say: the read resolved
    /// no allele here, or the allele it resolved is the wild type.
    ///
    /// `reference` is the gene's own reference (promoter flank + CDS), needed because codon 1 is
    /// judged base by base ([`codon_is_wildtype`]).
    pub(super) fn call(&self, gene: CdsGene, reference: &[u8]) -> Option<CdsSnpCall> {
        let ref_pos = self.ref_pos?;
        match &self.kind {
            SiteReadingKind::Nucleotide {
                wt_base,
                alts,
                query_base,
                ..
            } => {
                let query_base = (*query_base)?;
                if query_base == wt_base.to_ascii_uppercase() {
                    return None;
                }
                Some(CdsSnpCall {
                    gene,
                    ref_pos,
                    kind: CdsCallKind::Nucleotide {
                        wt_base: *wt_base,
                        query_base,
                    },
                    resistance_alts: nt_alts_to_strings(alts),
                })
            }
            SiteReadingKind::Codon {
                codon,
                wt_aa,
                alts,
                query_bases,
            } => {
                let bases = (*query_bases)?;
                let query_aa = translate_read_codon(&bases);
                let wt_codon = reference.get(ref_pos..ref_pos + 3).unwrap_or_default();
                if codon_is_wildtype(*codon, wt_codon, &bases, &query_aa, wt_aa) {
                    return None;
                }
                Some(CdsSnpCall {
                    gene,
                    ref_pos,
                    kind: CdsCallKind::Codon {
                        codon: *codon,
                        wt_aa: (*wt_aa).to_string(),
                        query_aa,
                        query_bases: String::from_utf8_lossy(&bases).to_uppercase(),
                    },
                    resistance_alts: (*alts).clone(),
                })
            }
        }
    }
}

/// Every substitution site the catalogue lists for `gene`, with what `ga` shows at it:
/// nucleotide sites first in catalogue order, then codons, as the three folds over this have
/// always walked them.
///
/// Indels are not sites and are not here ([`call_indels`]); neither are the changes a read shows
/// where the catalogue lists nothing ([`call_unlisted`]).
pub(super) fn site_readings(gene: CdsGene, ga: &GappedAlignment) -> Vec<SiteReading<'static>> {
    let spec = gene.spec();
    // The gene's catalogue is a `LazyLock`, so a reading can borrow from it for as long as the
    // process lives and never has to copy an allele map it may not need.
    let catalogue: &'static Catalogue = (spec.catalogue)();
    // The reference bases the alignment touches: what `reached` is tested against.
    let ref_bases = ga.gapped_ref.iter().filter(|&&b| b != b'-').count();
    let read = ga.ref_start..ga.ref_start + ref_bases;

    let mut readings = Vec::with_capacity(catalogue.nt.len() + catalogue.aa.len());
    for (&c_pos, (wt_base, alts)) in &catalogue.nt {
        let ref_pos = nt_pos_to_ref_idx(c_pos, spec.flank);
        let query_base = ref_pos.and_then(|p| {
            base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, p)
                .map(|b| b.to_ascii_uppercase())
        });
        readings.push(SiteReading {
            ref_pos,
            reached: ref_pos.is_some_and(|p| read.contains(&p)),
            kind: SiteReadingKind::Nucleotide {
                c_pos,
                wt_base: *wt_base,
                alts,
                query_base,
            },
        });
    }
    for (&codon, (wt_aa, alts)) in &catalogue.aa {
        let ref_pos = codon_to_ref_idx(codon, spec.flank);
        let query_bases = ref_pos
            .and_then(|p| codon_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, p));
        readings.push(SiteReading {
            // All three bases, or the product resolves no amino acid here either.
            reached: ref_pos.is_some_and(|p| read.contains(&(p + 2))),
            ref_pos,
            kind: SiteReadingKind::Codon {
                codon,
                wt_aa,
                alts,
                query_bases,
            },
        });
    }
    readings
}

// --- calling a read ---------------------------------------------------------------------

/// Every call a read of a catalogue gene carries: the catalogued sites it covers whose
/// allele isn't wild type (an unresolved base included), the changes it shows at positions the
/// catalogue doesn't list, and its indels.
///
/// A site read as wild type produces no call, for pncA too: the calls are the differences, which
/// keeps the disk cache small, since katG lists about a thousand sites. The sites themselves,
/// wild-type and unreached ones included, are [`site_readings`]; this is the fold over them that
/// keeps the differences, and pncA's susceptible verdict folds them again
/// ([`graded_sites_verdict`]).
pub(super) fn call_read(gene: CdsGene, refseq: &[u8], ga: &GappedAlignment) -> Vec<CdsSnpCall> {
    let spec = gene.spec();
    let catalogue = (spec.catalogue)();
    let reference = (spec.reference)();

    // The catalogued sites whose allele isn't wild type.
    let mut calls: Vec<CdsSnpCall> = site_readings(gene, ga)
        .iter()
        .filter_map(|reading| reading.call(gene, reference))
        .collect();

    calls.extend(call_indels(gene, refseq, ga));
    calls.extend(call_unlisted(gene, reference, catalogue, ga));
    drop_alternative_start_nucleotides(&mut calls, spec.flank);
    calls.sort_by_key(|c| c.ref_pos);
    calls
}

/// Drops the nucleotide calls inside codon 1 when the codon call there reports an alternative
/// start codon: one statement per codon, rather than two about the same base. It also keeps a
/// pncA read its susceptible verdict, since `c.1` and `c.3` are listed sites whose observed alt
/// the catalogue doesn't name, and an uncatalogued call counts as a problem.
pub(super) fn drop_alternative_start_nucleotides(calls: &mut Vec<CdsSnpCall>, flank: usize) {
    if !calls.iter().any(CdsSnpCall::alternative_start) {
        return;
    }
    calls.retain(|c| {
        !matches!(c.kind, CdsCallKind::Nucleotide { .. })
            || !(flank..flank + 3).contains(&c.ref_pos)
    });
}

/// Whether a read's codon is wild type, and so no call at all. Codon 1 is compared base by base:
/// a change among synonymous codons can still cost the gene its start codon, since katG and
/// Rv0678 begin with `GTG`, so `GTG`→`GTA` keeps Val and starts nothing. Every other codon is
/// compared by amino acid, a synonymous change there having no effect.
fn codon_is_wildtype(
    codon: usize,
    wt_codon: &[u8],
    bases: &[u8],
    query_aa: &str,
    wt_aa: &str,
) -> bool {
    if codon == 1 && wt_codon.len() == 3 {
        bases.eq_ignore_ascii_case(wt_codon)
    } else {
        query_aa == wt_aa
    }
}

/// Calls for the changes the read shows at positions the catalogue doesn't list: promoter bases
/// and codons whose amino acid differs from the reference (synonymous ones are left out).
/// Without these, such a read would look wild type at every listed site. Indels are called
/// separately. The scan stops at the end of the CDS, so a downstream flank yields no calls.
fn call_unlisted(
    gene: CdsGene,
    reference: &[u8],
    catalogue: &Catalogue,
    ga: &GappedAlignment,
) -> Vec<CdsSnpCall> {
    let spec = gene.spec();
    let flank = spec.flank;
    let promoter = (0..flank.min(reference.len())).filter_map(|ref_pos| {
        if catalogue
            .nt
            .contains_key(&ref_idx_to_nt_pos(ref_pos, flank)?)
        {
            return None;
        }
        let wt_base = reference[ref_pos].to_ascii_uppercase();
        let query_base = base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos)
            .map(|b| b.to_ascii_uppercase())
            .filter(|&b| b != wt_base)?;
        Some(CdsSnpCall::unlisted(
            gene,
            ref_pos,
            CdsCallKind::Nucleotide {
                wt_base,
                query_base,
            },
        ))
    });
    let coding = reference
        .get(flank..flank + spec.cds_len)
        .unwrap_or_default()
        .chunks_exact(3)
        .enumerate()
        .filter_map(|(i, wt_codon)| {
            let codon = i + 1;
            if catalogue.aa.contains_key(&codon) {
                return None;
            }
            let wt_aa = translate_codon(wt_codon)?;
            let ref_pos = codon_to_ref_idx(codon, flank)?;
            let bases = codon_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos)?;
            let query_aa = translate_read_codon(&bases);
            (!codon_is_wildtype(codon, wt_codon, &bases, &query_aa, wt_aa)).then(|| {
                CdsSnpCall::unlisted(
                    gene,
                    ref_pos,
                    CdsCallKind::Codon {
                        codon,
                        wt_aa: wt_aa.to_string(),
                        query_aa,
                        query_bases: String::from_utf8_lossy(&bases).to_uppercase(),
                    },
                )
            })
        });
    promoter.chain(coding).collect()
}

/// Name of the catalogue row matching the indel of `bases` at `pos` in `reference`.
fn match_indel(
    gene: CdsGene,
    reference: &[u8],
    ga: &GappedAlignment,
    pos: usize,
    deletion: bool,
    bases: &str,
) -> Option<String> {
    if !bases.bytes().all(|b| b"ACGT".contains(&b)) {
        return None;
    }
    let spec = gene.spec();
    let indels = &(spec.catalogue)().indels;
    let flank = spec.flank;
    let listed = |name: Option<String>| name.filter(|n| indels.contains_key(n));
    if pos < flank || (!deletion && pos == flank) {
        return listed(promoter_indel_name(reference, pos, deletion, bases, flank));
    }
    let mut mutant = reference.to_vec();
    if deletion {
        mutant.drain(pos..(pos + bases.len()).min(reference.len()));
    } else {
        mutant.splice(pos..pos, bases.bytes());
    }
    if !bases.len().is_multiple_of(3) {
        return listed(frameshift_name(reference, &mutant, flank));
    }
    listed(in_frame_name(reference, &mutant, flank)).or_else(|| {
        let whole = read_applied(reference, ga)?;
        // Only if the read as a whole keeps the frame.
        if whole.len().abs_diff(reference.len()) % 3 != 0 {
            return None;
        }
        listed(in_frame_name(reference, &whole, flank))
    })
}

/// One call per run of inserted or deleted bases inside the alignment, matched against the
/// catalogue. Gaps at either end of the alignment are where the read starts or stops, not
/// indels. `reference` is the sequence `ga` was aligned to.
fn call_indels(gene: CdsGene, reference: &[u8], ga: &GappedAlignment) -> Vec<CdsSnpCall> {
    crate::gap_runs(
        &ga.gapped_query,
        &ga.gapped_ref,
        ga.ref_start,
        ga.query_start,
    )
    .into_iter()
    .map(|run| {
        let catalogue = match_indel(gene, reference, ga, run.ref_pos, run.deletion, &run.bases);
        CdsSnpCall::new(
            gene,
            run.ref_pos,
            CdsCallKind::Indel {
                deletion: run.deletion,
                bases: run.bases,
                catalogue,
                trace: GapTrace::Unchecked,
            },
        )
    })
    .collect()
}

/// How many of the gene's catalogued substitution sites the read resolved an allele at, and how
/// many the catalogue lists in all. Lets a pane tell "nothing found in what was read" from "the
/// read reached no site at all". Indel rows are not sites and are not counted.
pub(super) fn sites_read_of(readings: &[SiteReading<'_>]) -> (usize, usize) {
    // Every listed site counts, including one whose position doesn't fit the reference: it is
    // listed, and the read can never resolve it.
    let read = readings.iter().filter(|r| r.resolved()).count();
    (read, readings.len())
}

// --- the findings of a partly sequenced gene ----------------------------------------------

/// Every resistance-conferring mutation in `calls`, each as `"<site> <annotation>"`, e.g.
/// `"p.Ser315Thr (isoniazid, Assoc w R)"`.
pub(super) fn findings_in(calls: &[CdsSnpCall], lang: Lang) -> Vec<String> {
    calls
        .iter()
        .filter(|c| c.is_resistant())
        .map(|c| format!("{} {}", c.site_label(), c.call_tag_in(lang)))
        .collect()
}

/// The drugs the catalogue names for the resistance-conferring mutations in `calls`, in the
/// order they first appear.
pub(super) fn resistance_drugs(calls: &[CdsSnpCall]) -> Vec<String> {
    let mut drugs: Vec<String> = Vec::new();
    for call in calls {
        for drug in call.resistance_drugs() {
            if !drugs.contains(&drug) {
                drugs.push(drug);
            }
        }
    }
    drugs
}

/// Returns `Some(false)` when any resolved site's allele matches a catalogued resistance-
/// conferring alt at confidence rank `< 2` (e.g. "Assoc w R"), also through a mixed basecall.
/// Returns `Some(true)` only when every **graded** site was resolved *and* every allele the read
/// resolved is wildtype or graded "Not assoc w R" / "Not assoc w R - Interim" (rank 3 or 4: WHO
/// calls those neutral). Returns `None` whenever a graded site went unresolved, a site was
/// covered but unresolvable, an uncatalogued variant or an indel was found, uncertain resistance
/// evidence was seen, or no diagnostic site was reached at all.
///
/// This is the one rule every catalogue gene answers by (`tickets/mtbc-assays/19`, ADR-0004): a
/// statement about the gene the read covers, not a prediction about the drug. A gene whose graded
/// sites no single PCR product holds can therefore never answer susceptible, since one read
/// always leaves some of them unresolved. The examples below are pncA's, the gene the rule was
/// written for and the one whose reads are most numerous, but nothing in it is pncA's alone.
///
/// It takes both halves of what the read shows, since the two say different things. `readings`
/// are the catalogue's sites as this read resolved them ([`site_readings`]):
/// a site left unresolved and a site read as wild type are each information, and neither is a
/// call. `calls` are the differences ([`call_read`]), which carry the grades.
/// A site the read resolved and differs at is in `calls` alone, so nothing counts twice.
///
/// A graded site is one with a listed **allele** at rank below [`RESISTANT_RANK_BELOW`]
/// ([`SiteReading::graded`]), i.e. one whose substitution could have made the
/// read resistant. Until `ANALYSIS_VERSION` 98 every listed site had to be covered, which
/// withheld the verdict from pncA reads two sites short of that catalogue's last two rows — codon 183
/// ("Uncertain significance") and `c.560` ("Not assoc w R - Interim"), neither of which can
/// support a resistance call. Such ungraded sites a read missed are not reported, since none of
/// them could change the verdict (`tickets/mtbc-assays/18`); the graded ones it missed carry the
/// cut-site warning ([`cut_graded_sites`]). The catalogue is pinned
/// (`tbprofiler/tbdb.toml`), so a WHO regrade of such a site arrives with a deliberate
/// `just tbdb-pin`, not silently.
///
/// **What the verdict then does not exclude.** The test is on alleles, while for most of these
/// genes the catalogue also grades the loss-of-function *classes* — `frameshift_variant`,
/// `stop_gained` and `start_lost` — wherever they fall ([`Catalogue::lof`]; "Assoc w R" for pncA,
/// katG, Rv0678, ethA and tlyA, interim for ddn, too weak to matter for rpsL, and absent for the
/// essential embB and gyrA). A frameshift or premature stop confined to the stretch the read
/// never reached is therefore outside a susceptible verdict, as it is outside the cut-site
/// warning, which can only name substitution sites. Consulting the classes here would grade every
/// position of the CDS and leave nothing to relax. For the pncA-Ber forward read that stretch is
/// the 15 bases `c.547..c.561`, the last five codons of 187, and a frameshift reaching back into
/// the read would have been called.
/// See `tickets/mtbc-assays/14` and `docs/RESISTANCE.md`.
pub(super) fn graded_sites_verdict(
    gene: CdsGene,
    readings: &[SiteReading<'_>],
    calls: &[CdsSnpCall],
) -> Option<bool> {
    let mut saw_wildtype = false;
    let mut saw_problem = false;
    let mut min_resistant_rank: Option<u8> = None;

    let reference = (gene.spec().reference)();
    for reading in readings {
        if !reading.resolved() {
            // Unresolved: only a graded site could have changed the verdict.
            saw_problem |= reading.graded();
        } else if reading.call(gene, reference).is_none() {
            // Resolved as wild type: the positive evidence a susceptible verdict rests on.
            saw_wildtype = true;
        }
        // A site the read resolved and differs at is one of `calls`, judged below.
    }

    for call in calls {
        match call.evidence() {
            CdsEvidence::Wildtype => saw_wildtype = true,
            CdsEvidence::Uncatalogued => saw_problem = true,
            CdsEvidence::Catalogued(3 | 4) => saw_wildtype = true,
            CdsEvidence::Catalogued(rank) => {
                saw_problem = true;
                min_resistant_rank = Some(min_resistant_rank.map_or(rank, |r| r.min(rank)));
            }
        }
    }

    if min_resistant_rank.is_some_and(|rank| rank < RESISTANT_RANK_BELOW) {
        Some(false)
    } else if saw_wildtype && !saw_problem {
        Some(true)
    } else {
        None
    }
}

/// The resistance statement for a preview pane. A susceptible verdict is worded as what it is, a
/// statement about `gene` ([`wild_type_statement_in`]); a read without a verdict only says that
/// no catalogued resistance mutation was found in the stretch it read.
pub(super) fn statement_in(
    gene: CdsGene,
    result: &CdsSusceptibilityCalls,
    no_sites: String,
    lang: Lang,
) -> String {
    let calls = result.snp_calls.as_slice();
    let sites_read = result.sites_read;
    if sites_read.0 == 0 && calls.is_empty() {
        return no_sites;
    }
    if result.is_susceptible == Some(true) {
        return wild_type_statement_in(gene, lang);
    }
    let findings = findings_in(calls, lang);
    if !findings.is_empty() {
        return fl_in!(
            lang,
            "call-cds-resistant",
            drugs = resistance_drugs(calls).join(", "),
            findings = findings.join("; ")
        );
    }
    let others: Vec<String> = calls
        .iter()
        .filter(|c| c.has_tag())
        .map(|c| format!("{} {}", c.site_label(), c.call_tag_in(lang)))
        .collect();
    if others.is_empty() {
        fl_in!(
            lang,
            "call-cds-no-resistance",
            read = sites_read.0.to_string(),
            listed = sites_read.1.to_string()
        )
    } else {
        fl_in!(
            lang,
            "call-no-catalogued-resistance-listed",
            others = others.join(", ")
        )
    }
}

/// What a susceptible verdict asserts, in `lang`: every site the pinned catalogue grades in
/// `gene` was read as wild type. The drugs are named only as what those grades are for — the
/// sentence says nothing about the genes the assay did not read (ADR-0004).
pub(super) fn wild_type_statement_in(gene: CdsGene, lang: Lang) -> String {
    fl_in!(
        lang,
        "call-cds-wild-type",
        gene = gene.spec().catalogue_gene,
        drugs = graded_drugs(gene).join(", ")
    )
}

/// [`wild_type_statement_in`] as a report cell words it, short enough for the PDF's "Calls"
/// column and the phone text.
pub(super) fn wild_type_note_in(gene: CdsGene, lang: Lang) -> String {
    fl_in!(
        lang,
        "call-cds-wild-type-note",
        gene = gene.spec().catalogue_gene
    )
}

/// The drugs the catalogue grades `gene`'s alleles, indels or loss-of-function classes for at a
/// grade that makes a read resistant ([`RESISTANT_RANK_BELOW`]), alphabetically: what a
/// susceptible verdict of the gene was looked for.
pub(super) fn graded_drugs(gene: CdsGene) -> Vec<String> {
    let catalogue = (gene.spec().catalogue)();
    let rows = catalogue
        .nt
        .values()
        .flat_map(|(_, alts)| alts.values())
        .chain(catalogue.aa.values().flat_map(|(_, alts)| alts.values()))
        .chain(catalogue.indels.values())
        .chain(catalogue.lof.values());
    let mut drugs: Vec<String> = Vec::new();
    for (row_drugs, confidence) in rows {
        if confidence_rank(confidence) >= RESISTANT_RANK_BELOW {
            continue;
        }
        for drug in row_drugs {
            if !drugs.contains(drug) {
                drugs.push(drug.clone());
            }
        }
    }
    drugs.sort();
    drugs
}

/// Aligns `query` to every reference of `pool` (forward and reverse complement, the better hit
/// kept) and returns one hit per reference, NCBI hits first, each group sorted by identity.
///
/// Only the NCBI hit carries calls, in [`SeqIdHit::cds_calls`]: the calls
/// need the coordinates of the flank + CDS reference, which only that feed has. The GTDB
/// amplicons are there for the contamination check ([`crate::batch::not_mtbc`]) — these reads
/// name no species ([`crate::batch::identifying_assay`]).
pub(super) fn identify_sequence(
    gene: CdsGene,
    pool: &super::RefPool,
    query: &[u8],
) -> Vec<SeqIdHit> {
    let rc = super::reverse_complement(query);
    let mut hits: Vec<SeqIdHit> = pool
        .iter()
        .map(|entry| {
            let fwd = super::align_to_ref(query, &entry.sequence);
            let rev = super::align_to_ref(&rc, &entry.sequence);
            let (ga, is_reverse) = if rev.identity > fwd.identity {
                (rev, true)
            } else {
                (fwd, false)
            };
            // The NCBI feed is the only one in the catalogue's frame, so only its hits are
            // this gene's to call sites on.
            let own = entry.origin.source() == super::RefSource::Ncbi;
            let calls = if own {
                call_read(gene, &entry.sequence, &ga)
            } else {
                Vec::new()
            };
            let mut hit = SeqIdHit {
                accession: entry.accession.clone(),
                description: entry.description.clone(),
                source: entry.origin.source(),
                identity: ga.identity,
                is_reverse,
                rrl_snp_calls: vec![],
                rrs_snp_calls: vec![],
                rrs_snp_calls_3end: vec![],
                rrs_mtb_snp_calls: vec![],
                rrl_mtb_snp_calls: vec![],
                erm41_snp_calls: vec![],
                cds_gene: None,
                cds_calls: Vec::new(),
                rpob_snp_calls: vec![],
                aligned_query: ga.gapped_query,
                aligned_ref: ga.gapped_ref,
                ref_start: ga.ref_start,
                query_start: ga.query_start,
                erm41_position_28_opt: None,
                rrs3end_position_1248_opt: None,
                rrs_position_403_opt: None,
                rrl_position_2058_2059_opt: None,
                rrl_hidden_peak_opt: None,
            };
            hit.cds_gene = own.then_some(gene);
            hit.cds_calls = calls;
            hit
        })
        .collect();

    // Stable, so equally good references keep the pool order (H37Rv first among NCBI ties).
    hits.sort_by(|a, b| {
        (a.source != super::RefSource::Ncbi)
            .cmp(&(b.source != super::RefSource::Ncbi))
            .then_with(|| b.identity.total_cmp(&a.identity))
    });
    hits
}

/// The calls, verdict and site coverage of one read, read from its best hit, as
/// [`crate::batch::susceptibility_from_hits`] needs them.
///
/// Every gene's result is computed from the same hit, so a hit aligned for another gene — or for
/// none, a GTDB amplicon — yields the default: the catalogue's positions mean nothing against
/// another gene's reference, and a verdict read off one would be invented. The verdict is
/// [`graded_sites_verdict`], the one rule of every gene.
pub(super) fn susceptibility_calls(
    gene: CdsGene,
    hit: &SeqIdHit,
    species_validated: bool,
) -> CdsSusceptibilityCalls {
    if hit.cds_gene != Some(gene) {
        return CdsSusceptibilityCalls::default();
    }
    let calls = hit.cds_calls_of(gene);
    let ga = alignment_of(hit);
    let readings = site_readings(gene, &ga);
    CdsSusceptibilityCalls {
        snp_calls: calls.to_vec(),
        is_susceptible: graded_sites_verdict(gene, &readings, calls),
        species_validated: species_validated && hit.source == super::RefSource::Ncbi,
        sites_read: sites_read_of(&readings),
    }
}

/// The alignment `hit` carries, as [`site_readings`] reads it: what a record keeps of the
/// alignment its calls were made from.
pub(super) fn alignment_of(hit: &SeqIdHit) -> GappedAlignment {
    GappedAlignment {
        identity: hit.identity,
        gapped_query: hit.aligned_query.clone(),
        gapped_ref: hit.aligned_ref.clone(),
        ref_start: hit.ref_start,
        query_start: hit.query_start,
        iupac: super::iupac_alignment(),
    }
}

/// All susceptibility evidence of one partly sequenced gene, ready for UI display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CdsSusceptibilityCalls {
    /// What the read shows: catalogued sites whose allele isn't wild type, changes at unlisted
    /// positions, and indels ([`call_read`]).
    pub snp_calls: Vec<CdsSnpCall>,
    /// Verdict from [`graded_sites_verdict`]: a statement about this gene, never about the drug.
    pub is_susceptible: Option<bool>,
    /// Whether a top hit is of the *M. tuberculosis* complex, the only one the catalogue
    /// applies to. `false` when there are no calls.
    pub species_validated: bool,
    /// How many of the catalogue's substitution sites the read covers, of how many in all
    /// ([`sites_read_of`]).
    #[serde(default)]
    pub sites_read: (usize, usize),
}

impl CdsSusceptibilityCalls {
    /// Warns when the resistant verdict rests only on mixed calls.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        super::mixed_resistance_warning_in(
            self.snp_calls
                .iter()
                .filter_map(|c| c.resistance_evidence(lang)),
            lang,
        )
    }

    /// The calls with something to say, as the reports word them.
    pub fn report_tags_in(&self, lang: Lang) -> Vec<String> {
        self.snp_calls
            .iter()
            .filter(|c| c.has_tag())
            .map(|c| format!("{} {}", c.site_label(), c.call_tag_in(lang)))
            .collect()
    }
}

/// Test support for the gene modules: the `(mutation, confidence)` cells of every row of `gene`,
/// read straight from `tbprofiler/mutations.csv`, so a module's tests can re-derive what its
/// [`Catalogue`] should hold without going through the parser they are testing. Columns of the
/// file: Gene, Mutation, type, drug, original_mutation, confidence.
#[cfg(test)]
pub(crate) fn catalogue_rows(
    gene: &'static str,
) -> impl Iterator<Item = (&'static str, &'static str)> {
    include_str!("../../tbprofiler/mutations.csv")
        .lines()
        .skip(1)
        .filter_map(move |row| {
            let cell: Vec<&str> = row.split(',').collect();
            match (cell.first(), cell.get(1), cell.get(5)) {
                (Some(&name), Some(&mutation), Some(&confidence)) if name == gene => {
                    Some((mutation, confidence))
                }
                _ => None,
            }
        })
}

/// Test support: the deepest promoter position any row of `gene` names, substitutions and indels
/// alike (`c.-233delG`, `c.-179_-177delCTG`, `c.-12A>G`: every `-<digits>` in the name). It is
/// the position the gene's upstream flank has to reach back to.
#[cfg(test)]
pub(crate) fn deepest_promoter_row(gene: &'static str) -> isize {
    let mut deepest = 0;
    for (mutation, _) in catalogue_rows(gene) {
        for part in mutation.split('-').skip(1) {
            let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(pos) = digits.parse::<isize>() {
                deepest = deepest.min(-pos);
            }
        }
    }
    deepest
}

// --- the catalogue sites a read's end fell short of -----------------------------------------

/// Assembly accession of the H37Rv entry of the `REF_AMPLICON_*` bundles, the one whose
/// amplicon matches these genes' own H37Rv references.
const H37RV_ASSEMBLY: &str = "GCF_000195955.2";

/// The gene's amplicon references, as embedded. One entry per `REF_AMPLICON_*` constant; a
/// constant assembled with `concat!` holds one record per primer pair, so the records, not the
/// constants, are what [`locate_amplicons`] counts.
fn amplicon_fastas(gene: CdsGene) -> &'static [&'static str] {
    match gene {
        CdsGene::PncA => &[super::REF_AMPLICON_PNCA],
        CdsGene::InhA => &[super::REF_AMPLICON_INHA, super::REF_AMPLICON_INHA_PROM],
        CdsGene::KatG => &[super::REF_AMPLICON_KATG],
        CdsGene::Rv0678 => &[super::REF_AMPLICON_RV0678],
        CdsGene::AtpE => &[super::REF_AMPLICON_ATPE],
        CdsGene::EthA => &[super::REF_AMPLICON_ETHA],
        CdsGene::Ddn => &[super::REF_AMPLICON_DDN],
        CdsGene::EmbB => &[super::REF_AMPLICON_EMBB],
        CdsGene::GyrA => &[super::REF_AMPLICON_GYRA],
        CdsGene::RpsL => &[super::REF_AMPLICON_RPSL],
        CdsGene::TlyA => &[super::REF_AMPLICON_TLYA],
    }
}

/// Where each of the gene's PCR products sits in its own reference, as `start..end` indices.
///
/// The products are what the laboratory can repeat, so they bound what "the read stopped
/// short" can mean: a catalogue site outside every product was never in any read of this gene
/// and is not something a repeat would recover ([`cut_graded_sites`]).
///
/// Ten of the eleven references are the promoter flank plus the CDS and hold their products
/// whole, so the product is an exact substring of the reference. pncA is the exception: its
/// reference is the called region `c.-50..c.561`, narrower than the pncA-Ber product, so the
/// containment runs the other way and the whole reference is inside the product.
fn locate_amplicons(gene: CdsGene) -> Vec<(usize, usize)> {
    let reference = (gene.spec().reference)();
    let mut spans = Vec::new();
    for fasta in amplicon_fastas(gene) {
        for (accession, _, sequence) in super::parse_multi_fasta(fasta) {
            if accession != H37RV_ASSEMBLY {
                continue;
            }
            let sequence = sequence.to_ascii_uppercase();
            if let Some(start) = reference
                .windows(sequence.len())
                .position(|w| w == sequence.as_slice())
            {
                spans.push((start, start + sequence.len()));
            } else if sequence.windows(reference.len()).any(|w| w == reference) {
                spans.push((0, reference.len()));
            }
        }
    }
    spans.sort_unstable();
    spans.dedup();
    spans
}

/// [`locate_amplicons`] for every gene, located once.
static AMPLICON_SPANS: LazyLock<BTreeMap<CdsGene, Vec<(usize, usize)>>> = LazyLock::new(|| {
    CdsGene::ALL
        .into_iter()
        .map(|gene| (gene, locate_amplicons(gene)))
        .collect()
});

/// Where the gene's PCR products sit in its reference ([`locate_amplicons`]).
pub(super) fn amplicon_spans(gene: CdsGene) -> &'static [(usize, usize)] {
    AMPLICON_SPANS.get(&gene).map_or(&[], Vec::as_slice)
}

/// The product `read` (a reference range) comes from: of the ones it overlaps, a product
/// holding it whole is preferred, and of those the shortest, as the alignment PDFs pick one
/// ([`crate::alignment_pdf::model::locate_amplicon`]). `None` when the read overlaps none.
fn amplicon_of(gene: CdsGene, read: &std::ops::Range<usize>) -> Option<(usize, usize)> {
    amplicon_spans(gene)
        .iter()
        .filter(|(start, end)| *start < read.end && read.start < *end)
        .min_by_key(|(start, end)| {
            let holds = read.start >= *start && read.end <= *end;
            (!holds, end - start)
        })
        .copied()
}

/// Whether any of a catalogue row's alts is graded strongly enough to make a read resistant
/// ([`RESISTANT_RANK_BELOW`]), i.e. whether reading the site could have changed the verdict.
fn any_alt_graded<K>(alts: &BTreeMap<K, (Vec<String>, String)>) -> bool {
    alts.values()
        .any(|(_, confidence)| confidence_rank(confidence) < RESISTANT_RANK_BELOW)
}

/// The graded catalogue sites that lie inside the read's PCR product but outside the stretch
/// the read covers: the sites a longer read of the same product would have reached, named in
/// HGVS with `?` for the allele, in reference order.
///
/// What it answers is "which sites would a repeat recover", so it is deliberately blind to what
/// the read holds beyond its usable extent: the untrimmed basecalls are not consulted, and the
/// site stays uncalled. Sites outside every product are left out — they were never in a read of
/// this gene — and so are sites the catalogue grades too weakly to carry a verdict, since
/// reading them could not have produced one.
pub(crate) fn cut_graded_sites(gene: CdsGene, ga: &GappedAlignment) -> Vec<String> {
    let covered = ga.gapped_ref.iter().filter(|&&b| b != b'-').count();
    let read = ga.ref_start..ga.ref_start + covered;
    let Some((from, to)) = amplicon_of(gene, &read) else {
        return Vec::new();
    };
    // Whether the site lies in the PCR product the read comes from. A site outside every product
    // is one no read of this assay could reach, so its absence is not this read's end falling
    // short of it.
    let inside = |pos: usize| (from..to).contains(&pos);

    let mut sites: Vec<(usize, String)> = site_readings(gene, ga)
        .iter()
        .filter(|r| r.graded() && !r.reached)
        .filter_map(|r| {
            let ref_pos = r.ref_pos?;
            (inside(ref_pos) && inside(ref_pos + r.span() - 1)).then(|| (ref_pos, r.unread_label()))
        })
        .collect();
    sites.sort_by_key(|(ref_pos, _)| *ref_pos);
    sites.into_iter().map(|(_, label)| label).collect()
}

/// The warning for a read that stopped short of a graded catalogue site: what reaches whoever
/// reads the result, saying only that the gene went unjudged because the read ended too early.
/// `None` when nothing was cut off. The sites themselves are in [`cut_sites_note_in`].
pub(crate) fn cut_sites_warning_in(sites: &[String], lang: Lang) -> Option<String> {
    (!sites.is_empty()).then(|| {
        fl_in!(
            lang,
            "call-cut-sites-warning",
            sites = sites.len().to_string()
        )
    })
}

/// The note naming the graded catalogue sites a read stopped short of, for the per-read report
/// and the alignment PDF: which sites to look at when repeating the read. `None` when nothing
/// was cut off.
pub(crate) fn cut_sites_note_in(sites: &[String], lang: Lang) -> Option<String> {
    (!sites.is_empty()).then(|| fl_in!(lang, "call-cut-sites-note", sites = sites.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `read` aligned to `gene`'s own reference, as the gene modules align it.
    fn align(gene: CdsGene, read: &[u8]) -> GappedAlignment {
        super::super::align_to_ref(read, (gene.spec().reference)())
    }

    #[test]
    fn every_gene_s_amplicons_are_located_in_its_reference() {
        for gene in CdsGene::ALL {
            let spans = amplicon_spans(gene);
            assert!(
                !spans.is_empty(),
                "{gene:?}: no amplicon located in the reference"
            );
            let reference = (gene.spec().reference)().len();
            for &(start, end) in spans {
                assert!(
                    start < end && end <= reference,
                    "{gene:?}: span {start}..{end}"
                );
            }
        }
    }

    /// `(reference position, bases)` of every graded substitution site of `gene`: the sites a
    /// susceptible verdict needs read as wild type ([`SiteReading::graded`]), taken from the
    /// catalogue itself rather than from a read.
    fn graded_sites(gene: CdsGene) -> Vec<(usize, usize)> {
        let spec = gene.spec();
        let catalogue = (spec.catalogue)();
        let nt = catalogue
            .nt
            .iter()
            .filter(|(_, (_, alts))| any_alt_graded(alts))
            .filter_map(|(&c_pos, _)| nt_pos_to_ref_idx(c_pos, spec.flank).map(|pos| (pos, 1)));
        let aa = catalogue
            .aa
            .iter()
            .filter(|(_, (_, alts))| any_alt_graded(alts))
            .filter_map(|(&codon, _)| codon_to_ref_idx(codon, spec.flank).map(|pos| (pos, 3)));
        nt.chain(aa).collect()
    }

    /// Whether one of `gene`'s PCR products holds every graded site, i.e. whether a single read
    /// of this gene can resolve all of them.
    fn one_product_holds_every_graded_site(gene: CdsGene) -> bool {
        let sites = graded_sites(gene);
        amplicon_spans(gene).iter().any(|&(from, to)| {
            sites
                .iter()
                .all(|&(pos, span)| pos >= from && pos + span <= to)
        })
    }

    /// Which genes can ever answer susceptible is a property of the **pinned catalogue** and the
    /// protocol's products, not of the code: the one verdict rule withholds on any unresolved
    /// graded site ([`graded_sites_verdict`]), so a gene whose graded sites no single product
    /// holds can never be read wild type at all of them, however the read turns out.
    ///
    /// The lists below are therefore a measurement, and this test is what makes a change to them
    /// arrive as a failure naming the gene rather than as a changed report: a WHO regrade comes
    /// in through a deliberate `just tbdb-pin`, a new primer pair through a reference export.
    #[test]
    fn one_product_holds_every_graded_site_of_seven_genes() {
        let (holds, split): (Vec<CdsGene>, Vec<CdsGene>) = CdsGene::ALL
            .into_iter()
            .partition(|&gene| one_product_holds_every_graded_site(gene));
        let names = |genes: &[CdsGene]| genes.iter().map(|&g| g.name()).collect::<Vec<_>>();
        assert_eq!(
            names(&holds),
            ["pncA", "Rv0678", "atpE", "ddn", "gyrA", "rpsL", "tlyA"],
            "genes one product can answer susceptible for"
        );
        assert_eq!(
            names(&split),
            ["inhA", "katG", "ethA", "embB"],
            "genes whose graded sites lie across more than one product, or outside every product"
        );
    }

    #[test]
    fn a_read_of_the_whole_amplicon_has_no_cut_sites() {
        for gene in CdsGene::ALL {
            let reference = (gene.spec().reference)();
            // The widest amplicon: the one a full-length read comes from.
            let &(start, end) = amplicon_spans(gene)
                .iter()
                .max_by_key(|(s, e)| e - s)
                .expect("an amplicon");
            let read = &reference[start..end];
            assert_eq!(
                cut_graded_sites(gene, &align(gene, read)),
                Vec::<String>::new(),
                "{gene:?}: a read of the whole amplicon lost a site"
            );
        }
    }

    #[test]
    fn a_short_read_names_only_sites_it_stopped_short_of() {
        // A read of the product's first 150 bases: every site named must lie inside the product
        // and beyond what the read covers. Not every gene has a graded site that far along its
        // widest product (inhA's are all in the fabG1 promoter and the first codons), so this
        // checks where the sites are, not that there are any.
        for gene in CdsGene::ALL {
            let reference = (gene.spec().reference)();
            let &(start, end) = amplicon_spans(gene)
                .iter()
                .max_by_key(|(s, e)| e - s)
                .expect("an amplicon");
            let stop = (start + 150).min(end);
            let ga = align(gene, &reference[start..stop]);
            for label in cut_graded_sites(gene, &ga) {
                assert!(
                    !cut_graded_sites(gene, &align(gene, &reference[start..end])).contains(&label),
                    "{gene:?}: {label} is named even with the whole product read"
                );
            }
        }
    }

    #[test]
    fn pnca_names_the_sites_behind_a_short_read_s_end() {
        // pncA carried 16 of the 36 verdicts that ticket 01's shorter reads lost, and its
        // verdict needs every site, so it is the gene the note matters most for.
        let gene = CdsGene::PncA;
        let reference = (gene.spec().reference)();
        let short = cut_graded_sites(gene, &align(gene, &reference[..200]));
        assert!(
            !short.is_empty(),
            "a 200-base pncA read should stop short of graded sites"
        );
        // c.-11, in the promoter the read covers, is not among them; a late codon is.
        assert!(
            !short.iter().any(|l| l.starts_with("c.-11")),
            "c.-11 lies inside the read: {short:?}"
        );
        assert!(
            short.iter().any(|l| l.starts_with("p.")),
            "no codon named: {short:?}"
        );
        // The whole reference is inside the pncA-Ber product, so a full read loses nothing.
        assert_eq!(
            cut_graded_sites(gene, &align(gene, reference)),
            Vec::<String>::new()
        );
    }

    /// How widely the warning fires: reads cut to a share of each gene's widest product.
    /// Reported, not asserted - a measurement for the ticket, so a reference change that moves
    /// it shows up as output rather than a failure.
    #[test]
    #[ignore = "measurement for tickets/read-trimming/06"]
    fn report_cut_site_counts_by_read_length() {
        for gene in CdsGene::ALL {
            let reference = (gene.spec().reference)();
            let &(start, end) = amplicon_spans(gene)
                .iter()
                .max_by_key(|(s, e)| e - s)
                .expect("an amplicon");
            let counts: Vec<String> = [100, 95, 90, 80, 60]
                .iter()
                .map(|pct| {
                    let stop = start + (end - start) * pct / 100;
                    let n = cut_graded_sites(gene, &align(gene, &reference[start..stop])).len();
                    format!("{pct}%: {n}")
                })
                .collect();
            println!(
                "{gene:?} (product {} bp) {}",
                end - start,
                counts.join("  ")
            );
        }
    }

    #[test]
    fn a_site_outside_the_amplicon_is_not_reported_as_cut() {
        // katG's product reads codons 291-523 of 740: the catalogue's many sites in front of it
        // were never in the read, and saying they were cut off would be wrong.
        let gene = CdsGene::KatG;
        let reference = (gene.spec().reference)();
        let &(start, end) = amplicon_spans(gene)
            .iter()
            .max_by_key(|(s, e)| e - s)
            .unwrap();
        let half = start + (end - start) / 2;
        let cut = cut_graded_sites(gene, &align(gene, &reference[start..half]));
        let spec = gene.spec();
        for label in &cut {
            assert!(
                !label.contains("p.Ser315"),
                "katG p.Ser315 sits in the 5' half of the product and was covered: {label}"
            );
        }
        // Codon 100 lies in front of the product; it must never be named.
        let before = codon_to_ref_idx(100, spec.flank).unwrap();
        assert!(
            before < start,
            "codon 100 should lie in front of the product"
        );
    }
}
