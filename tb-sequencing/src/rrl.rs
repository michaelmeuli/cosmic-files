//! 23S rRNA (rrl) of non-tuberculous mycobacteria (MCLR primers): species identification
//! ([`identify_sequence_rrl_ntm`]) and macrolide resistance calls. The catalogue SNPs exist for
//! *M. abscessus*, *M. avium* and *M. intracellulare*; *M. tuberculosis* complex reads are in
//! [`rrl_mtb`](super::rrl_mtb).
//!
//! Mirrors [`erm41`](super::erm41)'s two-line-of-evidence structure: a fixed diagnostic position
//! ([`RrlPosition2058_2059`], the wildtype-vs-mutant call at *E. coli* positions 2058/2059) plus
//! a broader catalogue of resistance-conferring SNPs ([`RrlSnpCall`]) parsed from ntm-db's
//! per-species `variants.csv`, combined in [`is_susceptible_rrl`].

use super::{
    Ab1Channels, GappedAlignment, REF_NTMDB_RRL, RefEntry, RefOrigin, RefPool, ResistanceEvidence,
    SeqIdHit, align_to_ref, base_at_ref_pos, iupac_bases, mixed_resistance_warning_in,
    mixed_with_susceptible, ref_pool, trim_alignment_ends,
};
use super::{REF_AMPLICON_RRL, REF_MYCO_RRL, RRL_ANCHOR_L, RRL_ANCHOR_R};
use super::{ecoli_prefix, reverse_complement};
use crate::fl_in;
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Maps a reference position to `(wt_base, alts)` where `alts` maps each resistance alt to
/// `(drugs, E.coli nomenclature)`.
type RrlSnpMap = BTreeMap<usize, (u8, BTreeMap<u8, (Vec<String>, String)>)>;

/// *E. coli* positions of the two diagnostic bases read between the anchors.
const ECOLI_2058_2059: [u32; 2] = [2058, 2059];

/// A second trace peak counts as a possible mixed population when it reaches this fraction of
/// the stronger of the two signals.
const RRL_SECONDARY_PEAK_RATIO: f32 = 0.25;

/// Scans on either side of a called peak that are searched for a channel's local maximum.
const PEAK_SEARCH_SCANS: usize = 3;

/// A second peak at *E. coli* 2058 or 2059 that the basecall (wild-type A) doesn't show.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RrlHiddenPeak {
    /// *E. coli* position, 2058 or 2059.
    pub ecoli: u32,
    /// Base of the second peak, on the forward (rRNA) strand.
    pub base: u8,
    /// Trace height of the second peak.
    pub second_height: i16,
    /// Trace height of the called base.
    pub called_height: i16,
}

/// The strongest second peak at *E. coli* 2058/2059 among the sites called A, if it reaches
/// [`RRL_SECONDARY_PEAK_RATIO`]. Basecallers can write a single base for a mixed position, even
/// the weaker one. Only true local maxima count, so the shoulder of a neighbouring peak doesn't.
/// `None` also when the site isn't found in the basecalls.
pub(crate) fn secondary_peak_2058_2059(chrom: &Ab1Channels) -> Option<RrlHiddenPeak> {
    let (_, _, is_reverse, first) = find_rrl_ntm_display_window(&chrom.bases, &chrom.peak_locs)?;
    // In read order: 2058, 2059 forward; the complements of 2059, 2058 on a reverse read.
    let (positions, wildtype) = if is_reverse {
        ([2059, 2058], b'T')
    } else {
        (ECOLI_2058_2059, b'A')
    };
    let mut found: Option<(f32, RrlHiddenPeak)> = None;
    for (offset, ecoli) in positions.into_iter().enumerate() {
        let i = usize::from(first) + offset;
        let (Some(&base), Some(&scan)) = (chrom.bases.get(i), chrom.peak_locs.get(i)) else {
            continue;
        };
        if !base.eq_ignore_ascii_case(&wildtype) {
            continue;
        }
        let peak = |b: u8| {
            chrom
                .channel_for_base(b)
                .and_then(|c| local_peak(&chrom.channels[c], usize::from(scan)))
        };
        let called = peak(wildtype).unwrap_or(0);
        let Some((second, other)) = b"ACGT"
            .iter()
            .filter(|&&b| b != wildtype)
            .filter_map(|&b| peak(b).map(|height| (height, b)))
            .max_by_key(|&(height, _)| height)
        else {
            continue;
        };
        let ratio = f32::from(second) / f32::from(second.max(called).max(1));
        if ratio >= RRL_SECONDARY_PEAK_RATIO && found.is_none_or(|(r, _)| ratio > r) {
            let base = if is_reverse {
                reverse_complement(&[other])[0]
            } else {
                other
            };
            let hidden = RrlHiddenPeak {
                ecoli,
                base,
                second_height: second,
                called_height: called,
            };
            found = Some((ratio, hidden));
        }
    }
    found.map(|(_, hidden)| hidden)
}

/// The highest local maximum of `trace` within [`PEAK_SEARCH_SCANS`] of `scan`.
pub(crate) fn local_peak(trace: &[i16], scan: usize) -> Option<i16> {
    (scan.saturating_sub(PEAK_SEARCH_SCANS).max(1)..=scan + PEAK_SEARCH_SCANS)
        .filter(|&i| i + 1 < trace.len())
        .filter(|&i| trace[i] > 0 && trace[i] >= trace[i - 1] && trace[i] >= trace[i + 1])
        .map(|i| trace[i])
        .max()
}

/// The call at rrl positions 2058/2059 (*E. coli* numbering), the two best-characterized
/// macrolide resistance sites in 23S rRNA.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum RrlPosition2058_2059 {
    /// Both positions match wildtype (A2058 and A2059) — susceptible.
    SusceptibleWildtype,
    /// Either position carries a non-wildtype base, or a mixed basecall that includes one
    /// (e.g. `R` = A/G, a heteroresistant population) — resistance-conferring.
    ResistanceConferringMutation,
    /// Both anchors were found but a base between them is unresolved (`N`) and the other is
    /// wildtype. Item metadata also shows a missing call (anchors not found) as `Undetermined`.
    Undetermined,
    /// Resistance-conferring only through a mixed basecall that also includes wild-type A
    /// (e.g. `R` = A/G); resistant, with a warning.
    MixedMutation,
}

impl std::fmt::Display for RrlPosition2058_2059 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SusceptibleWildtype => write!(f, "A2058/A2059 wildtype"),
            Self::ResistanceConferringMutation => write!(f, "Mutation 2058/2059"),
            Self::Undetermined => write!(f, "2058/2059 undetermined"),
            Self::MixedMutation => write!(f, "Mutation 2058/2059 (mixed basecall)"),
        }
    }
}

impl RrlPosition2058_2059 {
    /// The call as the preview and the PDFs show it, in `lang`. [`Display`](std::fmt::Display)
    /// is the English one the CSV report writes.
    #[must_use]
    pub fn label(&self, lang: Lang) -> String {
        match self {
            Self::SusceptibleWildtype => fl_in!(lang, "call-rrl-position-wt"),
            Self::ResistanceConferringMutation => fl_in!(lang, "call-rrl-position-mutation"),
            Self::Undetermined => fl_in!(lang, "call-rrl-position-undetermined"),
            Self::MixedMutation => fl_in!(lang, "call-rrl-position-mixed"),
        }
    }
}

impl RrlPosition2058_2059 {
    /// Returns `Some(true)` for wildtype (susceptible), `Some(false)` for a
    /// resistance-conferring mutation, and `None` when the call is undetermined.
    pub fn is_susceptible(&self) -> Option<bool> {
        match self {
            Self::SusceptibleWildtype => Some(true),
            Self::ResistanceConferringMutation | Self::MixedMutation => Some(false),
            Self::Undetermined => None,
        }
    }

    /// The bases at 2058 and 2059: the two bases right after [`RRL_ANCHOR_L`], if
    /// [`RRL_ANCHOR_R`] follows them. Forward orientation only; `None` if the anchors aren't
    /// found that way.
    fn call_position_2058_2059(read: &[u8]) -> Option<(u8, u8)> {
        let anchor_len = RRL_ANCHOR_L.len();
        let hit = read
            .windows(anchor_len)
            .position(|w| w.eq_ignore_ascii_case(RRL_ANCHOR_L))?;
        let pos2058 = hit + anchor_len;
        let base2058 = read.get(pos2058).copied()?.to_ascii_uppercase();
        let pos2059 = pos2058 + 1;
        let base2059 = read.get(pos2059).copied()?.to_ascii_uppercase();
        let right_start = pos2059 + 1;
        let right_end = right_start + RRL_ANCHOR_R.len();
        if right_end > read.len() {
            return None;
        }
        let right_ok = read[right_start..right_end].eq_ignore_ascii_case(RRL_ANCHOR_R);
        if !right_ok {
            return None;
        }
        Some((base2058, base2059))
    }

    /// A/A is wildtype. A base or IUPAC code without A at either position is a mutation; else
    /// a code that includes A and another base (a mixed population) is a
    /// [`MixedMutation`](Self::MixedMutation). Otherwise (an `N`) the call is
    /// [`Undetermined`](Self::Undetermined).
    fn from_bases((b2058, b2059): (u8, u8)) -> Self {
        let carries_mutation = |b: u8| iupac_bases(b).iter().any(|&x| x != b'A');
        let only_mutation = |b: u8| carries_mutation(b) && !iupac_bases(b).contains(&b'A');
        if only_mutation(b2058) || only_mutation(b2059) {
            Self::ResistanceConferringMutation
        } else if carries_mutation(b2058) || carries_mutation(b2059) {
            Self::MixedMutation
        } else if (b2058, b2059) == (b'A', b'A') {
            Self::SusceptibleWildtype
        } else {
            Self::Undetermined
        }
    }

    /// Calls positions 2058/2059 from a single read, in the forward orientation and in the
    /// reverse complement; a definite call in either wins over an undetermined one. Returns
    /// `None` if the anchors are not found in either orientation.
    pub fn from_single_read(read: &[u8]) -> Option<Self> {
        let fwd = Self::call_position_2058_2059(read).map(Self::from_bases);
        if fwd.is_some_and(|c| c != Self::Undetermined) {
            return fwd;
        }
        let rc = Self::call_position_2058_2059(&reverse_complement(read)).map(Self::from_bases);
        match rc {
            Some(c) if c != Self::Undetermined => Some(c),
            _ => fwd.or(rc),
        }
    }
}

/// Returns `Some(true)` for wildtype (susceptible), `Some(false)` for a resistance-conferring
/// mutation, and `None` when the call is undetermined.
///
/// If any `snp_calls` entry shows a resistance-conferring alt base, returns `Some(false)`
/// regardless of `pos_opt`. Otherwise delegates to the position-based call. When that gives no
/// call (anchors not found, e.g. after one sequencing error in an anchor, or an `N`), the
/// alignment decides: wildtype bases at the catalogue's 2058 and 2059 sites give `Some(true)`.
pub fn is_susceptible_rrl(
    pos_opt: Option<&RrlPosition2058_2059>,
    snp_calls: &[RrlSnpCall],
) -> Option<bool> {
    is_susceptible_rrl_by_snp_calls(snp_calls)
        .or_else(|| pos_opt.and_then(|p| p.is_susceptible()))
        .or_else(|| wildtype_2058_2059_by_snp_calls(snp_calls))
}

/// Returns `Some(false)` if any observed SNP base is a resistance-conferring alt (or a mixed
/// basecall including one), or `None` if no resistance alt is observed.
pub fn is_susceptible_rrl_by_snp_calls(snp_calls: &[RrlSnpCall]) -> Option<bool> {
    snp_calls
        .iter()
        .any(|c| c.resistance_alt().is_some())
        .then_some(false)
}

/// `Some(true)` when the alignment covers the catalogue's *E. coli* 2058 and 2059 sites and
/// both carry the wildtype base; `None` otherwise.
fn wildtype_2058_2059_by_snp_calls(snp_calls: &[RrlSnpCall]) -> Option<bool> {
    let wildtype_at = |pos: u32| {
        let mut at_pos = snp_calls
            .iter()
            .filter(|c| c.ecoli_position() == Some(pos))
            .peekable();
        at_pos.peek().is_some() && at_pos.all(|c| c.query_base == Some(c.wt_base))
    };
    ECOLI_2058_2059.into_iter().all(wildtype_at).then_some(true)
}

/// Returns `Some(false)` only when positions 2058/2059 are wildtype (by the anchor call, or by
/// the alignment when the anchors give no call) **and** a resistance-conferring SNP is observed
/// at another catalogue site; otherwise returns `None`. This captures rare mutations where
/// resistance is not due to 2058/2059.
pub fn is_susceptible_rrl_by_snp_calls_rare(
    pos_opt: Option<&RrlPosition2058_2059>,
    snp_calls: &[RrlSnpCall],
) -> Option<bool> {
    let wildtype = pos_opt
        .and_then(|p| p.is_susceptible())
        .or_else(|| wildtype_2058_2059_by_snp_calls(snp_calls));
    if wildtype != Some(true) {
        return None;
    }
    snp_calls
        .iter()
        .any(|c| {
            c.resistance_alt().is_some()
                && !c
                    .ecoli_position()
                    .is_some_and(|p| ECOLI_2058_2059.contains(&p))
        })
        .then_some(false)
}

/// All rrl susceptibility evidence for one sample, ready for UI display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RrlSusceptibilityCalls {
    /// Position 2058/2059 call, or `None` if the anchor wasn't found in any read.
    pub position_2058_2059: Option<RrlPosition2058_2059>,
    /// Every known resistance-conferring SNP position, with whatever base (if any) was observed.
    pub snp_calls: Vec<RrlSnpCall>,
    /// Combined verdict from [`is_susceptible_rrl`]: position 2058/2059 overridden by any
    /// observed resistance SNP.
    pub is_susceptible: Option<bool>,
    /// Verdict from [`is_susceptible_rrl_by_snp_calls_rare`]: catches resistance mutations
    /// outside 2058/2059 even when that position itself is wildtype.
    pub is_susceptible_rare: Option<bool>,
    /// A second trace peak at 2058/2059 that the basecall doesn't show
    /// ([`secondary_peak_2058_2059`]).
    #[serde(default)]
    pub hidden_peak: Option<RrlHiddenPeak>,
}

impl RrlSusceptibilityCalls {
    /// Warns when a resistant verdict rests only on mixed basecalls, or when a susceptible one
    /// has a second peak at 2058/2059.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        match self.is_susceptible? {
            true => self.hidden_peak.map(|p| {
                fl_in!(
                    lang,
                    "call-warning-hidden-peak",
                    base = (p.base as char).to_string(),
                    ecoli = p.ecoli.to_string(),
                    second = p.second_height.to_string(),
                    called = p.called_height.to_string()
                )
            }),
            false => {
                let mut evidence: Vec<ResistanceEvidence> = self
                    .snp_calls
                    .iter()
                    .filter_map(|c| {
                        c.resistance_alt()?;
                        let base = c.query_base?;
                        let listed = |b| c.resistance_bases.contains_key(&b);
                        Some(if mixed_with_susceptible(base, listed) {
                            ResistanceEvidence::Mixed(c.call_tag_in(lang))
                        } else {
                            ResistanceEvidence::Clear
                        })
                    })
                    .collect();
                match self.position_2058_2059 {
                    Some(RrlPosition2058_2059::ResistanceConferringMutation) => {
                        evidence.push(ResistanceEvidence::Clear);
                    }
                    // Name the position only where no catalogue call names the site.
                    Some(RrlPosition2058_2059::MixedMutation) if evidence.is_empty() => {
                        evidence.push(ResistanceEvidence::Mixed("E. coli 2058/2059".to_string()));
                    }
                    _ => {}
                }
                mixed_resistance_warning_in(evidence, lang)
            }
        }
    }
}

/// One row of the ntm-db `variants.csv` resistance catalogue.
#[derive(Debug, Deserialize, Clone)]
struct ResistanceVariant {
    #[serde(rename = "Gene")]
    gene: String,
    #[serde(rename = "Mutation")]
    mutation: String,
    #[serde(rename = "drug")]
    drug: String,
    /// Only rows where this is `"drug_resistance"` are relevant here.
    #[serde(rename = "type")]
    confers: String,
    #[serde(rename = "E.coli-nomenclature", default)]
    ecoli_nomenclature: String,
}

/// Parses rrl resistance SNPs (`gene == "rrl"`, `type == "drug_resistance"`) out of an ntm-db
/// `variants.csv`, keyed by **0-based nucleotide position** in the rrl reference sequence.
/// Mutations are expected in `n.<pos><wt>><alt>` HGVS nucleotide notation (e.g. `n.2058A>G`);
/// rows that don't parse in that form are skipped.
///
/// The stored *E. coli* name is the catalogue's site plus the row's own alt base, so a
/// catalogue typo in the alt doesn't mislabel calls; such mismatches are logged (as in
/// [`rrs`](super::rrs)).
fn parse_rrl_resistance_snps(csv: &str, species: &str) -> RrlSnpMap {
    let mut rdr = csv::Reader::from_reader(csv.as_bytes());
    let mut map: RrlSnpMap = BTreeMap::new();
    for row in rdr.deserialize::<ResistanceVariant>() {
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                log::warn!("ntm-db {species} variants.csv: skipping unreadable row: {e}");
                continue;
            }
        };
        if row.gene.trim() != "rrl" {
            continue;
        }
        if row.confers.trim() != "drug_resistance" {
            continue;
        }
        let drug = row.drug.trim().to_string();
        let nom = row.ecoli_nomenclature.trim();
        let m = row.mutation.trim();
        if let Some(rest) = m.strip_prefix("n.") {
            let digits_end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            if let Some(pos0) = rest[..digits_end]
                .parse::<usize>()
                .ok()
                .and_then(|p| p.checked_sub(1))
            {
                let after_pos = &rest[digits_end..];
                if let (Some(wt), Some(alt)) = (
                    after_pos.bytes().next(),
                    after_pos
                        .strip_prefix(|_: char| true)
                        .and_then(|s| s.strip_prefix('>'))
                        .and_then(|s| s.bytes().next()),
                ) {
                    let ecoli = match ecoli_prefix(nom) {
                        Some(site) => {
                            if !nom.ends_with(alt as char) {
                                log::warn!(
                                    "ntm-db {species} rrl: {m} has E. coli name {nom:?}; \
                                     using {site}{}",
                                    alt as char
                                );
                            }
                            format!("{site}{}", alt as char)
                        }
                        None => String::new(),
                    };
                    let entry = map.entry(pos0).or_insert_with(|| (wt, BTreeMap::new()));
                    let variant = entry.1.entry(alt).or_insert_with(|| (Vec::new(), ecoli));
                    if !variant.0.contains(&drug) {
                        variant.0.push(drug);
                    }
                }
            }
        }
    }
    map
}

/// Parsed and substring-deduplicated rrl reference sequences, initialised once.
pub(super) static RRL_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(
        &[REF_MYCO_RRL],
        &[REF_NTMDB_RRL],
        &[REF_AMPLICON_RRL],
        |_| true,
    )
});

/// Resistance SNP maps per species description, parsed once from each species' ntm-db
/// `variants.csv`.
static RRL_RESISTANCE_SNPS: LazyLock<BTreeMap<&'static str, RrlSnpMap>> = LazyLock::new(|| {
    [
        (
            "Mycobacterium abscessus",
            include_str!("../../res/sequences/ntm-db/db/Mycobacterium_abscessus/variants.csv"),
        ),
        (
            "Mycobacterium avium",
            include_str!("../../res/sequences/ntm-db/db/Mycobacterium_avium/variants.csv"),
        ),
        (
            "Mycobacterium intracellulare",
            include_str!("../../res/sequences/ntm-db/db/Mycobacterium_intracellulare/variants.csv"),
        ),
    ]
    .into_iter()
    .map(|(species, csv)| (species, parse_rrl_resistance_snps(csv, species)))
    .collect()
});

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RrlSnpCall {
    /// 0-based position in the rrl reference sequence.
    pub ref_pos: usize,
    /// Base observed in the query at this position, or `None` if not covered.
    pub query_base: Option<u8>,
    /// Wild-type base at this position.
    pub wt_base: u8,
    /// Maps each resistance-conferring alt base to `(drugs, E.coli nomenclature)`.
    #[serde(with = "super::serde_helpers::u8_btree_map")]
    pub resistance_bases: BTreeMap<u8, (Vec<String>, String)>,
}

impl RrlSnpCall {
    /// The catalogued resistance alt the read shows here: the base itself, or for a mixed
    /// basecall (IUPAC code such as `R`) the first resistance alt it includes.
    pub fn resistance_alt(&self) -> Option<u8> {
        let b = self.query_base?;
        if self.resistance_bases.contains_key(&b) {
            return Some(b);
        }
        let bases = iupac_bases(b);
        if bases.len() < 2 {
            return None;
        }
        bases
            .iter()
            .copied()
            .find(|alt| self.resistance_bases.contains_key(alt))
    }

    /// The *E. coli* position of this site, from the catalogue's nomenclature (e.g. `A2059G`
    /// → 2059).
    pub fn ecoli_position(&self) -> Option<u32> {
        let site = self
            .resistance_bases
            .values()
            .find_map(|(_, nom)| ecoli_prefix(nom))?;
        site.trim_start_matches(|c: char| !c.is_ascii_digit())
            .parse()
            .ok()
    }

    /// [`Self::call_tag`] for the reports: empty also for a wild-type base.
    pub fn report_tag(&self) -> String {
        self.report_tag_in(Lang::english())
    }

    /// [`Self::report_tag`] in `lang`.
    pub fn report_tag_in(&self, lang: Lang) -> String {
        if self
            .query_base
            .is_some_and(|b| b.eq_ignore_ascii_case(&self.wt_base))
        {
            String::new()
        } else {
            self.call_tag_in(lang)
        }
    }

    /// Human-readable tag, e.g. `A2059G (clarithromycin, E.coli: A2059G)` for a resistance alt,
    /// `A2059R (mixed A/G; clarithromycin, E.coli: A2059G)` for a mixed basecall, or
    /// `A2059A (E.coli: A2059A)` otherwise — always includes the *E. coli*-numbered equivalent
    /// when known, since that's the numbering most macrolide-resistance literature uses. Empty
    /// when the read doesn't cover the site, so reports leave it out.
    pub fn call_tag(&self) -> String {
        self.call_tag_in(Lang::english())
    }

    /// [`Self::call_tag`] in `lang`.
    pub fn call_tag_in(&self, lang: Lang) -> String {
        // E.coli position prefix shared by all alts at this position (e.g. "A2059").
        let ecoli_site: Option<&str> = self
            .resistance_bases
            .values()
            .find_map(|(_, nom)| ecoli_prefix(nom));

        match self.query_base {
            None => String::new(),
            Some(b) if b == self.wt_base => match ecoli_site {
                Some(p) => format!(
                    "{}{}{} (E.coli: {}{})",
                    self.wt_base as char,
                    self.ref_pos + 1,
                    b as char,
                    p,
                    b as char
                ),
                None => format!("{}{}{}", self.wt_base as char, self.ref_pos + 1, b as char),
            },
            Some(b) if self.resistance_bases.contains_key(&b) => {
                let (drugs, ecoli) = &self.resistance_bases[&b];
                format!(
                    "{}{}{} ({}, E.coli: {})",
                    self.wt_base as char,
                    self.ref_pos + 1,
                    b as char,
                    drugs.join(", "),
                    ecoli
                )
            }
            Some(b) if self.resistance_alt().is_some() => {
                let alt = self.resistance_alt().unwrap_or(b);
                let (drugs, ecoli) = &self.resistance_bases[&alt];
                let mixed: Vec<String> = iupac_bases(b)
                    .iter()
                    .map(|&x| (x as char).to_string())
                    .collect();
                format!(
                    "{}{}{} ({}; {}, E.coli: {})",
                    self.wt_base as char,
                    self.ref_pos + 1,
                    b as char,
                    fl_in!(lang, "call-mixed-bases", bases = mixed.join("/")),
                    drugs.join(", "),
                    ecoli
                )
            }
            Some(b) => match ecoli_site {
                Some(p) => format!(
                    "{}{}{} (E.coli: {}{})",
                    self.wt_base as char,
                    self.ref_pos + 1,
                    b as char,
                    p,
                    b as char
                ),
                None => format!("{}{}{}", self.wt_base as char, self.ref_pos + 1, b as char),
            },
        }
    }
}

/// Maps each known resistance SNP position to the base observed in the query sequence,
/// adjusting for the alignment offset between reference and query coordinates.
fn call_rrl_snps(snps: &RrlSnpMap, ga: &GappedAlignment) -> Vec<RrlSnpCall> {
    snps.iter()
        .map(|(&ref_pos, (wt_base, alt_to_drugs))| {
            let query_base =
                base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos);
            RrlSnpCall {
                ref_pos,
                query_base,
                wt_base: *wt_base,
                resistance_bases: alt_to_drugs.clone(),
            }
        })
        .collect()
}

/// Locate the SNP site in a Sanger read and return the scan-coordinate window
/// to display around it.
///
/// Returns `Some((start_scan, end_scan, is_reverse_complement, snp_base_idx))`
/// or `None` if the anchor sequence cannot be found or the window falls
/// outside the trace.
///
/// # How it works
///
/// The rrl SNP of interest sits at a fixed position relative to two flanking
/// anchor sequences (`RRL_ANCHOR_L` on the left, `RRL_ANCHOR_R` on the right).
/// The function tries both read orientations:
///
/// 1. **Forward** — searches `bases` for `RRL_ANCHOR_L`.  If found, the SNP
///    position is the base immediately after the anchor.  A display window of
///    9 bases to the left and 10 to the right is converted to scan coordinates
///    via [`super::scan_window`], and `is_reverse_complement` is set to
///    `false`.
///
/// 2. **Reverse-complement** — searches `bases` for the reverse complement of
///    `RRL_ANCHOR_R`.  If found, the base immediately after that match is the
///    complement of 2059 and the next one that of 2058, so the returned index
///    is again the first of the two diagnostic bases in read order. The same
///    margins (9 left, 10 right of that index) leave 9 bases on each side of
///    the pair, as in the forward orientation. `is_reverse_complement` is set
///    to `true`.
///
/// The forward orientation is tried first; the reverse-complement is only
/// attempted if the forward search fails.
pub(super) fn find_rrl_ntm_display_window(
    bases: &[u8],
    peak_locs: &[u16],
) -> Option<(u16, u16, bool, u16)> {
    const LEFT: usize = 9;
    const RIGHT: usize = 10;

    let anchor_len: u16 = RRL_ANCHOR_L.len() as u16;

    if let Some(hit) = bases
        .windows(anchor_len as usize)
        .position(|w| w.eq_ignore_ascii_case(RRL_ANCHOR_L))
    {
        let snp_pos = hit + anchor_len as usize;
        if let Some(window) = super::scan_window(snp_pos, LEFT, RIGHT, peak_locs) {
            return Some((window.0, window.1, false, snp_pos as u16));
        }
    }

    let rc_anchor_r: Vec<u8> = reverse_complement(RRL_ANCHOR_R);
    if let Some(hit) = bases
        .windows(rc_anchor_r.len())
        .position(|w| w.eq_ignore_ascii_case(&rc_anchor_r))
    {
        let snp_pos_comp = hit + rc_anchor_r.len();
        if let Some(window) = super::scan_window(snp_pos_comp, LEFT, RIGHT, peak_locs) {
            return Some((window.0, window.1, true, snp_pos_comp as u16));
        }
    }

    None
}

/// Identifies the closest-matching mycobacterial species for an rrl read, and attaches
/// position-2058/2059 and resistance-SNP calls to hits whose reference came from ntm-db (i.e.
/// whose accession contains `:`, marking a full-gene ntm-db sequence rather than an NCBI
/// partial sequence — see `extract_ntm_db_sequences()` in `build.rs`).
///
/// Short amplicon references are included alongside full-length ones; identity ties go to the
/// longer reference.
///
/// The reference database is generated at build time by filtering NCBI Nucleotide for
/// `Mycobacteriaceae[Organism] AND (23S ribosomal RNA[Title] OR rrl[Gene Name]) AND
/// 1000:3200[SLEN] AND type_material[Filter]` (`fetch_myco_sequences()` in `build.rs`), plus the
/// rrl sequences found in [ntm-db](https://github.com/pathogen-profiler/ntm-db)
/// (`extract_ntm_db_sequences()` in `build.rs`).
pub fn identify_sequence_rrl_ntm(query: &[u8]) -> Vec<SeqIdHit> {
    let rc = reverse_complement(query);
    let rrl_position_2058_2059_opt = RrlPosition2058_2059::from_single_read(query);

    let mut hits: Vec<SeqIdHit> = RRL_REFS
        .iter()
        .map(
            |RefEntry {
                 origin,
                 accession,
                 description,
                 sequence: refseq,
             }| {
                let fwd = align_to_ref(query, refseq);
                let rev = align_to_ref(&rc, refseq);
                let (ga, is_reverse) = if rev.identity > fwd.identity {
                    (rev, true)
                } else {
                    (fwd, false)
                };
                let ga = trim_alignment_ends(ga);
                // The catalogue positions are coordinates in the ntm-db full genes.
                let rrl_snp_calls = if *origin == RefOrigin::NtmDb {
                    RRL_RESISTANCE_SNPS
                        .get(description.as_str())
                        .map(|snps| call_rrl_snps(snps, &ga))
                        .unwrap_or_default()
                } else {
                    vec![]
                };
                SeqIdHit {
                    accession: accession.clone(),
                    description: description.clone(),
                    source: origin.source(),
                    identity: ga.identity,
                    is_reverse,
                    rrl_snp_calls,
                    rrs_snp_calls: vec![],
                    rrs_snp_calls_3end: vec![],
                    rrs_mtb_snp_calls: vec![],
                    rrl_mtb_snp_calls: vec![],
                    erm41_snp_calls: vec![],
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
                    erm41_position_28_opt: None,
                    rrs3end_position_1248_opt: None,
                    rrs_position_403_opt: None,
                    rrl_position_2058_2059_opt,
                    rrl_hidden_peak_opt: None,
                }
            },
        )
        .collect();

    super::sort_hits_by_identity(&mut hits);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read with `b2058`/`b2059` between the two anchors.
    fn read(b2058: u8, b2059: u8) -> Vec<u8> {
        [RRL_ANCHOR_L, &[b2058, b2059], RRL_ANCHOR_R].concat()
    }

    #[test]
    fn position_2058_2059_calls() {
        use RrlPosition2058_2059::{ResistanceConferringMutation, SusceptibleWildtype};
        let call = |a, b| RrlPosition2058_2059::from_single_read(&read(a, b));
        assert_eq!(call(b'A', b'A'), Some(SusceptibleWildtype));
        assert_eq!(call(b'G', b'A'), Some(ResistanceConferringMutation));
        assert_eq!(call(b'A', b'G'), Some(ResistanceConferringMutation));
        // Also found on the reverse strand.
        assert_eq!(
            RrlPosition2058_2059::from_single_read(&reverse_complement(&read(b'A', b'C'))),
            Some(ResistanceConferringMutation)
        );
        // An unresolved basecall is undetermined, not resistance.
        assert_eq!(call(b'N', b'A'), Some(RrlPosition2058_2059::Undetermined));
        assert_eq!(is_susceptible_rrl(call(b'N', b'A').as_ref(), &[]), None);
        // A mixed basecall including A and a non-A base is a (heteroresistant) mutation.
        use RrlPosition2058_2059::MixedMutation;
        assert_eq!(call(b'A', b'R'), Some(MixedMutation));
        assert_eq!(call(b'N', b'R'), Some(MixedMutation));
        // A mix without A, or an unambiguous mutation at the other position, is not.
        assert_eq!(call(b'S', b'A'), Some(ResistanceConferringMutation));
        assert_eq!(call(b'R', b'G'), Some(ResistanceConferringMutation));
        // Also on the reverse strand, where R (A/G) is read as Y (C/T).
        for (a, b) in [(b'A', b'R'), (b'R', b'A'), (b'N', b'R')] {
            assert_eq!(
                RrlPosition2058_2059::from_single_read(&reverse_complement(&read(a, b))),
                Some(MixedMutation),
                "{}{}",
                a as char,
                b as char
            );
        }
        assert_eq!(RrlPosition2058_2059::from_single_read(b"ACGTACGT"), None);
    }

    /// An *M. abscessus*-style catalogue call at `ecoli` (e.g. `"A2059"`), wildtype A,
    /// resistance alts C/G/T.
    fn snp(ref_pos: usize, ecoli: &str, query_base: Option<u8>) -> RrlSnpCall {
        RrlSnpCall {
            ref_pos,
            query_base,
            wt_base: b'A',
            resistance_bases: b"CGT"
                .iter()
                .map(|&alt| {
                    (
                        alt,
                        (
                            vec!["macrolides".to_string()],
                            format!("{ecoli}{}", alt as char),
                        ),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn alignment_decides_when_anchors_fail() {
        let wildtype = [
            snp(2269, "A2058", Some(b'A')),
            snp(2270, "A2059", Some(b'A')),
            snp(2292, "A2082", None),
        ];
        assert_eq!(is_susceptible_rrl(None, &wildtype), Some(true));
        assert_eq!(
            is_susceptible_rrl(Some(&RrlPosition2058_2059::Undetermined), &wildtype),
            Some(true)
        );
        // 2059 not covered: no verdict.
        let partial = [snp(2269, "A2058", Some(b'A')), snp(2270, "A2059", None)];
        assert_eq!(is_susceptible_rrl(None, &partial), None);
        assert_eq!(partial[1].call_tag(), "");
    }

    #[test]
    fn mixed_basecall_is_resistant() {
        let calls = [
            snp(2269, "A2058", Some(b'R')),
            snp(2270, "A2059", Some(b'A')),
        ];
        assert_eq!(calls[0].resistance_alt(), Some(b'G'));
        assert_eq!(is_susceptible_rrl(None, &calls), Some(false));
        assert_eq!(
            calls[0].call_tag(),
            "A2270R (mixed A/G; macrolides, E.coli: A2058G)"
        );
        // N carries no information.
        let n = snp(2269, "A2058", Some(b'N'));
        assert_eq!(n.resistance_alt(), None);
    }

    #[test]
    fn warning_for_mixed_resistance_only() {
        let warning = |bases: &[u8], position| {
            let snp_calls: Vec<RrlSnpCall> = bases
                .iter()
                .enumerate()
                .map(|(i, &b)| snp(2269 + i, "A2058", Some(b)))
                .collect();
            RrlSusceptibilityCalls {
                is_susceptible: is_susceptible_rrl(position, &snp_calls),
                position_2058_2059: position.copied(),
                snp_calls,
                ..Default::default()
            }
            .warning()
        };
        let mixed = RrlPosition2058_2059::MixedMutation;
        let pure = RrlPosition2058_2059::ResistanceConferringMutation;
        let text = warning(b"RA", Some(&mixed)).expect("A/G includes wild type");
        assert!(text.contains("A2270R (mixed A/G"), "{text}");
        // No catalogue calls (other species): the position names the site.
        let text = warning(b"", Some(&mixed)).expect("mixed position");
        assert!(text.contains("E. coli 2058/2059"), "{text}");
        // C/G: both resistant.
        assert_eq!(warning(b"SA", Some(&pure)), None);
        assert_eq!(warning(b"GA", Some(&pure)), None);
        assert_eq!(warning(b"RG", Some(&pure)), None);
        assert_eq!(warning(b"AA", None), None);
    }

    /// A trace with a clean peak of the called base every 10 scans, plus `extra` samples
    /// `(base, scan, height)`.
    fn trace(bases: &[u8], extra: &[(u8, usize, i16)]) -> Ab1Channels {
        let scans = bases.len() * 10 + 10;
        let mut channels: [Vec<i16>; 4] = std::array::from_fn(|_| vec![0; scans]);
        let channel = |b: u8| b"ACGT".iter().position(|&x| x == b).unwrap();
        for (i, &b) in bases.iter().enumerate() {
            let scan = i * 10 + 5;
            let c = &mut channels[channel(b)];
            c[scan - 1] = 500;
            c[scan] = 1000;
            c[scan + 1] = 500;
        }
        for &(b, scan, height) in extra {
            channels[channel(b)][scan] = height;
        }
        Ab1Channels {
            channels,
            bases: bases.to_vec(),
            peak_locs: (0..bases.len()).map(|i| (i * 10 + 5) as u16).collect(),
            base_order: *b"ACGT",
            erm41_view_state_opt: None,
            rrs3end_view_state_opt: None,
            rrl_ntm_view_state_opt: None,
            rrs403_view_state_opt: None,
        }
    }

    #[test]
    fn hidden_second_peak_on_both_strands() {
        let fwd = [b"CCCCCCCCCC".as_slice(), &read(b'A', b'A'), b"CCCCCCCCCC"].concat();
        let first = 10 + RRL_ANCHOR_L.len();
        let scan = first * 10 + 5;
        assert_eq!(secondary_peak_2058_2059(&trace(&fwd, &[])), None);
        let found = secondary_peak_2058_2059(&trace(&fwd, &[(b'G', scan, 600)])).unwrap();
        assert_eq!((found.ecoli, found.base), (2058, b'G'));
        assert_eq!((found.second_height, found.called_height), (600, 1000));
        // Below the ratio.
        assert_eq!(
            secondary_peak_2058_2059(&trace(&fwd, &[(b'G', scan, 200)])),
            None
        );
        // A shoulder rising towards a peak outside the search window is no peak.
        let shoulder: Vec<(u8, usize, i16)> = (0..=5)
            .map(|i| (b'G', scan + i, 300 + 100 * i as i16))
            .collect();
        assert_eq!(secondary_peak_2058_2059(&trace(&fwd, &shoulder)), None);

        // Reverse read: the first site is the complement of 2059, the second of 2058; a C
        // peak there is a G on the forward strand, even when higher than the called T.
        let rev = reverse_complement(&fwd);
        let first = rev
            .windows(RRL_ANCHOR_R.len())
            .position(|w| w == reverse_complement(RRL_ANCHOR_R))
            .unwrap()
            + RRL_ANCHOR_R.len();
        let scan = (first + 1) * 10 + 5;
        let found = secondary_peak_2058_2059(&trace(&rev, &[(b'C', scan, 1700)])).unwrap();
        assert_eq!((found.ecoli, found.base), (2058, b'G'));
        let calls = RrlSusceptibilityCalls {
            is_susceptible: Some(true),
            hidden_peak: Some(found),
            ..Default::default()
        };
        let text = calls.warning().unwrap();
        assert!(text.contains("second peak G at E. coli 2058"), "{text}");
    }

    #[test]
    fn rare_excludes_2058_2059() {
        let wt = RrlPosition2058_2059::SusceptibleWildtype;
        let at_2059 = [
            snp(2269, "A2058", Some(b'A')),
            snp(2270, "A2059", Some(b'G')),
        ];
        assert_eq!(
            is_susceptible_rrl_by_snp_calls_rare(Some(&wt), &at_2059),
            None
        );
        assert_eq!(is_susceptible_rrl(Some(&wt), &at_2059), Some(false));
        let at_2082 = [
            snp(2270, "A2059", Some(b'A')),
            snp(2292, "A2082", Some(b'G')),
        ];
        assert_eq!(
            is_susceptible_rrl_by_snp_calls_rare(Some(&wt), &at_2082),
            Some(false)
        );
    }

    #[test]
    fn display_window_is_symmetric_on_both_strands() {
        let fwd = [b"CCCCCCCCCC".as_slice(), &read(b'A', b'A'), b"CCCCCCCCCC"].concat();
        let rev = reverse_complement(&fwd);
        let peaks: Vec<u16> = (0..fwd.len() as u16).map(|i| i * 10).collect();
        let (fs, fe, f_rev, f_idx) = find_rrl_ntm_display_window(&fwd, &peaks).unwrap();
        let (rs, re, r_rev, r_idx) = find_rrl_ntm_display_window(&rev, &peaks).unwrap();
        assert!(!f_rev && r_rev);
        let margins = |s: u16, e: u16, idx: u16| (idx - s / 10, e / 10 - (idx + 1));
        assert_eq!(margins(fs, fe, f_idx), (9, 9));
        assert_eq!(margins(rs, re, r_idx), (9, 9));
    }

    #[test]
    fn catalogue_alt_typo_is_relabelled() {
        let csv = "Gene,Mutation,type,drug,E.coli-nomenclature\n\
                   rrl,n.2271A>G,drug_resistance,macrolides,A2059G\n\
                   rrl,n.2271A>C,drug_resistance,macrolides,A2059G\n\
                   rrl,n.2272A>T,drug_resistance,macrolides,\n";
        let map = parse_rrl_resistance_snps(csv, "test");
        let alts = &map[&2270].1;
        assert_eq!(alts[&b'G'].1, "A2059G");
        assert_eq!(alts[&b'C'].1, "A2059C");
        assert_eq!(map[&2271].1[&b'T'].1, "", "no E. coli name stays empty");
    }
}
