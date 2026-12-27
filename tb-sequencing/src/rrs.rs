//! 16S rRNA (rrs) species identification ([`identify_sequence_16s`]) and aminoglycoside
//! resistance calls. The catalogue SNPs exist for *M. abscessus*, *M. avium* and
//! *M. intracellulare*.
//!
//! Unlike [`rrl`](super::rrl) and [`erm41`](super::erm41), rrs has no single well-characterized
//! diagnostic position — resistance is called purely from the SNP catalogue
//! ([`RRS_RESISTANCE_SNPS`], [`RrsSnpCall`]) parsed from ntm-db's per-species `variants.csv`.
//! See [`rrs3end`](super::rrs3end) for the companion module covering the 3' end of the gene
//! (position 1248).
//!
//! Position 403 ([`RrsPosition403`]) is a species marker, not a resistance site: it is the only
//! 16S base that separates *M. intracellulare* subsp. *chimaera* (T) from subsp.
//! *intracellulare* (C), and names those subspecies in the 16S species call
//! (`batch::m_intracellulare_call`).

use super::{
    GappedAlignment, REF_AMPLICON_RRS, REF_MYCO_RRS, REF_NTMDB_RRS, RRS403_ANCHOR_L,
    RRS403_ANCHOR_R, RefEntry, RefOrigin, RefPool, ResistanceEvidence, SeqIdHit, TrimRule,
    align_to_ref, base_at_ref_pos, ecoli_prefix, find_base_between_anchors, iupac_bases,
    mixed_resistance_warning_in, mixed_with_susceptible, ref_pool, reverse_complement,
    site_display_window, trim_alignment_ends_with,
};
use crate::fl_in;
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

/// The base observed at 16S position 403 (numbering of Soetaert et al. 2016, paper
/// `soetaert-2016-chimaera`; H37Rv rrs nt 455), read between [`RRS403_ANCHOR_L`] and
/// [`RRS403_ANCHOR_R`]. It separates *M. intracellulare* subsp. *chimaera* (T403) from
/// subsp. *intracellulare* (C403), but names
/// neither on its own: other *M. avium* complex species carry T or C too, so the species call
/// also needs the top hit (`batch::m_intracellulare_call`). [`Display`](std::fmt::Display)
/// gives the base only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RrsPosition403 {
    /// *M. intracellulare* subsp. *intracellulare*.
    C403,
    /// *M. intracellulare* subsp. *chimaera*.
    T403,
    A403,
    G403,
    /// Both anchors were found but the base between them is not A/C/G/T (`N` or a mixed
    /// basecall). [`SeqIdHit::rrs_position_403_opt`] is `None` when the anchors weren't found.
    Undetermined,
}

impl std::fmt::Display for RrsPosition403 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::C403 => write!(f, "C403"),
            Self::T403 => write!(f, "T403"),
            Self::A403 => write!(f, "A403"),
            Self::G403 => write!(f, "G403"),
            Self::Undetermined => write!(f, "Position 403 undetermined"),
        }
    }
}

impl RrsPosition403 {
    /// The call for the base read at 403; anything but A/C/G/T is undetermined.
    fn from_base(base: u8) -> Self {
        match base.to_ascii_uppercase() {
            b'A' => Self::A403,
            b'C' => Self::C403,
            b'G' => Self::G403,
            b'T' => Self::T403,
            _ => Self::Undetermined,
        }
    }

    /// The position-403 call of a read in either orientation (exact anchors,
    /// [`find_base_between_anchors`]): `None` when the anchors aren't found,
    /// [`Undetermined`](Self::Undetermined) when the base between them isn't A/C/G/T.
    pub fn from_single_read(read: &[u8]) -> Option<Self> {
        let (pos, is_reverse) = find_base_between_anchors(read, RRS403_ANCHOR_L, RRS403_ANCHOR_R)?;
        let base = read[pos];
        let base = if is_reverse {
            reverse_complement(&[base])[0]
        } else {
            base
        };
        Some(Self::from_base(base))
    }

    /// The base alone, for the preview: "C", "T", … or "undetermined".
    #[must_use]
    pub fn base_label(self, lang: Lang) -> String {
        match self {
            Self::A403 => "A".to_string(),
            Self::C403 => "C".to_string(),
            Self::G403 => "G".to_string(),
            Self::T403 => "T".to_string(),
            Self::Undetermined => fl_in!(lang, "call-undetermined"),
        }
    }
}

/// Locates the chromatogram window to display around 16S position 403: 10 bases on each side
/// ([`site_display_window`]; anchors searched with up to two mismatches, so the site is shown
/// also when the exact search of [`RrsPosition403::from_single_read`] makes no call). Returns
/// `(start, end, is_reverse, position_403_index)`, or `None` if no site is found.
pub(super) fn find_16s_403_display_window(
    bases: &[u8],
    peak_locs: &[u16],
) -> Option<(u16, u16, bool, u16)> {
    site_display_window(bases, peak_locs, RRS403_ANCHOR_L, RRS403_ANCHOR_R)
}

/// Maps a reference position to `(wt_base, alts)` where `alts` maps each resistance alt to
/// `(drugs, E.coli nomenclature)`.
type RrsSnpMap = BTreeMap<usize, (u8, BTreeMap<u8, (Vec<String>, String)>)>;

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

/// Parses `n.<pos><wt>><alt>` (e.g. `n.1401A>G`) into `(0-based position, wt, alt)`, with `wt`
/// and `alt` uppercase A/C/G/T.
fn parse_nucleotide_substitution(mutation: &str) -> Option<(usize, u8, u8)> {
    let rest = mutation.strip_prefix("n.")?;
    let digits_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let pos0 = rest
        .get(..digits_end)?
        .parse::<usize>()
        .ok()?
        .checked_sub(1)?;
    let [wt, b'>', alt] = rest.get(digits_end..)?.as_bytes() else {
        return None;
    };
    let is_base = |b: &u8| matches!(b, b'A' | b'C' | b'G' | b'T');
    (is_base(wt) && is_base(alt)).then_some((pos0, *wt, *alt))
}

/// Parses rrs resistance SNPs (`gene == "rrs"`, `type == "drug_resistance"`) out of an ntm-db
/// `variants.csv`, keyed by **0-based nucleotide position** in the rrs reference sequence.
/// Mutations are expected in `n.<pos><wt>><alt>` HGVS nucleotide notation (e.g. `n.1401A>G`);
/// rrs rows that don't parse in that form, or whose wild-type base contradicts an earlier row
/// for the same position, are skipped with a warning.
///
/// The stored *E. coli* name is the catalogue's site plus the row's own alt base, so a
/// catalogue typo in the alt (ntm-db's *M. intracellulare* `n.1388T>C` reads `T1406A`) doesn't
/// mislabel calls; such mismatches are logged.
fn parse_rrs_resistance_snps(csv: &str, species: &str) -> RrsSnpMap {
    let mut rdr = csv::Reader::from_reader(csv.as_bytes());
    let mut map: RrsSnpMap = BTreeMap::new();
    for row in rdr.deserialize::<ResistanceVariant>() {
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                log::warn!("ntm-db {species} variants.csv: skipping unreadable row: {e}");
                continue;
            }
        };
        if row.gene.trim() != "rrs" || row.confers.trim() != "drug_resistance" {
            continue;
        }
        let drug = row.drug.trim().to_string();
        let m = row.mutation.trim();
        let Some((pos0, wt, alt)) = parse_nucleotide_substitution(m) else {
            log::warn!("ntm-db {species} rrs: row {m:?} is not n.<pos><wt>><alt>, skipped");
            continue;
        };
        let nom = row.ecoli_nomenclature.trim();
        let ecoli = match ecoli_prefix(nom) {
            Some(site) => {
                if !nom.ends_with(alt as char) {
                    log::warn!(
                        "ntm-db {species} rrs: {m} has E. coli name {nom:?}; using {site}{}",
                        alt as char
                    );
                }
                format!("{site}{}", alt as char)
            }
            None => String::new(),
        };
        let entry = map.entry(pos0).or_insert_with(|| (wt, BTreeMap::new()));
        if entry.0 != wt {
            log::warn!(
                "ntm-db {species} rrs: {m} contradicts wild type {} at n.{}, skipped",
                entry.0 as char,
                pos0 + 1
            );
            continue;
        }
        let variant = entry.1.entry(alt).or_insert_with(|| (Vec::new(), ecoli));
        if !variant.0.contains(&drug) {
            variant.0.push(drug);
        }
    }
    map
}

/// Resistance SNP maps per species description, parsed once from each species' ntm-db
/// `variants.csv`.
static RRS_RESISTANCE_SNPS: LazyLock<BTreeMap<&'static str, RrsSnpMap>> = LazyLock::new(|| {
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
    .map(|(species, csv)| {
        let snps = parse_rrs_resistance_snps(csv, species);
        if snps.is_empty() {
            log::warn!("ntm-db {species}: no rrs resistance SNPs parsed, rrs calls disabled");
        }
        (species, snps)
    })
    .collect()
});

/// Parsed and substring-deduplicated rrs reference sequences, initialised once.
pub(super) static RRS_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(
        &[REF_MYCO_RRS],
        &[REF_NTMDB_RRS],
        &[REF_AMPLICON_RRS],
        |_| true,
    )
});

/// `true` when `refseq` carries every catalogue wild-type base at its position, i.e. the
/// reference is in the catalogue's coordinate frame.
fn catalogue_fits(snps: &RrsSnpMap, refseq: &[u8]) -> bool {
    !snps.is_empty()
        && snps
            .iter()
            .all(|(&pos, (wt, _))| refseq.get(pos).is_some_and(|b| b.eq_ignore_ascii_case(wt)))
}

/// Accessions of the references the resistance SNPs are called on: the ntm-db full genes
/// ([`RefOrigin::NtmDb`]), whose coordinates the catalogue counts on, of a catalogue species
/// whose sequence carries every catalogue wild-type base at its position. One in another
/// coordinate frame is left out with a warning instead of having positions applied to the
/// wrong bases.
static RRS_SNP_REFS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    RRS_REFS
        .iter()
        .filter(|e| e.origin == RefOrigin::NtmDb)
        .filter_map(|e| {
            let (accession, description) = (&e.accession, &e.description);
            let snps = RRS_RESISTANCE_SNPS.get(description.as_str())?;
            if catalogue_fits(snps, &e.sequence) {
                Some(accession.clone())
            } else {
                log::warn!(
                    "rrs: {accession} ({description}) doesn't carry the ntm-db catalogue's \
                     wild-type bases; no resistance SNPs are called on it"
                );
                None
            }
        })
        .collect()
});

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RrsSnpCall {
    /// 0-based position in the rrs reference sequence.
    pub ref_pos: usize,
    /// Base observed in the query at this position, or `None` if not covered or deleted.
    pub query_base: Option<u8>,
    /// Wild-type base at this position.
    pub wt_base: u8,
    /// Maps each resistance-conferring alt base to `(drugs, E.coli nomenclature)`.
    #[serde(with = "super::serde_helpers::u8_btree_map")]
    pub resistance_bases: BTreeMap<u8, (Vec<String>, String)>,
    /// The alignment spans this position but the read has a gap here (a deletion), as opposed
    /// to not covering it. Not a catalogued resistance allele.
    #[serde(default)]
    pub deleted: bool,
}

impl RrsSnpCall {
    /// The catalogued resistance alt the read shows here: the base itself, or for a mixed
    /// basecall (IUPAC code such as `R` = A/G) the first resistance alt it includes.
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

    /// Human-readable tag, e.g. `A1401G (amikacin, E.coli: A1401G)` for a resistance alt,
    /// `A1375R (mixed A/G; amikacin, E.coli: A1408G)` for a mixed basecall, `A1375del` for a
    /// deletion, or `A1401A (E.coli: A1401A)` otherwise — always includes the *E. coli*-numbered
    /// equivalent when known, since that's the numbering most aminoglycoside-resistance
    /// literature uses. Empty for a position the read doesn't cover, so panes and reports leave
    /// it out.
    pub fn call_tag(&self) -> String {
        self.call_tag_in(Lang::english())
    }

    /// [`Self::call_tag`] in `lang`.
    pub fn call_tag_in(&self, lang: Lang) -> String {
        let site = format!("{}{}", self.wt_base as char, self.ref_pos + 1);
        let ecoli_site: Option<&str> = self
            .resistance_bases
            .values()
            .find_map(|(_, nom)| ecoli_prefix(nom));
        let ecoli_suffix = |nom: &str| {
            if nom.is_empty() {
                String::new()
            } else {
                format!(", E.coli: {nom}")
            }
        };

        let Some(b) = self.query_base else {
            return if self.deleted {
                format!("{site}del")
            } else {
                String::new()
            };
        };
        if let Some(alt) = self.resistance_alt() {
            let (drugs, ecoli) = &self.resistance_bases[&alt];
            let mixed = if b == alt {
                String::new()
            } else {
                let bases: Vec<String> = iupac_bases(b)
                    .iter()
                    .map(|&x| (x as char).to_string())
                    .collect();
                format!(
                    "{}; ",
                    fl_in!(lang, "call-mixed-bases", bases = bases.join("/"))
                )
            };
            return format!(
                "{site}{} ({mixed}{}{})",
                b as char,
                drugs.join(", "),
                ecoli_suffix(ecoli)
            );
        }
        match ecoli_site {
            Some(p) => format!("{site}{} (E.coli: {p}{})", b as char, b as char),
            None => format!("{site}{}", b as char),
        }
    }
}

/// All rrs susceptibility evidence for one sample, ready for UI display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RrsSusceptibilityCalls {
    /// Every known resistance-conferring SNP position, with whatever base (if any) was observed.
    pub snp_calls: Vec<RrsSnpCall>,
    /// Verdict from [`is_susceptible_rrs`].
    pub is_susceptible: Option<bool>,
    /// Verdict from [`is_susceptible_rrs_by_snp_calls_rare`] — identical to `is_susceptible` for
    /// rrs (see that function's docs for why).
    pub is_susceptible_rare: Option<bool>,
}

impl RrsSusceptibilityCalls {
    /// Warns when the resistant verdict rests only on mixed basecalls.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        rrs_mixed_warning(&self.snp_calls, lang)
    }
}

/// The mixed-read warning of rrs catalogue calls, shared with the 16S 3' end.
pub(super) fn rrs_mixed_warning(snp_calls: &[RrsSnpCall], lang: Lang) -> Option<String> {
    mixed_resistance_warning_in(
        snp_calls.iter().filter_map(|c| {
            c.resistance_alt()?;
            let listed = |b| c.resistance_bases.contains_key(&b);
            Some(if mixed_with_susceptible(c.query_base?, listed) {
                ResistanceEvidence::Mixed(c.call_tag_in(lang))
            } else {
                ResistanceEvidence::Clear
            })
        }),
        lang,
    )
}

/// Returns `Some(false)` if any observed SNP base is a resistance-conferring alt (or a mixed
/// basecall including one), or `None` if no resistance alt is observed.
pub fn is_susceptible_rrs(snp_calls: &[RrsSnpCall]) -> Option<bool> {
    snp_calls
        .iter()
        .any(|c| c.resistance_alt().is_some())
        .then_some(false)
}

/// Returns `Some(false)` if any observed SNP base is a resistance-conferring alt, or `None`
/// otherwise. Parallel to `is_susceptible_rrl_by_snp_calls_rare`: rrs has no position-based
/// anchor call, so all SNP resistance here is inherently not explained by a position mutation.
pub fn is_susceptible_rrs_by_snp_calls_rare(snp_calls: &[RrsSnpCall]) -> Option<bool> {
    is_susceptible_rrs(snp_calls)
}

/// Maps each known resistance SNP position to the query base aligned to it in `ga`
/// (via [`base_at_ref_pos`]); a position inside the aligned span with a gap in the read is
/// marked [`deleted`](RrsSnpCall::deleted).
fn call_rrs_snps(snps: &RrsSnpMap, ga: &GappedAlignment) -> Vec<RrsSnpCall> {
    let ref_end = ga.ref_start + ga.gapped_ref.iter().filter(|&&b| b != b'-').count();
    snps.iter()
        .map(|(&ref_pos, (wt_base, alt_to_drugs))| {
            let query_base =
                base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos);
            RrsSnpCall {
                ref_pos,
                query_base,
                wt_base: *wt_base,
                resistance_bases: alt_to_drugs.clone(),
                deleted: query_base.is_none() && (ga.ref_start..ref_end).contains(&ref_pos),
            }
        })
        .collect()
}

/// The resistance SNP calls for one hit: [`call_rrs_snps`] with the species' catalogue when
/// `accession` is in [`RRS_SNP_REFS`], otherwise none. Shared with
/// [`rrs3end`](super::rrs3end), whose pool holds the same NCBI references (the amplicons it
/// adds have no `:` in their accession, so they never get calls).
pub(super) fn rrs_snp_calls_for(
    accession: &str,
    description: &str,
    ga: &GappedAlignment,
) -> Vec<RrsSnpCall> {
    if !RRS_SNP_REFS.contains(accession) {
        return vec![];
    }
    RRS_RESISTANCE_SNPS
        .get(description)
        .map(|snps| call_rrs_snps(snps, ga))
        .unwrap_or_default()
}

/// Align `query` against every Mycobacteriaceae 16S rRNA reference in [`REF_MYCO_RRS`] and
/// return all hits sorted by identity (highest first).
///
/// # Algorithm
///
/// For each reference sequence (full-length NCBI/ntm-db entries plus short amplicon
/// references; ties on identity go to the longer reference):
///
/// 1. **Strand**: both forward and reverse-complement alignments are scored via
///    [`align_to_ref`]; the strand with the higher identity wins.
/// 2. **Identity**: semiglobal gapped alignment (see [`align_to_ref`]), then low-identity ends
///    are removed by [`trim_alignment_ends_with`] under [`TrimRule::STRICT_16S`]. Identity = matching bases / aligned reference
///    span.
/// 3. **SNP calls**: for references in [`RRS_SNP_REFS`] (full-gene entries of a catalogue
///    species in the catalogue's coordinate frame), each aminoglycoside-resistance SNP's
///    reference position is looked up in the gapped alignment via [`base_at_ref_pos`] to get
///    the query base aligned there.
pub fn identify_sequence_16s(query: &[u8]) -> Vec<SeqIdHit> {
    let rc = reverse_complement(query);
    let rrs_position_403_opt = RrsPosition403::from_single_read(query);
    let mut hits: Vec<SeqIdHit> = RRS_REFS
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
                let ga = trim_alignment_ends_with(ga, TrimRule::STRICT_16S);
                let rrs_snp_calls = rrs_snp_calls_for(accession, description, &ga);
                SeqIdHit {
                    accession: accession.clone(),
                    description: description.clone(),
                    source: origin.source(),
                    identity: ga.identity,
                    is_reverse,
                    rrl_snp_calls: vec![],
                    rrs_snp_calls,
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
                    rrs_position_403_opt,
                    rrl_position_2058_2059_opt: None,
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

    /// `pad` + left anchor + `base` + right anchor + `pad` around position 403.
    fn read_403(base: u8) -> Vec<u8> {
        let mut read = b"GATTACAGATTACA".to_vec();
        read.extend_from_slice(RRS403_ANCHOR_L);
        read.push(base);
        read.extend_from_slice(RRS403_ANCHOR_R);
        read.extend_from_slice(b"GATTACAGATTACA");
        read
    }

    /// A 16S read of *M. intracellulare* subsp. *chimaera* gets the *M. intracellulare*
    /// catalogue calls whichever name its top NCBI hit carries: the current
    /// "Mycobacterium intracellulare subsp. chimaera" or the former species name
    /// "Mycobacterium chimaera" (GQ153281.1, AJ548480.2).
    #[test]
    fn chimaera_reads_get_intracellulare_catalogue_calls() {
        for acc in ["AJ548480.2", "NR_117228.1"] {
            let entry = RRS_REFS
                .iter()
                .find(|e| e.accession == *acc)
                .unwrap_or_else(|| panic!("{acc} not in the rrs pool"));
            let (desc, read) = (&entry.description, &entry.sequence);
            let hits = identify_sequence_16s(read);
            let top = hits
                .iter()
                .find(|h| h.source == super::super::RefSource::Ncbi)
                .unwrap();
            let snp = super::super::best_snp_hit(&hits, |h| !h.rrs_snp_calls.is_empty());
            assert_eq!(
                snp.map(|h| h.description.as_str()),
                Some("Mycobacterium intracellulare"),
                "read {acc} ({desc}): top NCBI hit {} ({}), no catalogue hit",
                top.accession,
                top.description
            );
        }
    }

    #[test]
    fn position_403_in_both_orientations() {
        assert_eq!(
            RrsPosition403::from_single_read(&read_403(b'T')),
            Some(RrsPosition403::T403)
        );
        assert_eq!(
            RrsPosition403::from_single_read(&reverse_complement(&read_403(b'C'))),
            Some(RrsPosition403::C403)
        );
        assert_eq!(
            RrsPosition403::from_single_read(&read_403(b'c').to_ascii_lowercase()),
            Some(RrsPosition403::C403)
        );
    }

    #[test]
    fn position_403_unclear_base_and_missing_anchor() {
        for base in [b'N', b'Y'] {
            for read in [read_403(base), reverse_complement(&read_403(base))] {
                assert_eq!(
                    RrsPosition403::from_single_read(&read),
                    Some(RrsPosition403::Undetermined)
                );
            }
        }
        // One mismatch in the left anchor: no call.
        let mut read = read_403(b'T');
        read[16] = if read[16] == b'A' { b'T' } else { b'A' };
        assert_eq!(RrsPosition403::from_single_read(&read), None);
        // H37Rv differs in the right anchor: no call for M. tuberculosis.
        let h37rv = crate::parse_fasta_seq(crate::REF_RRS_H37RV);
        assert_eq!(
            RrsPosition403::from_single_read(&h37rv.to_ascii_uppercase()),
            None
        );
    }

    #[test]
    fn position_403_display_window() {
        let peaks = |n: usize| (0..n).map(|i| (i * 10) as u16).collect::<Vec<u16>>();
        let pos = 14 + RRS403_ANCHOR_L.len();
        let fwd = read_403(b'T');
        assert_eq!(
            find_16s_403_display_window(&fwd, &peaks(fwd.len())),
            Some((
                ((pos - 10) * 10) as u16,
                ((pos + 10) * 10) as u16,
                false,
                pos as u16
            ))
        );
        let rev = reverse_complement(&fwd);
        assert_eq!(
            find_16s_403_display_window(&rev, &peaks(rev.len())).map(|w| (w.2, w.3)),
            Some((true, (rev.len() - 1 - pos) as u16))
        );
        // A mixed basecall in an anchor: no call, but the window is shown.
        let mut mixed = fwd.clone();
        mixed[pos + 2] = crate::iupac_pair(mixed[pos + 2], b'A');
        assert_eq!(RrsPosition403::from_single_read(&mixed), None);
        assert_eq!(
            find_16s_403_display_window(&mixed, &peaks(mixed.len())).map(|w| w.3),
            Some(pos as u16)
        );
    }

    /// End to end on the GTDB 16S amplicon of *M. intracellulare* (GCF_000277125.1, C403):
    /// the read itself gets the MAC label, since that 16S is also *M. paraintracellulare*'s,
    /// and with T403 subsp. *chimaera*.
    #[test]
    fn m_intracellulare_subspecies_from_gtdb_amplicon() {
        use crate::batch::species_call;
        use crate::{DESC_SUBSP_CHIMAERA, RefSource, ab1_filename::Ab1Gene, hits_from};
        let amplicon = RRS_REFS
            .iter()
            .find(|e| {
                e.source() == RefSource::Gtdb
                    && e.accession.starts_with("GCF_000277125.1")
                    && e.description == "Mycobacterium intracellulare"
                    && RrsPosition403::from_single_read(&e.sequence).is_some()
            })
            .map(|e| e.sequence.to_ascii_uppercase())
            .expect("a GTDB M. intracellulare 16S amplicon spanning position 403");
        let (pos, is_reverse) =
            find_base_between_anchors(&amplicon, RRS403_ANCHOR_L, RRS403_ANCHOR_R).unwrap();
        assert!(!is_reverse);
        assert_eq!(amplicon[pos], b'C');

        let gtdb_call = |read: &[u8]| {
            let hits = identify_sequence_16s(read);
            let position_403 = RrsPosition403::from_single_read(read);
            assert!(hits.iter().all(|h| h.rrs_position_403_opt == position_403));
            species_call(Some(Ab1Gene::Rrs16S), &hits_from(&hits, RefSource::Gtdb))
        };
        assert_eq!(
            gtdb_call(&amplicon).as_deref(),
            Some("M. avium complex (MAC)")
        );
        let mut chimaera = amplicon.clone();
        chimaera[pos] = b'T';
        assert_eq!(gtdb_call(&chimaera).as_deref(), Some(DESC_SUBSP_CHIMAERA));
        assert_eq!(
            gtdb_call(&reverse_complement(&chimaera)).as_deref(),
            Some(DESC_SUBSP_CHIMAERA)
        );
    }

    fn call(query_base: Option<u8>) -> RrsSnpCall {
        RrsSnpCall {
            ref_pos: 1372,
            query_base,
            wt_base: b'T',
            resistance_bases: [(b'A', (vec!["amikacin".to_string()], "T1406A".to_string()))]
                .into_iter()
                .collect(),
            deleted: false,
        }
    }

    #[test]
    fn uncovered_positions_have_no_tag() {
        assert_eq!(call(None).call_tag(), "");
        assert_eq!(call(Some(b'T')).call_tag(), "T1373T (E.coli: T1406T)");
        assert_eq!(
            call(Some(b'A')).call_tag(),
            "T1373A (amikacin, E.coli: T1406A)"
        );
        let mut calls = crate::SusceptibilityCalls::default();
        calls.rrs.snp_calls = vec![call(None)];
        assert_eq!(calls.to_string(), "");
    }

    #[test]
    fn warning_only_when_resistance_rests_on_a_mix() {
        let warning = |calls: &[Option<u8>]| {
            rrs_mixed_warning(
                &calls.iter().map(|&b| call(b)).collect::<Vec<_>>(),
                Lang::english(),
            )
        };
        let text = warning(&[Some(b'W')]).expect("A/T with wild type T");
        assert!(text.contains("T1373W (mixed A/T"), "{text}");
        assert_eq!(warning(&[Some(b'A')]), None);
        assert_eq!(warning(&[Some(b'T')]), None);
        // Unambiguous evidence besides the mixed call: nothing to warn about.
        assert_eq!(warning(&[Some(b'W'), Some(b'A')]), None);
    }

    #[test]
    fn mixed_basecall_and_deletion() {
        let mixed = call(Some(b'W')); // A/T
        assert_eq!(mixed.resistance_alt(), Some(b'A'));
        assert_eq!(
            is_susceptible_rrs(std::slice::from_ref(&mixed)),
            Some(false)
        );
        assert_eq!(
            mixed.call_tag(),
            "T1373W (mixed A/T; amikacin, E.coli: T1406A)"
        );
        assert_eq!(call(Some(b'N')).resistance_alt(), None);
        let deleted = RrsSnpCall {
            deleted: true,
            ..call(None)
        };
        assert_eq!(deleted.call_tag(), "T1373del");
        assert_eq!(is_susceptible_rrs(&[deleted]), None);
    }

    /// End to end on an ntm-db *M. abscessus* rrs reference: a mixed wild type / alt basecall
    /// at a catalogue site is resistant on both strands.
    #[test]
    fn mixed_basecall_is_resistant_on_both_strands() {
        let (accession, refseq) = RRS_REFS
            .iter()
            .find(|e| {
                e.description == "Mycobacterium abscessus" && RRS_SNP_REFS.contains(&e.accession)
            })
            .map(|e| (e.accession.clone(), e.sequence.clone()))
            .expect("an ntm-db M. abscessus rrs reference");
        let snps = &RRS_RESISTANCE_SNPS["Mycobacterium abscessus"];
        let (&pos, (wt, alts)) = snps.iter().next().expect("a catalogue site");
        let alt = *alts.keys().next().unwrap();
        let mut read = refseq.clone();
        assert_eq!(read[pos], *wt, "catalogue wild type matches the reference");
        read[pos] = crate::iupac_pair(*wt, alt);
        for read in [read.clone(), reverse_complement(&read)] {
            let hits = identify_sequence_16s(&read);
            let hit = hits
                .iter()
                .find(|h| h.accession == accession)
                .expect("the reference itself is a hit");
            assert_eq!(is_susceptible_rrs(&hit.rrs_snp_calls), Some(false));
            let call = hit.rrs_snp_calls.iter().find(|c| c.ref_pos == pos).unwrap();
            assert_eq!(call.resistance_alt(), Some(alt));
            assert!(call.call_tag().contains("(mixed "), "{}", call.call_tag());
        }
    }

    #[test]
    fn deletion_is_told_apart_from_no_coverage() {
        let snps: RrsSnpMap = [(3, (b'A', [(b'G', (vec![], "A4G".to_string()))].into()))].into();
        let ga = GappedAlignment {
            identity: 90.0,
            gapped_ref: b"ACGAT".to_vec(),
            gapped_query: b"ACG-T".to_vec(),
            ref_start: 0,
            query_start: 0,
            iupac: false,
        };
        assert!(call_rrs_snps(&snps, &ga)[0].deleted);
        let short = GappedAlignment {
            identity: 100.0,
            gapped_ref: b"ACG".to_vec(),
            gapped_query: b"ACG".to_vec(),
            ref_start: 0,
            query_start: 0,
            iupac: false,
        };
        let uncovered = &call_rrs_snps(&snps, &short)[0];
        assert!(!uncovered.deleted && uncovered.query_base.is_none());
    }

    #[test]
    fn unlabelled_call_has_no_ecoli_name() {
        let unlabelled = RrsSnpCall {
            resistance_bases: [(b'A', (vec!["amikacin".to_string()], String::new()))].into(),
            ..call(Some(b'T'))
        };
        assert_eq!(unlabelled.call_tag(), "T1373T");
        let resistant = RrsSnpCall {
            query_base: Some(b'A'),
            ..unlabelled
        };
        assert_eq!(resistant.call_tag(), "T1373A (amikacin)");
    }

    #[test]
    fn catalogue_alt_typo_is_relabelled() {
        let csv = "Gene,Mutation,type,drug,E.coli-nomenclature\n\
                   rrs,n.1388T>C,drug_resistance,amikacin,T1406A\n\
                   rrs,n.1388G>A,drug_resistance,amikacin,G1406A\n";
        let map = parse_rrs_resistance_snps(csv, "test");
        let (wt, alts) = &map[&1387];
        assert_eq!(*wt, b'T');
        assert_eq!(alts.len(), 1, "row with a conflicting wild type is skipped");
        assert_eq!(alts[&b'C'].1, "T1406C");
    }

    #[test]
    fn embedded_catalogues_load_and_fit_a_reference() {
        for species in [
            "Mycobacterium abscessus",
            "Mycobacterium avium",
            "Mycobacterium intracellulare",
        ] {
            let snps = &RRS_RESISTANCE_SNPS[species];
            let alts: usize = snps.values().map(|(_, a)| a.len()).sum();
            assert_eq!(alts, 9, "{species}: rrs catalogue rows");
            assert!(
                RRS_REFS
                    .iter()
                    .any(|e| e.description == *species && RRS_SNP_REFS.contains(&e.accession)),
                "{species}: no reference in the catalogue's coordinate frame"
            );
        }
    }
}
