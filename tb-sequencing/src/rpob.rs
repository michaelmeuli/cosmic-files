//! rpoB species identification and *M. tuberculosis* rifampicin-resistance calls.
//!
//! The lab sequences four non-overlapping rpoB regions (see `docs/FILENAME_PARSING.md`, rpoB
//! regions),
//! so each [`RpoBRegion`] is aligned only against references for that region for species ID.
//!
//! For the three Mtb regions the read is additionally aligned to the H37Rv rpoB CDS and called
//! against the WHO catalogue (`tbprofiler/mutations.csv`, see [`RPOB_RIF_SITES`]): every codon
//! of the rifampicin-resistance-determining region (RRDR, codons 426–452, where the catalogue
//! rule `missense_variant_p.426_452` makes any missense change a resistance call), the
//! catalogued resistance codons outside it (V170F, I491F), and in-frame indels in or at the edge
//! of the RRDR (matched by HGVS name against the catalogue's specific indel rows). A codon with
//! a mixed basecall stands for every amino acid it can encode. See [`is_susceptible_rpob`] for
//! the verdict and [`rpob_statement`] for the preview's sentence.

use super::pnca::{
    AA3, MutationRow, UNRESOLVED_AA, codon_at_ref_pos, in_frame_name_aa, read_applied,
    translate_codon, translate_read_codon,
};
use super::tb_data::confidence_rank;
use super::{
    GappedAlignment, REF_AMPLICON_RPOB, REF_AMPLICON_RPOB_5PRIME, REF_AMPLICON_RPOB_RRDR,
    REF_AMPLICON_RPOB_XPERT, REF_MYCO_RPOB, REF_NTMDB_RPOB, REF_RPOB_H37RV, RefEntry, RefPool,
    ResistanceEvidence, SeqIdHit, align_to_ref, mixed_resistance_warning_in, parse_fasta_seq,
    ref_pool, reverse_complement, sort_hits_by_identity, trim_alignment_ends,
};
use crate::fl_in;
use crate::localize::Lang;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::sync::LazyLock;

/// rpoB region a read covers, inferred from its filename (see
/// [`parse_ab1_filename`](super::ab1_filename::parse_ab1_filename)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RpoBRegion {
    /// NTM species-ID region, rpoB-2573f / rpoB-3337r (protocol 32.43504).
    Ntm,
    /// Mtb 81-bp core region (RRDR), TR1 / TR2b (protocol 32.43612).
    MtbRrdr,
    /// Mtb 5' region outside the RRDR, Tb176-f / Tb176-r (protocol 32.43619).
    Mtb5Prime,
    /// GeneXpert MTB/RIF region, rpoB-F1/F2 + rpoB-R/R2 (research protocol NZM 21).
    MtbXpert,
}

impl RpoBRegion {
    /// Gene label stored in the scan record (and therefore in the disk cache, CSV and PDF).
    /// The NTM region keeps the plain `"rpoB"` label used before regions were distinguished.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ntm => "rpoB",
            Self::MtbRrdr => "rpoB RRDR",
            Self::Mtb5Prime => "rpoB 5'",
            Self::MtbXpert => "rpoB Xpert",
        }
    }

    /// Lab protocol the region is sequenced with, shown as the preview heading. Protocol
    /// numbers carry no revision, so headings stay right when a protocol is revised.
    pub fn protocol(self) -> &'static str {
        match self {
            Self::Ntm => "32.43504-Mykobakterien NTM rpob-seq",
            Self::MtbRrdr => "32.43612-Mtb-Komplex rpoB-81bp-Coreregion Rifampicin",
            Self::Mtb5Prime => "32.43619-Mtb-Komplex rpoB-5'End-Region",
            Self::MtbXpert => "NZM 21-MTB-Komplex rpoB-seq aus MTB-RIF GeneXpert",
        }
    }

    /// `true` for the Mtb rifampicin regions, which get WHO-catalogue resistance calls.
    pub fn is_mtb(self) -> bool {
        !matches!(self, Self::Ntm)
    }
}

// ---------------------------------------------------------------------------------------------
// Rifampicin resistance (WHO catalogue)
// ---------------------------------------------------------------------------------------------

/// RRDR codons (WHO catalogue v2 numbering on H37Rv); matches the catalogue rule row
/// `missense_variant_p.426_452`.
pub const RRDR_CODONS: RangeInclusive<usize> = 426..=452;

/// The RRDR as 0-based nucleotide indices into the H37Rv rpoB CDS (c.1276–c.1356).
const RRDR_NT: RangeInclusive<usize> = (426 - 1) * 3..=452 * 3 - 1;

/// Confidence used when neither catalogue rule row can be read.
const RRDR_RULE_FALLBACK: &str = "Assoc w R - Interim";

/// Minimum identity of the read to the H37Rv rpoB CDS for calls to be made at all — below
/// this the read is not rpoB (or not this region) and codon positions would be meaningless.
/// NTM rpoB reads align at ~85–92 % and are still called (flagged via `species_validated`).
const MIN_H37RV_IDENTITY: f32 = 80.0;

/// H37Rv rpoB CDS bytes (uppercase).
static RPOB_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_RPOB_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// Resistance alts per codon: alt amino acid (3-letter or `"*"`) → `(drugs, WHO confidence)`.
type AltMap = BTreeMap<String, (Vec<String>, String)>;

/// One codon the caller looks at.
#[derive(Debug, Clone)]
struct RifSite {
    /// Codon number in the H37Rv rpoB CDS (1-based).
    codon: usize,
    /// Wild-type amino acid, translated from H37Rv.
    wt_aa: String,
    /// Catalogued alts at resistance confidence (rank < 2).
    resistance_alts: AltMap,
    /// `Some(confidence)` for RRDR codons, where any missense change is resistance.
    rrdr_rule: Option<String>,
}

/// Parsed catalogue data for rpoB.
#[derive(Debug)]
struct RifCatalogue {
    /// Every RRDR codon and every catalogued resistance codon outside it, by codon.
    sites: Vec<RifSite>,
    /// Confidence of the in-frame RRDR indel rule rows.
    indel_confidence: String,
    /// The specific protein-level indel rows at resistance confidence (e.g. `p.Phe433dup`,
    /// `p.Phe425_Gly426del`): name → strongest confidence.
    indel_rows: BTreeMap<String, String>,
}

/// Parse the rpoB rows of the WHO catalogue into the sites to call: every RRDR codon, plus
/// every codon outside it with a single-substitution row at resistance confidence (rank < 2),
/// and the specific indel rows at that confidence. Rows whose wild-type amino acid doesn't
/// match H37Rv are skipped with a warning, as are unreadable rows; missing rule rows are
/// logged.
fn parse_rpob_catalogue(csv: &str, h37rv: &[u8]) -> RifCatalogue {
    static CODON_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^p\.([A-Za-z]{3})(\d+)([A-Za-z]{3}|\*)$").unwrap());
    static INDEL_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^p\.[A-Z][a-z]{2}\d+(_[A-Z][a-z]{2}\d+)?(dup|del(ins([A-Z][a-z]{2})+)?|ins([A-Z][a-z]{2})+)$",
        )
        .unwrap()
    });
    let wt_at = |codon: usize| {
        let i = codon.checked_sub(1)? * 3;
        h37rv.get(i..i + 3).and_then(translate_codon)
    };

    let mut alts: BTreeMap<usize, AltMap> = BTreeMap::new();
    let mut indel_rows: BTreeMap<String, String> = BTreeMap::new();
    let mut rule_confidence: Option<String> = None;
    let mut indel_confidence: Option<String> = None;

    let mut rdr = csv::Reader::from_reader(csv.as_bytes());
    for row in rdr.deserialize::<MutationRow>() {
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                log::warn!("WHO catalogue: skipping unreadable row: {e}");
                continue;
            }
        };
        if row.gene.trim() != "rpoB" {
            continue;
        }
        let confidence = row.confidence.trim().to_string();
        if confidence_rank(&confidence) >= 2 {
            continue;
        }
        let m = row.mutation.trim();
        if m == "missense_variant_p.426_452" {
            rule_confidence = Some(confidence);
            continue;
        }
        // In-frame RRDR indel rule rows: tbdb has `conservative_inframe_*` and (since 618cf0f)
        // `disruptive_inframe_*` rows; the strongest grade among them applies to every
        // in-frame RRDR indel.
        if (m.starts_with("conservative_inframe_") || m.starts_with("disruptive_inframe_"))
            && m.ends_with("c.1276_1356")
        {
            if indel_confidence
                .as_deref()
                .is_none_or(|best| confidence_rank(&confidence) < confidence_rank(best))
            {
                indel_confidence = Some(confidence);
            }
            continue;
        }
        if INDEL_RE.is_match(m) {
            let best = indel_rows
                .entry(m.to_string())
                .or_insert_with(|| confidence.clone());
            if confidence_rank(&confidence) < confidence_rank(best) {
                *best = confidence;
            }
            continue;
        }
        let Some(caps) = CODON_RE.captures(m) else {
            continue;
        };
        let alt = caps[3].to_string();
        if !AA3.contains(&&caps[1]) || (alt != "*" && !AA3.contains(&alt.as_str())) {
            continue;
        }
        let Some(codon) = caps[2].parse::<usize>().ok().filter(|&c| c > 0) else {
            continue;
        };
        let ref_aa = wt_at(codon);
        if ref_aa != Some(&caps[1]) {
            log::warn!(
                "WHO catalogue rpoB: {m} doesn't match H37Rv ({}), skipped",
                ref_aa.unwrap_or("outside the gene")
            );
            continue;
        }
        let drug = row.drug.trim().to_string();
        let variant = alts
            .entry(codon)
            .or_default()
            .entry(alt)
            .or_insert_with(|| (Vec::new(), confidence.clone()));
        if !variant.0.contains(&drug) {
            variant.0.push(drug);
        }
        if confidence_rank(&confidence) < confidence_rank(&variant.1) {
            variant.1 = confidence;
        }
    }

    let rule = rule_confidence.unwrap_or_else(|| {
        log::warn!(
            "WHO catalogue rpoB: no missense_variant_p.426_452 rule row; using {RRDR_RULE_FALLBACK}"
        );
        RRDR_RULE_FALLBACK.to_string()
    });
    if indel_confidence.is_none() {
        log::warn!(
            "WHO catalogue rpoB: no conservative_/disruptive_inframe_*_c.1276_1356 rule rows; in-frame RRDR \
             indels use {rule}"
        );
    }
    let mut codons: Vec<usize> = RRDR_CODONS.collect();
    codons.extend(alts.keys().filter(|c| !RRDR_CODONS.contains(c)));
    codons.sort_unstable();
    let sites = codons
        .into_iter()
        .map(|codon| RifSite {
            codon,
            wt_aa: wt_at(codon).unwrap_or(UNRESOLVED_AA).to_string(),
            resistance_alts: alts.remove(&codon).unwrap_or_default(),
            rrdr_rule: RRDR_CODONS.contains(&codon).then(|| rule.clone()),
        })
        .collect();
    RifCatalogue {
        sites,
        indel_confidence: indel_confidence.unwrap_or(rule),
        indel_rows,
    }
}

/// The rifampicin sites and indel rules from the WHO catalogue, checked against H37Rv. Parsed
/// on first use.
static RPOB_RIF_SITES: LazyLock<RifCatalogue> = LazyLock::new(|| {
    parse_rpob_catalogue(include_str!("../../tbprofiler/mutations.csv"), &RPOB_H37RV)
});

/// What kind of rpoB site a [`RpobSnpCall`] is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RpobCallKind {
    /// A catalogued codon (all RRDR codons, plus V170 / I491).
    Codon {
        /// 1-based codon number (H37Rv / WHO numbering).
        codon: usize,
        /// Wild-type amino acid (3-letter code).
        wt_aa: String,
        /// Amino acid translated from the read, or `None` if the codon isn't fully covered. A
        /// codon with a mixed basecall gives its possible amino acids joined by `/` (e.g.
        /// `"Leu/Ser"`), an unresolvable one `"?"` (see `pnca::translate_read_codon`).
        query_aa: Option<String>,
        /// `Some(confidence)` for RRDR codons: any missense change there is resistance.
        rrdr_rule: Option<String>,
    },
    /// An insertion or deletion in the RRDR (c.1276–c.1356) or overlapping its edge.
    RrdrIndel {
        /// `true` for a deletion (bases missing from the read), `false` for an insertion.
        deletion: bool,
        /// The deleted reference bases, or the inserted read bases.
        bases: String,
        /// Catalogue confidence: of the matched specific row, else of the in-frame RRDR rule.
        confidence: String,
        /// Name of the specific catalogue row this indel matches (e.g. `p.Phe433dup`), if any.
        #[serde(default)]
        catalogue: Option<String>,
    },
}

/// One rifampicin-resistance call on an rpoB read.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpobSnpCall {
    /// 0-based position in the H37Rv rpoB CDS: first base of the codon, first deleted base, or
    /// the base an insertion precedes.
    pub ref_pos: usize,
    pub kind: RpobCallKind,
    /// Catalogued resistance alts for this codon (empty for indels).
    pub resistance_alts: AltMap,
}

/// What the read showed at one site, for [`is_susceptible_rpob`].
enum RpobEvidence {
    /// Covered and wild type.
    Wildtype,
    /// Covered, differs from wildtype, but neither catalogued nor covered by a rule (or a
    /// probable read error such as a stop codon or frameshift).
    Unknown,
    /// Resistance at this confidence rank.
    Resistant(u8),
}

impl RpobSnpCall {
    /// HGVS-style label, e.g. `"p.Ser450Leu"`, `"c.1303_1305del"` or `"c.1296_1297insTTC"`.
    pub fn site_label(&self) -> String {
        match &self.kind {
            RpobCallKind::Codon {
                codon,
                wt_aa,
                query_aa,
                ..
            } => format!("p.{wt_aa}{codon}{}", query_aa.as_deref().unwrap_or("?")),
            RpobCallKind::RrdrIndel {
                deletion: true,
                bases,
                ..
            } => {
                let start = self.ref_pos + 1;
                let end = self.ref_pos + bases.len();
                if start == end {
                    format!("c.{start}del")
                } else {
                    format!("c.{start}_{end}del")
                }
            }
            RpobCallKind::RrdrIndel {
                deletion: false,
                bases,
                ..
            } => format!("c.{}_{}ins{bases}", self.ref_pos, self.ref_pos + 1),
        }
    }

    /// The strongest resistance the read shows at a codon: for each amino acid it can encode
    /// besides wild type, a catalogued alt or, in the RRDR, the missense rule. `None` if none.
    fn codon_resistance(&self) -> Option<(String, bool)> {
        let RpobCallKind::Codon {
            wt_aa,
            query_aa: Some(aa),
            rrdr_rule,
            ..
        } = &self.kind
        else {
            return None;
        };
        aa.split('/')
            .filter(|a| a != wt_aa && *a != "*" && *a != UNRESOLVED_AA)
            .filter_map(|a| match (self.resistance_alts.get(a), rrdr_rule) {
                (Some((_, conf)), _) => Some((conf.clone(), false)),
                (None, Some(conf)) => Some((conf.clone(), true)),
                (None, None) => None,
            })
            .min_by_key(|(conf, _)| confidence_rank(conf))
    }

    /// Annotation for the observed allele: empty for wildtype / uncovered codons.
    pub fn call_tag(&self) -> String {
        self.call_tag_in(Lang::english())
    }

    /// `true` for a call that points to a read error rather than a resistance change: a stop
    /// codon, or a frameshifting RRDR indel that isn't in the catalogue.
    fn needs_read_check(&self) -> bool {
        match &self.kind {
            RpobCallKind::Codon {
                wt_aa,
                query_aa: Some(aa),
                ..
            } => aa == "*" && aa != wt_aa && self.codon_resistance().is_none(),
            RpobCallKind::Codon { .. } => false,
            RpobCallKind::RrdrIndel {
                bases, catalogue, ..
            } => catalogue.is_none() && bases.len() % 3 != 0,
        }
    }

    /// `true` when [`Self::call_tag`] isn't empty: a codon that differs from wild type, or an
    /// RRDR indel.
    pub fn has_tag(&self) -> bool {
        match &self.kind {
            RpobCallKind::Codon {
                wt_aa, query_aa, ..
            } => query_aa.as_ref().is_some_and(|aa| aa != wt_aa),
            RpobCallKind::RrdrIndel { .. } => true,
        }
    }

    /// [`Self::call_tag`] in `lang`.
    pub fn call_tag_in(&self, lang: Lang) -> String {
        match &self.kind {
            RpobCallKind::Codon {
                wt_aa, query_aa, ..
            } => match query_aa {
                None => String::new(),
                Some(aa) if aa == wt_aa => String::new(),
                Some(aa) if aa == UNRESOLVED_AA => fl_in!(lang, "call-unresolved-codon"),
                Some(aa) => {
                    let mixed = aa.contains('/');
                    let resistance = self.codon_resistance().map(|(conf, by_rule)| {
                        // A catalogued alt names its drugs; the rule is for rifampicin.
                        let drugs = aa
                            .split('/')
                            .find_map(|a| self.resistance_alts.get(a))
                            .filter(|_| !by_rule)
                            .map_or("rifampicin".to_string(), |(d, _)| d.join(", "));
                        if by_rule {
                            format!("{drugs}, {conf}, {}", fl_in!(lang, "call-rrdr-rule"))
                        } else {
                            format!("{drugs}, {conf}")
                        }
                    });
                    match (mixed, resistance) {
                        (true, Some(r)) => format!("{aa} ({}; {r})", fl_in!(lang, "call-mixed")),
                        (true, None) => format!("{aa} ({})", fl_in!(lang, "call-mixed-untested")),
                        (false, Some(r)) => format!("({r})"),
                        (false, None) if aa == "*" => fl_in!(lang, "call-stop-codon"),
                        (false, None) => {
                            format!("{aa} ({})", fl_in!(lang, "call-mutation-untested"))
                        }
                    }
                }
            },
            RpobCallKind::RrdrIndel {
                bases,
                confidence,
                catalogue,
                ..
            } => {
                if let Some(name) = catalogue {
                    let catalogue = fl_in!(lang, "call-catalogue", name = name.as_str());
                    format!("(rifampicin, {confidence}, {catalogue})")
                } else if bases.len() % 3 == 0 {
                    let indel = fl_in!(lang, "call-inframe-rrdr-indel");
                    format!("(rifampicin, {confidence}, {indel})")
                } else {
                    fl_in!(lang, "call-frameshift")
                }
            }
        }
    }

    /// This call's part in a resistant verdict, if any: [`ResistanceEvidence::Mixed`] when it
    /// is a mixed codon that can also encode an amino acid that isn't resistant.
    fn resistance_evidence(&self, lang: Lang) -> Option<ResistanceEvidence> {
        if !matches!(self.evidence(), Some(RpobEvidence::Resistant(rank)) if rank < 2) {
            return None;
        }
        let RpobCallKind::Codon {
            wt_aa,
            query_aa: Some(aa),
            rrdr_rule,
            ..
        } = &self.kind
        else {
            return Some(ResistanceEvidence::Clear);
        };
        // As in `codon_resistance`: a catalogued alt's grade wins over the RRDR rule.
        let resistant = |a: &str| {
            a != wt_aa
                && a != "*"
                && a != UNRESOLVED_AA
                && self
                    .resistance_alts
                    .get(a)
                    .map(|(_, conf)| conf)
                    .or(rrdr_rule.as_ref())
                    .is_some_and(|conf| confidence_rank(conf) < 2)
        };
        Some(if aa.contains('/') && !aa.split('/').all(resistant) {
            ResistanceEvidence::Mixed(format!("{} {}", self.site_label(), self.call_tag_in(lang)))
        } else {
            ResistanceEvidence::Clear
        })
    }

    /// `None` when the read doesn't cover this codon.
    fn evidence(&self) -> Option<RpobEvidence> {
        match &self.kind {
            RpobCallKind::Codon {
                wt_aa, query_aa, ..
            } => {
                let aa = query_aa.as_ref()?;
                Some(if aa == wt_aa {
                    RpobEvidence::Wildtype
                } else if let Some((conf, _)) = self.codon_resistance() {
                    RpobEvidence::Resistant(confidence_rank(&conf))
                } else if aa.split('/').all(|a| a == wt_aa) {
                    RpobEvidence::Wildtype
                } else {
                    RpobEvidence::Unknown
                })
            }
            RpobCallKind::RrdrIndel {
                bases,
                confidence,
                catalogue,
                ..
            } => Some(if catalogue.is_some() || bases.len() % 3 == 0 {
                RpobEvidence::Resistant(confidence_rank(confidence))
            } else {
                RpobEvidence::Unknown
            }),
        }
    }

    /// `true` for a codon the read doesn't tell: not covered, or unresolved (`N`).
    fn is_unread_codon(&self) -> bool {
        matches!(
            &self.kind,
            RpobCallKind::Codon { query_aa, .. }
                if query_aa.as_deref().is_none_or(|aa| aa == UNRESOLVED_AA)
        )
    }

    /// `true` for a codon inside the RRDR (codons 426–452).
    fn is_rrdr_codon(&self) -> bool {
        matches!(
            &self.kind,
            RpobCallKind::Codon {
                rrdr_rule: Some(_),
                ..
            }
        )
    }
}

/// Rifampicin calls for one sample, ready for UI display and export.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RpobSusceptibilityCalls {
    /// Every site the caller looked at (uncovered codons included), plus RRDR indels.
    pub snp_calls: Vec<RpobSnpCall>,
    /// Verdict from [`is_susceptible_rpob`].
    pub is_susceptible: Option<bool>,
    /// `false` when the read's best species hit isn't *M. tuberculosis*: the WHO catalogue
    /// applies only to the *M. tuberculosis* complex, so the calls are indicative only.
    pub species_validated: bool,
}

impl RpobSusceptibilityCalls {
    /// Warns when the resistant verdict rests only on mixed codons.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        mixed_resistance_warning_in(
            self.snp_calls
                .iter()
                .filter_map(|c| c.resistance_evidence(lang)),
            lang,
        )
    }
}

/// `Some(false)` when any site shows resistance at confidence rank < 2 (a catalogued alt, any
/// missense change in the RRDR, or an in-frame RRDR indel). `Some(true)` only when all 27
/// RRDR codons are covered and wildtype (synonymous changes allowed) and nothing else unclear
/// was seen. Otherwise `None` — e.g. a 5'-region (Tb176) read, which doesn't reach the RRDR.
pub fn is_susceptible_rpob(calls: &[RpobSnpCall]) -> Option<bool> {
    let mut rrdr_wildtype = 0usize;
    let mut unknown = false;
    for call in calls {
        match call.evidence() {
            Some(RpobEvidence::Resistant(rank)) if rank < 2 => return Some(false),
            Some(RpobEvidence::Resistant(_) | RpobEvidence::Unknown) => unknown = true,
            Some(RpobEvidence::Wildtype) if call.is_rrdr_codon() => rrdr_wildtype += 1,
            Some(RpobEvidence::Wildtype) | None => {}
        }
    }
    (rrdr_wildtype == RRDR_CODONS.count() && !unknown).then_some(true)
}

/// `[1, 2, 3, 7]` as `"1-3, 7"`.
fn ranges(numbers: &[usize]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < numbers.len() {
        let mut j = i;
        while j + 1 < numbers.len() && numbers[j + 1] == numbers[j] + 1 {
            j += 1;
        }
        parts.push(if i == j {
            numbers[i].to_string()
        } else {
            format!("{}-{}", numbers[i], numbers[j])
        });
        i = j + 1;
    }
    parts.join(", ")
}

/// The verdict sentence of the rpoB preview: the [`is_susceptible_rpob`] verdict and, when there
/// is none, why (RRDR codons not read, a probable read error, or an uncatalogued change).
pub fn rpob_statement(calls: &[RpobSnpCall]) -> String {
    rpob_statement_in(calls, Lang::english())
}

/// [`rpob_statement`] in `lang`.
pub fn rpob_statement_in(calls: &[RpobSnpCall], lang: Lang) -> String {
    if calls.is_empty() {
        return fl_in!(lang, "call-rif-no-align");
    }
    match is_susceptible_rpob(calls) {
        Some(true) => return fl_in!(lang, "call-rif-susceptible"),
        Some(false) => return fl_in!(lang, "call-rif-resistant"),
        None => {}
    }
    if calls.iter().any(RpobSnpCall::needs_read_check) {
        return fl_in!(lang, "call-rif-check-read");
    }
    let unread: Vec<usize> = calls
        .iter()
        .filter(|c| c.is_rrdr_codon() && c.is_unread_codon())
        .filter_map(|c| match &c.kind {
            RpobCallKind::Codon { codon, .. } => Some(*codon),
            RpobCallKind::RrdrIndel { .. } => None,
        })
        .collect();
    if unread.len() == RRDR_CODONS.count() {
        fl_in!(lang, "call-rif-rrdr-not-covered")
    } else if !unread.is_empty() {
        fl_in!(
            lang,
            "call-rif-codons-not-read",
            count = unread.len(),
            codons = ranges(&unread)
        )
    } else {
        fl_in!(lang, "call-rif-ungraded")
    }
}

/// `true` if an indel at `pos` (first deleted base, or the base an insertion precedes) of
/// `len` bases touches the RRDR: a deletion overlapping c.1276–c.1356 (such as the catalogued
/// p.Phe425_Gly426del, which starts in codon 425), or an insertion between c.1275 and c.1357.
fn touches_rrdr(deletion: bool, pos: usize, len: usize) -> bool {
    let (first, last) = (*RRDR_NT.start(), *RRDR_NT.end());
    if deletion {
        pos <= last && pos + len > first
    } else {
        (first..=last + 1).contains(&pos)
    }
}

/// The specific catalogue row an in-frame indel matches, by HGVS protein name: the indel on its
/// own, or the read as a whole (a delins aligns as a gap plus mismatches).
fn match_rpob_indel(
    reference: &[u8],
    ga: &GappedAlignment,
    pos: usize,
    deletion: bool,
    bases: &str,
    rows: &BTreeMap<String, String>,
) -> Option<String> {
    if !bases.len().is_multiple_of(3) || !bases.bytes().all(|b| b"ACGT".contains(&b)) {
        return None;
    }
    let cds = |seq: &[u8]| -> Vec<&'static str> {
        seq.chunks_exact(3)
            .map(|c| translate_codon(c).unwrap_or(UNRESOLVED_AA))
            .collect()
    };
    let wt = cds(reference);
    let listed = |name: Option<String>| name.filter(|n| rows.contains_key(n));
    let mut mutant = reference.to_vec();
    if deletion {
        mutant.drain(pos..(pos + bases.len()).min(reference.len()));
    } else {
        mutant.splice(pos..pos, bases.bytes());
    }
    listed(in_frame_name_aa(&wt, &cds(&mutant))).or_else(|| {
        let whole = read_applied(reference, ga)?;
        if whole.len().abs_diff(reference.len()) % 3 != 0 {
            return None;
        }
        listed(in_frame_name_aa(&wt, &cds(&whole)))
    })
}

/// Collect the indels touching the RRDR ([`touches_rrdr`]) from a gapped alignment against the
/// H37Rv rpoB CDS (`reference`), each matched against the catalogue's specific indel rows.
fn rrdr_indels(
    ga: &GappedAlignment,
    reference: &[u8],
    catalogue: &RifCatalogue,
) -> Vec<RpobSnpCall> {
    // (deletion, start ref_pos, bases) of each run of gap columns.
    let mut runs: Vec<(bool, usize, String)> = Vec::new();
    let mut in_run: Option<bool> = None;
    let mut ref_pos = ga.ref_start;
    for (&q, &r) in ga.gapped_query.iter().zip(&ga.gapped_ref) {
        let col = match (q == b'-', r == b'-') {
            (true, false) => Some((true, r)),
            (false, true) => Some((false, q)),
            _ => None,
        };
        match col {
            Some((deletion, base)) => {
                let base = base.to_ascii_uppercase() as char;
                match runs.last_mut() {
                    Some(run) if in_run == Some(deletion) => run.2.push(base),
                    _ => runs.push((deletion, ref_pos, base.to_string())),
                }
                in_run = Some(deletion);
            }
            None => in_run = None,
        }
        if r != b'-' {
            ref_pos += 1;
        }
    }
    runs.into_iter()
        .filter(|(deletion, pos, bases)| touches_rrdr(*deletion, *pos, bases.len()))
        .map(|(deletion, pos, bases)| {
            let name =
                match_rpob_indel(reference, ga, pos, deletion, &bases, &catalogue.indel_rows);
            let confidence = name
                .as_ref()
                .and_then(|n| catalogue.indel_rows.get(n))
                .unwrap_or(&catalogue.indel_confidence)
                .clone();
            RpobSnpCall {
                ref_pos: pos,
                kind: RpobCallKind::RrdrIndel {
                    deletion,
                    bases,
                    confidence,
                    catalogue: name,
                },
                resistance_alts: AltMap::new(),
            }
        })
        .collect()
}

/// Align `query` (either strand) to the H37Rv rpoB CDS and call every rifampicin site.
/// Returns no calls when the read doesn't align to rpoB at [`MIN_H37RV_IDENTITY`].
pub fn call_rpob_rif(query: &[u8]) -> Vec<RpobSnpCall> {
    let reference = &*RPOB_H37RV;
    let fwd = align_to_ref(query, reference);
    let rev = align_to_ref(&reverse_complement(query), reference);
    let ga = trim_alignment_ends(if rev.identity > fwd.identity {
        rev
    } else {
        fwd
    });
    if ga.identity < MIN_H37RV_IDENTITY {
        return Vec::new();
    }
    let catalogue = &*RPOB_RIF_SITES;
    let mut calls: Vec<RpobSnpCall> = catalogue
        .sites
        .iter()
        .map(|site| {
            let ref_pos = (site.codon - 1) * 3;
            let query_aa =
                codon_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos)
                    .map(|bases| translate_read_codon(&bases));
            RpobSnpCall {
                ref_pos,
                kind: RpobCallKind::Codon {
                    codon: site.codon,
                    wt_aa: site.wt_aa.clone(),
                    query_aa,
                    rrdr_rule: site.rrdr_rule.clone(),
                },
                resistance_alts: site.resistance_alts.clone(),
            }
        })
        .collect();
    calls.extend(rrdr_indels(&ga, reference, catalogue));
    calls.sort_by_key(|c| c.ref_pos);
    calls
}

/// The NCBI rpoB references of *M. abscessus* and *M. chelonae* in the NTM pool: the complete
/// cds of the type strains (Adékambi et al. 2003, 2004, 2006; papers `adekambi-2003-rpob-rgm`,
/// `adekambi-2004-rgm-phylogeny`, `adekambi-2006-bolletii`). Each names its taxon in a way
/// [`super::abscessus_subspecies_desc`] reads.
pub(crate) const ABSCESSUS_CHELONAE_RPOB_PANEL: &[(&str, &str)] = &[
    ("AY147163.1", "M. chelonae CIP 104535T"),
    ("AY147164.1", "M. abscessus subsp. abscessus CIP 104536T"),
    ("AY859692.1", "M. abscessus subsp. bolletii CIP 108541T"),
    ("AY593981.2", "M. abscessus subsp. massiliense CIP 108297T"),
];

/// `true` for an NCBI reference of *M. abscessus* (any subspecies, also as "M. bolletii" /
/// "M. massiliense") or *M. chelonae* (any subspecies) that is not in
/// [`ABSCESSUS_CHELONAE_RPOB_PANEL`]. Such partial sequences of other strains could outrank
/// the type strains with a 409 bp window (AB548597, …), and AB548600 is labelled bolletii but
/// is JCM 15300, the massiliense type deposit. The other species of the chelonae-abscessus
/// complex (*M. franklinii*, *M. immunogenum*, …) keep their references.
fn is_off_panel_abscessus_chelonae(source: super::RefSource, accession: &str, desc: &str) -> bool {
    source == super::RefSource::Ncbi
        && super::catalogue_species(desc).is_some_and(|species| {
            species == "Mycobacterium abscessus" || species == "Mycobacterium chelonae"
        })
        && !ABSCESSUS_CHELONAE_RPOB_PANEL
            .iter()
            .any(|(panel, _)| *panel == accession)
}

/// NTM region: NCBI type material plus the GTDB 2573f/3337r amplicon references, both
/// ≥ [`super::MIN_RPOB_REF_LEN`] — a guard that currently drops nothing, since every feed is
/// already longer than that (see the constant). The partial records this pool deliberately
/// keeps are all above the limit; a short one is settled by `batch::prefer_long_reference`.
/// The NCBI side's *M. abscessus* and *M. chelonae* are only the four type strains of
/// [`ABSCESSUS_CHELONAE_RPOB_PANEL`]; GTDB keeps its amplicons as the second opinion.
static RPOB_REFS_NTM: LazyLock<RefPool> = LazyLock::new(|| {
    let mut pool = ref_pool(
        &[REF_MYCO_RPOB],
        &[REF_NTMDB_RPOB],
        &[REF_AMPLICON_RPOB],
        |seq| seq.len() >= super::MIN_RPOB_REF_LEN,
    );
    pool.retain(|e| !is_off_panel_abscessus_chelonae(e.source(), &e.accession, &e.description));
    pool
});

/// Mtb regions: only the GTDB amplicon references for that region. Most NCBI rpoB entries are
/// partial sequences of the NTM region and don't cover these, and the amplicons are shorter
/// than `MIN_RPOB_REF_LEN` by design (Xpert 146–192 bp, Tb176 365 bp), so no length filter.
static RPOB_REFS_RRDR: LazyLock<RefPool> =
    LazyLock::new(|| ref_pool(&[], &[], &[REF_AMPLICON_RPOB_RRDR], |_| true));
/// Mtb 5′ region (Tb176f/Tb176r): GTDB amplicons only, as [`RPOB_REFS_RRDR`].
static RPOB_REFS_5PRIME: LazyLock<RefPool> =
    LazyLock::new(|| ref_pool(&[], &[], &[REF_AMPLICON_RPOB_5PRIME], |_| true));
/// Mtb Xpert region: GTDB amplicons only, as [`RPOB_REFS_RRDR`].
static RPOB_REFS_XPERT: LazyLock<RefPool> =
    LazyLock::new(|| ref_pool(&[], &[], &[REF_AMPLICON_RPOB_XPERT], |_| true));

/// The reference pool for a read of `region`.
fn refs_for(region: RpoBRegion) -> &'static RefPool {
    match region {
        RpoBRegion::Ntm => &RPOB_REFS_NTM,
        RpoBRegion::MtbRrdr => &RPOB_REFS_RRDR,
        RpoBRegion::Mtb5Prime => &RPOB_REFS_5PRIME,
        RpoBRegion::MtbXpert => &RPOB_REFS_XPERT,
    }
}

/// Identifies the closest-matching mycobacterial species for an rpoB read of `region`.
///
/// Aligns both strands of `query` against every reference for that region and returns one
/// [`SeqIdHit`] per reference sorted by descending identity (ties: longer reference first).
/// For the Mtb regions the top hit also carries the rifampicin calls ([`call_rpob_rif`]).
pub fn identify_sequence_rpob(query: &[u8], region: RpoBRegion) -> Vec<SeqIdHit> {
    let rc = reverse_complement(query);
    let mut hits: Vec<SeqIdHit> = refs_for(region)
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
                SeqIdHit {
                    accession: accession.clone(),
                    description: description.clone(),
                    source: origin.source(),
                    identity: ga.identity,
                    is_reverse,
                    rrl_snp_calls: vec![],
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
                    rrl_position_2058_2059_opt: None,
                    rrl_hidden_peak_opt: None,
                }
            },
        )
        .collect();
    sort_hits_by_identity(&mut hits);
    if region.is_mtb()
        && let Some(top) = hits.first_mut()
    {
        top.rpob_snp_calls = call_rpob_rif(query);
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RefSource;

    /// The Adékambi complete-cds type strains are 3.8–4.2 kb; they drop out of the pool if the
    /// `[SLEN]` cap of the rpoB query in `build.rs::fetch_myco_sequences` falls below that.
    #[test]
    fn ntm_pool_has_abscessus_subspecies_type_strains() {
        for (acc, species) in ABSCESSUS_CHELONAE_RPOB_PANEL {
            assert!(
                RPOB_REFS_NTM
                    .iter()
                    .any(|e| e.source() == RefSource::Ncbi && e.accession == *acc),
                "{acc} ({species}) missing from myco_rpob.fasta: check the rpoB SLEN cap in \
                 build.rs and delete res/sequences/myco_rpob.fasta to re-download"
            );
        }
    }

    /// The NCBI side's *M. abscessus* and *M. chelonae* are exactly the panel, each named as its
    /// taxon; other species of the complex and the GTDB amplicons stay.
    #[test]
    fn ntm_pool_abscessus_chelonae_are_the_panel() {
        let ncbi: Vec<(&str, &str)> = RPOB_REFS_NTM
            .iter()
            .filter(|e| {
                e.source() == RefSource::Ncbi
                    && crate::catalogue_species(&e.description).is_some_and(|s| {
                        s == "Mycobacterium abscessus" || s == "Mycobacterium chelonae"
                    })
            })
            .map(|e| (e.accession.as_str(), e.description.as_str()))
            .collect();
        let mut accs: Vec<&str> = ncbi.iter().map(|(acc, _)| *acc).collect();
        accs.sort_unstable();
        assert_eq!(
            accs,
            ["AY147163.1", "AY147164.1", "AY593981.2", "AY859692.1"]
        );

        let name = |acc: &str| {
            let (_, desc) = ncbi.iter().find(|(a, _)| *a == acc).unwrap();
            crate::abscessus_subspecies_desc(desc)
        };
        assert_eq!(
            name("AY147163.1"),
            None,
            "chelonae is not an abscessus subspecies"
        );
        assert_eq!(name("AY147164.1"), Some(crate::DESC_ABSCESSUS));
        assert_eq!(name("AY859692.1"), Some(crate::DESC_BOLLETII));
        assert_eq!(name("AY593981.2"), Some(crate::DESC_MASSILIENSE));

        for (source, species) in [
            (RefSource::Ncbi, "Mycobacterium franklinii"),
            (RefSource::Ncbi, "Mycobacterium salmoniphilum"),
            (
                RefSource::Gtdb,
                "Mycobacterium abscessus subsp. massiliense",
            ),
            (RefSource::Gtdb, "Mycobacterium chelonae"),
        ] {
            assert!(
                RPOB_REFS_NTM
                    .iter()
                    .any(|e| e.source() == source && e.description.contains(species)),
                "{species} ({source:?}) left the NTM pool"
            );
        }
    }

    /// The type-strain regions appended through `sequences.toml`; a failed fetch only warns at
    /// build time.
    #[test]
    fn ntm_pool_has_tsukamurella_type_strains() {
        for acc in [
            "NC_014158.1",
            "NZ_FNSA01000003.1",
            "NZ_CM200273.1",
            "NZ_FNLF01000002.1",
            "NZ_VIGW01000002.1",
            "NZ_VIGX01000002.1",
            "NZ_VIGV01000005.1",
            "NZ_JBTHRM010000003.1",
            "NZ_LSRE01000050.1",
            "NZ_BAAGVH010000003.1",
            "NZ_JBHTGI010000001.1",
            "NZ_JAAXOQ010000002.1",
            "NZ_BAAAII010000002.1",
        ] {
            assert!(
                RPOB_REFS_NTM.iter().any(|e| {
                    e.source() == RefSource::Ncbi
                        && e.accession.starts_with(acc)
                        && e.description.starts_with("Tsukamurella ")
                }),
                "{acc} missing from myco_rpob.fasta: check its [[append]] entry in sequences.toml"
            );
        }
    }

    #[test]
    fn every_region_has_mtb_references() {
        for region in [
            RpoBRegion::Ntm,
            RpoBRegion::MtbRrdr,
            RpoBRegion::Mtb5Prime,
            RpoBRegion::MtbXpert,
        ] {
            let refs = refs_for(region);
            assert!(!refs.is_empty(), "{region:?} has no references");
            assert!(
                refs.iter()
                    .any(|e| e.description.starts_with("Mycobacterium tuberculosis")),
                "{region:?} has no M. tuberculosis reference"
            );
        }
    }

    #[test]
    fn mtb_xpert_read_identifies_tuberculosis() {
        let mtb = &RPOB_REFS_XPERT
            .iter()
            .find(|e| e.description.starts_with("Mycobacterium tuberculosis"))
            .expect("Mtb Xpert reference")
            .sequence;
        let hits = identify_sequence_rpob(&reverse_complement(mtb), RpoBRegion::MtbXpert);
        // MTBC members can share the amplicon exactly, so look among all top-identity ties.
        let top = hits[0].identity;
        assert!((top - 100.0).abs() < f32::EPSILON, "top identity {top}");
        assert!(
            hits.iter()
                .take_while(|h| (h.identity - top).abs() < f32::EPSILON)
                .any(|h| h.is_reverse && h.description.starts_with("Mycobacterium tuberculosis")),
            "no reverse-strand M. tuberculosis hit among the top ties"
        );
    }

    // --- rifampicin calls -------------------------------------------------------------------

    /// H37Rv rpoB nucleotides for codons `first..=last`.
    fn read(first: usize, last: usize) -> Vec<u8> {
        RPOB_H37RV[(first - 1) * 3..last * 3].to_vec()
    }

    /// Replace codon `codon` in a read starting at codon `first`.
    fn set_codon(read: &mut [u8], first: usize, codon: usize, bases: &[u8; 3]) {
        let i = (codon - first) * 3;
        read[i..i + 3].copy_from_slice(bases);
    }

    fn wt_codon(codon: usize) -> [u8; 3] {
        let i = (codon - 1) * 3;
        RPOB_H37RV[i..i + 3].try_into().unwrap()
    }

    fn labels(calls: &[RpobSnpCall]) -> Vec<String> {
        calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| format!("{} {}", c.site_label(), c.call_tag()))
            .collect()
    }

    #[test]
    fn h37rv_reference_matches_catalogue_wildtype() {
        assert_eq!(RPOB_H37RV.len(), 3519);
        for (codon, aa) in [
            (170, "Val"),
            (426, "Gly"),
            (435, "Asp"),
            (440, "Leu"),
            (445, "His"),
            (450, "Ser"),
            (452, "Leu"),
            (491, "Ile"),
        ] {
            assert_eq!(translate_codon(&wt_codon(codon)), Some(aa), "codon {codon}");
        }
    }

    #[test]
    fn catalogue_sites() {
        assert!(
            include_str!("../../tbprofiler/mutations.csv").contains("missense_variant_p.426_452")
        );
        let cat = &*RPOB_RIF_SITES;
        let rrdr: Vec<&RifSite> = cat.sites.iter().filter(|s| s.rrdr_rule.is_some()).collect();
        assert_eq!(rrdr.len(), RRDR_CODONS.count());
        assert!(
            rrdr.iter()
                .all(|s| s.rrdr_rule.as_deref() == Some("Assoc w R - Interim"))
        );
        for (codon, alt) in [(170, "Phe"), (491, "Phe")] {
            let site = cat.sites.iter().find(|s| s.codon == codon).expect("site");
            assert!(site.rrdr_rule.is_none());
            assert!(site.resistance_alts.contains_key(alt), "{codon}{alt}");
        }
        assert_eq!(cat.indel_confidence, "Assoc w R - Interim");
    }

    #[test]
    fn disruptive_inframe_rule_rows_set_the_indel_confidence() {
        let header = "Gene,Mutation,type,drug,original_mutation,confidence,source,comment\n";
        for (rows, want) in [
            (
                "rpoB,disruptive_inframe_deletion_c.1276_1356,drug_resistance,rifampicin,x,Assoc w R,s,\n",
                "Assoc w R",
            ),
            (
                "rpoB,conservative_inframe_deletion_c.1276_1356,drug_resistance,rifampicin,x,Assoc w R - Interim,s,\n\
                 rpoB,disruptive_inframe_insertion_c.1276_1356,drug_resistance,rifampicin,x,Assoc w R,s,\n",
                "Assoc w R",
            ),
            (
                "rpoB,disruptive_inframe_insertion_c.1276_1356,drug_resistance,rifampicin,x,Assoc w R,s,\n\
                 rpoB,conservative_inframe_deletion_c.1276_1356,drug_resistance,rifampicin,x,Assoc w R - Interim,s,\n",
                "Assoc w R",
            ),
        ] {
            let cat = parse_rpob_catalogue(&format!("{header}{rows}"), &RPOB_H37RV);
            assert_eq!(cat.indel_confidence, want, "{rows}");
        }
        // The embedded catalogue (tbdb 0a909094, the cluster's) has only the conservative rule
        // rows; tbdb added the disruptive ones in 618cf0f, with the same grade.
        let csv = include_str!("../../tbprofiler/mutations.csv");
        assert!(csv.contains("conservative_inframe_deletion_c.1276_1356"));
    }

    #[test]
    fn wildtype_rrdr_read_is_susceptible_on_both_strands() {
        let r = read(400, 520);
        let calls = call_rpob_rif(&r);
        assert!(labels(&calls).is_empty(), "{:?}", labels(&calls));
        assert_eq!(is_susceptible_rpob(&calls), Some(true));
        assert_eq!(
            is_susceptible_rpob(&call_rpob_rif(&reverse_complement(&r))),
            Some(true)
        );
    }

    #[test]
    fn s450l_is_resistant() {
        let mut r = read(400, 520);
        set_codon(&mut r, 400, 450, b"TTG");
        let calls = call_rpob_rif(&r);
        assert_eq!(is_susceptible_rpob(&calls), Some(false));
        let l = labels(&calls);
        assert!(
            l.iter()
                .any(|s| s.starts_with("p.Ser450Leu (rifampicin, Assoc w R")),
            "{l:?}"
        );
    }

    #[test]
    fn uncatalogued_rrdr_missense_is_resistant_by_rule_synonymous_is_not() {
        let mut r = read(400, 520);
        set_codon(&mut r, 400, 440, b"GCC"); // Leu440Ala
        let calls = call_rpob_rif(&r);
        assert_eq!(is_susceptible_rpob(&calls), Some(false));
        assert!(
            labels(&calls)
                .iter()
                .any(|s| s.contains("p.Leu440Ala") && s.contains("RRDR rule"))
        );

        let mut r = read(400, 520);
        let mut syn = wt_codon(450);
        syn[2] = if syn[2] == b'A' { b'C' } else { b'A' }; // Ser is TCN: any third base
        assert_eq!(translate_codon(&syn), Some("Ser"));
        set_codon(&mut r, 400, 450, &syn);
        assert_eq!(is_susceptible_rpob(&call_rpob_rif(&r)), Some(true));
    }

    #[test]
    fn rrdr_indels() {
        // In-frame deletion of codon 437 → resistant.
        let mut r = read(400, 520);
        let i = (437 - 400) * 3;
        r.drain(i..i + 3);
        let calls = call_rpob_rif(&r);
        assert_eq!(
            is_susceptible_rpob(&calls),
            Some(false),
            "{:?}",
            labels(&calls)
        );
        assert!(calls.iter().any(|c| matches!(
            &c.kind,
            RpobCallKind::RrdrIndel { deletion: true, bases, .. } if bases.len() == 3
        )));

        // 1-nt deletion (frameshift) → no verdict, flagged as a probable read error.
        let mut r = read(400, 520);
        r.remove((440 - 400) * 3 + 1);
        let calls = call_rpob_rif(&r);
        assert_eq!(is_susceptible_rpob(&calls), None);
        assert!(labels(&calls).iter().any(|s| s.contains("frameshift")));
    }

    #[test]
    fn partial_rrdr_or_5prime_read_gives_no_susceptible_verdict() {
        assert_eq!(is_susceptible_rpob(&call_rpob_rif(&read(380, 440))), None);
        assert_eq!(is_susceptible_rpob(&call_rpob_rif(&read(120, 220))), None);

        let mut r = read(120, 220);
        set_codon(&mut r, 120, 170, b"TTC"); // Val170Phe
        let calls = call_rpob_rif(&r);
        assert_eq!(is_susceptible_rpob(&calls), Some(false));
        assert!(labels(&calls).iter().any(|s| s.starts_with("p.Val170Phe")));
    }

    #[test]
    fn identify_attaches_calls_and_species_flag() {
        use crate::batch::rpob_susceptibility_calls;

        let hits = identify_sequence_rpob(&read(400, 520), RpoBRegion::MtbRrdr);
        let calls = rpob_susceptibility_calls(&hits[0]);
        assert!(calls.species_validated, "top hit {}", hits[0].description);
        assert_eq!(calls.is_susceptible, Some(true));

        // An NTM TR1/TR2b amplicon is still called, but flagged.
        let avium = &RPOB_REFS_RRDR
            .iter()
            .find(|e| e.description == "Mycobacterium avium")
            .expect("M. avium RRDR reference")
            .sequence;
        let hits = identify_sequence_rpob(avium, RpoBRegion::MtbRrdr);
        assert!(!rpob_susceptibility_calls(&hits[0]).species_validated);

        // The NTM species-ID region gets no rifampicin calls.
        let hits = identify_sequence_rpob(&read(400, 520), RpoBRegion::Ntm);
        assert!(hits[0].rpob_snp_calls.is_empty());
    }

    #[test]
    fn mixed_codon_with_a_resistance_allele_is_resistant() {
        let mut r = read(400, 520);
        set_codon(&mut r, 400, 450, b"TYG"); // TCG/TTG: Ser/Leu
        for r in [r.clone(), reverse_complement(&r)] {
            let calls = call_rpob_rif(&r);
            assert_eq!(is_susceptible_rpob(&calls), Some(false));
            let l = labels(&calls);
            assert!(
                l.iter().any(|s| s
                    .starts_with("p.Ser450Leu/Ser Leu/Ser (mixed; rifampicin, Assoc w R")),
                "{l:?}"
            );
        }
        let warning = |codon: &[u8; 3]| {
            let mut r = read(400, 520);
            set_codon(&mut r, 400, 450, codon);
            RpobSusceptibilityCalls {
                snp_calls: call_rpob_rif(&r),
                ..Default::default()
            }
            .warning()
        };
        assert!(warning(b"TYG").is_some());
        assert_eq!(warning(b"TTG"), None);
        // A mix that encodes wild type either way is wild type.
        let mut r = read(400, 520);
        set_codon(&mut r, 400, 450, b"TCR"); // TCA/TCG: Ser
        assert_eq!(is_susceptible_rpob(&call_rpob_rif(&r)), Some(true));
        assert_eq!(
            is_susceptible_rpob(&call_rpob_rif(&reverse_complement(&r))),
            Some(true)
        );
    }

    #[test]
    fn unresolved_rrdr_codon_is_shown_and_named() {
        let mut r = read(400, 520);
        set_codon(&mut r, 400, 440, b"CNG");
        let calls = call_rpob_rif(&r);
        assert_eq!(is_susceptible_rpob(&calls), None);
        assert_eq!(labels(&calls), ["p.Leu440? unresolved codon (check read)"]);
        assert_eq!(
            rpob_statement(&calls),
            "No rifampicin verdict: RRDR codon 440 is not read (not covered, deleted or unclear \
             base)."
        );
    }

    #[test]
    fn statements() {
        assert_eq!(
            rpob_statement(&[]),
            "Read does not align to the M. tuberculosis rpoB gene."
        );
        assert_eq!(
            rpob_statement(&call_rpob_rif(&read(400, 520))),
            "RRDR (codons 426-452) wild type. Predicted rifampicin susceptible."
        );
        let mut r = read(400, 520);
        set_codon(&mut r, 400, 450, b"TTG");
        assert!(rpob_statement(&call_rpob_rif(&r)).ends_with("Predicted rifampicin resistance."));
        assert_eq!(
            rpob_statement(&call_rpob_rif(&read(120, 220))),
            "No rifampicin verdict: the RRDR (codons 426-452) is not covered by this read."
        );
        assert_eq!(
            rpob_statement(&call_rpob_rif(&read(380, 440))),
            "No rifampicin verdict: RRDR codons 441-452 are not read (not covered, deleted or \
             unclear base)."
        );
        let mut r = read(400, 520);
        r.remove((440 - 400) * 3 + 1);
        assert_eq!(
            rpob_statement(&call_rpob_rif(&r)),
            "No rifampicin verdict: a stop codon or frameshift was found; check the read."
        );
        assert_eq!(ranges(&[1, 2, 3, 7, 9, 10]), "1-3, 7, 9-10");
    }

    /// The statements in German come from the same calls: the verdict doesn't depend on the
    /// language (the read-error check looks at the calls, not at their text).
    #[test]
    fn statements_in_german() {
        let de = crate::localize::Lang::for_test("de");
        assert_eq!(
            rpob_statement_in(&call_rpob_rif(&read(400, 520)), de),
            "RRDR (Codons 426-452) Wildtyp. Voraussichtlich empfindlich auf Rifampicin."
        );
        let mut r = read(400, 520);
        r.remove((440 - 400) * 3 + 1);
        let calls = call_rpob_rif(&r);
        assert_eq!(
            rpob_statement_in(&calls, de),
            "Keine Aussage zu Rifampicin: Stopcodon oder Leserasterverschiebung gefunden; Read \
             prüfen."
        );
        assert!(
            calls
                .iter()
                .any(|c| c.call_tag_in(de) == "Leserasterverschiebung (Read prüfen)")
        );
        assert_eq!(
            rpob_statement_in(&call_rpob_rif(&read(380, 440)), de),
            "Keine Aussage zu Rifampicin: RRDR-Codons 441-452 sind nicht gelesen (nicht \
             abgedeckt, deletiert oder unklare Base)."
        );
        let mut r = read(400, 520);
        set_codon(&mut r, 400, 440, b"CNG");
        assert!(
            rpob_statement_in(&call_rpob_rif(&r), de).contains("RRDR-Codon 440 ist nicht gelesen")
        );
    }

    #[test]
    fn deletion_starting_before_the_rrdr_is_called() {
        // p.Phe425_Gly426del can only start in codon 425, before the RRDR.
        let mut r = read(400, 520);
        let i = (425 - 400) * 3;
        r.drain(i..i + 6);
        let calls = call_rpob_rif(&r);
        assert_eq!(is_susceptible_rpob(&calls), Some(false));
        let l = labels(&calls);
        assert!(
            l.iter()
                .any(|s| s
                    .ends_with("(rifampicin, Assoc w R - Interim, catalogue p.Phe425_Gly426del)")),
            "{l:?}"
        );
    }

    #[test]
    fn specific_indel_rows_give_their_own_grade() {
        // p.Phe433dup is "Assoc w R", the in-frame rule only "Interim".
        let mut r = read(400, 520);
        let i = (433 - 400) * 3;
        let codon = wt_codon(433);
        r.splice(i..i, codon);
        let calls = call_rpob_rif(&r);
        assert_eq!(is_susceptible_rpob(&calls), Some(false));
        let l = labels(&calls);
        assert!(
            l.iter()
                .any(|s| s.ends_with("(rifampicin, Assoc w R, catalogue p.Phe433dup)")),
            "{l:?}"
        );
    }

    #[test]
    fn indels_at_both_rrdr_edges_count() {
        let (first, last) = (*RRDR_NT.start(), *RRDR_NT.end());
        // Insertions before c.1276 and after c.1356 both touch the RRDR.
        assert!(touches_rrdr(false, first, 3));
        assert!(touches_rrdr(false, last + 1, 3));
        assert!(!touches_rrdr(false, first - 1, 3));
        assert!(!touches_rrdr(false, last + 2, 3));
        // A deletion ending in the RRDR, or starting in it.
        assert!(touches_rrdr(true, first - 3, 4));
        assert!(!touches_rrdr(true, first - 3, 3));
        assert!(touches_rrdr(true, last, 6));
        assert!(!touches_rrdr(true, last + 1, 3));
    }

    #[test]
    fn catalogue_checks_and_indel_rows() {
        let cat = &*RPOB_RIF_SITES;
        assert_eq!(
            cat.indel_rows.get("p.Phe425_Gly426del").map(String::as_str),
            Some("Assoc w R - Interim")
        );
        assert_eq!(
            cat.indel_rows.get("p.Phe433dup").map(String::as_str),
            Some("Assoc w R")
        );
        let csv = "Gene,Mutation,type,drug,original_mutation,confidence,source,comment\n\
                   rpoB,p.Leu450Leu,x,rifampicin,,Assoc w R,,\n\
                   rpoB,p.Ser450Trp,x,rifampicin,,Assoc w R,,\n\
                   rpoB,p.Val170Phe,x,rifampicin,,Assoc w R,,\n";
        let parsed = parse_rpob_catalogue(csv, &RPOB_H37RV);
        let site = |codon| parsed.sites.iter().find(|s| s.codon == codon).unwrap();
        assert_eq!(
            site(450).resistance_alts.keys().collect::<Vec<_>>(),
            ["Trp"]
        );
        assert!(site(170).resistance_alts.contains_key("Phe"));
        // No rule rows: the fallback grade.
        assert_eq!(parsed.indel_confidence, RRDR_RULE_FALLBACK);
        assert_eq!(site(440).rrdr_rule.as_deref(), Some(RRDR_RULE_FALLBACK));
    }
}
