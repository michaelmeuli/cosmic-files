//! *Mycobacterium tuberculosis* complex 23S sequencing (primers SP1 F / SP2 R mod, protocol
//! 32.43604): linezolid resistance.
//!
//! The read is aligned to the H37Rv rrl gene ([`REF_RRL_H37RV`]) and the bases at [`SITES`] are
//! read there. A read is resistant for a WHO-catalogue allele at "Assoc w R" or "Assoc w R -
//! Interim", or for a mutation (single or double) named in the protocol ([`SITES`],
//! [`PROTOCOL_PAIRS`]); [`rrl_mtb_findings`] lists them with their source. A mixed basecall
//! that includes such an allele counts too. The calls only ever mean resistant or undetermined:
//! a wild-type read gets no susceptible verdict. Other catalogued linezolid alleles (all
//! "Uncertain significance") are reported when the read carries one. Linezolid resistance
//! through rplC is a separate assay.

use super::pnca::MutationRow;
use super::tb_data::confidence_rank;
use super::{
    GappedAlignment, REF_AMPLICON_RRL_MTB, REF_MYCO_RRL, REF_NTMDB_RRL, REF_RRL_H37RV, RefEntry,
    RefPool, ResistanceEvidence, SeqIdHit, align_to_ref, base_at_ref_pos, iupac_bases, listed_alt,
    mixed_resistance_warning_in, mixed_with_susceptible, parse_fasta_seq, ref_pool,
    reverse_complement, sort_hits_by_identity, trim_alignment_ends,
};
use crate::fl_in;
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// The called positions as `(H37Rv position, E. coli position, protocol allele)`, 1-based. The
/// third value is the allele protocol 32.43604 names as resistance-conferring on its own
/// (U2504 is written T here).
const SITES: [(usize, usize, Option<u8>); 11] = [
    (2270, 2032, None),
    (2293, 2055, None),
    (2299, 2061, None),
    (2689, 2451, None),
    (2737, 2499, None),
    (2741, 2503, Some(b'G')),
    (2742, 2504, Some(b'G')),
    (2743, 2505, Some(b'A')),
    (2746, 2508, None),
    (2810, 2572, None),
    (2814, 2576, Some(b'T')),
];

/// The protocol's double mutations as pairs of `(H37Rv position, allele)`: G2032A + C2499A and
/// C2055A + A2572U. Its other pairs contain U2504G, which counts on its own.
const PROTOCOL_PAIRS: [[(usize, u8); 2]; 2] =
    [[(2270, b'A'), (2737, b'A')], [(2293, b'A'), (2810, b'T')]];

/// The catalogued insertion `n.2269_2270insT`: a `T` before this 0-based reference index.
const INSERTION_BEFORE: usize = 2269;

/// The catalogue name of the insertion at [`INSERTION_BEFORE`].
const INSERTION_NAME: &str = "n.2269_2270insT";

/// Minimum identity of the read to H37Rv rrl for calls to be made at all.
const MIN_H37RV_IDENTITY: f32 = 80.0;

/// The call at one *M. tuberculosis* rrl site.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RrlMtbSnpCall {
    /// 0-based position in H37Rv rrl.
    pub ref_pos: usize,
    /// Base observed in the query at this position (uppercase), or `None` if not covered or
    /// deleted.
    pub query_base: Option<u8>,
    /// H37Rv base at this position.
    pub wt_base: u8,
    /// The equivalent 1-based *E. coli* position; `0` for a site outside [`SITES`], whose
    /// *E. coli* position isn't listed.
    pub ecoli_pos: usize,
    /// Alleles the WHO catalogue associates with linezolid resistance.
    pub who_alts: Vec<u8>,
    /// Alleles the catalogue lists as "Uncertain significance".
    pub uncertain_alts: Vec<u8>,
    /// Allele the protocol names as resistance-conferring on its own.
    pub protocol_alt: Option<u8>,
    /// `true` when the read carries `n.2269_2270insT` (set on the 2270 call only).
    pub insertion_t: bool,
    /// The `who_alts` graded only "Assoc w R - Interim".
    #[serde(default)]
    pub who_interim_alts: Vec<u8>,
    /// The alignment spans this position but the read has a gap here (a deletion).
    #[serde(default)]
    pub deleted: bool,
    /// Not one of the protocol's [`SITES`]: a catalogued allele elsewhere that the read carries.
    #[serde(default)]
    pub outside_protocol: bool,
}

/// `"WHO interim"` or `"WHO"`.
fn who_label(interim: bool) -> &'static str {
    if interim { "WHO interim" } else { "WHO" }
}

/// `"mixed G/T; "` (in `lang`) when `base` is a mixed basecall, else empty.
fn mixed_note(base: u8, allele: u8, lang: Lang) -> String {
    if base == allele {
        return String::new();
    }
    let bases: Vec<String> = iupac_bases(base)
        .iter()
        .map(|&b| (b as char).to_string())
        .collect();
    format!(
        "{}; ",
        fl_in!(lang, "call-mixed-bases", bases = bases.join("/"))
    )
}

/// `"protocol 32.43604"` in `lang`.
fn protocol_label(lang: Lang) -> String {
    fl_in!(lang, "call-protocol", protocol = "32.43604")
}

impl RrlMtbSnpCall {
    /// `true` if `base` is one half of a [`PROTOCOL_PAIRS`] entry at this site.
    fn is_pair_half(&self, base: u8) -> bool {
        PROTOCOL_PAIRS
            .iter()
            .flatten()
            .any(|&(pos, alt)| pos == self.ref_pos + 1 && alt == base)
    }

    /// `true` when the read shows `allele` here, also through a mixed basecall.
    fn shows(&self, allele: u8) -> bool {
        self.query_base
            .is_some_and(|b| listed_alt(b, |x| x == allele).is_some())
    }

    /// The resistance allele the read shows here (WHO or protocol), also through a mixed
    /// basecall.
    pub fn resistance_alt(&self) -> Option<u8> {
        listed_alt(self.query_base?, |b| {
            self.who_alts.contains(&b) || self.protocol_alt == Some(b)
        })
    }

    /// The allele the read shows that matters at this site: resistance, then a pair half, then
    /// uncertain significance.
    fn listed_alt(&self) -> Option<u8> {
        let base = self.query_base?;
        self.resistance_alt()
            .or_else(|| listed_alt(base, |b| self.is_pair_half(b)))
            .or_else(|| listed_alt(base, |b| self.uncertain_alts.contains(&b)))
    }

    /// `true` when the read tells something at this site: an A/C/G/T base, or a mixed basecall
    /// that includes a resistance allele or a pair half. Uncovered, deleted, `N` and other
    /// ambiguous bases are not read.
    pub fn is_read(&self) -> bool {
        let Some(base) = self.query_base else {
            return false;
        };
        matches!(base, b'A' | b'C' | b'G' | b'T')
            || self.resistance_alt().is_some()
            || listed_alt(base, |b| self.is_pair_half(b)).is_some()
    }

    /// `true` when the read carries something other than wild type here that is no resistance
    /// call on its own: a pair half, an uncertain-significance or an unlisted base.
    fn is_other_variant(&self) -> bool {
        self.is_read() && self.resistance_alt().is_none() && self.query_base != Some(self.wt_base)
    }

    /// The sources of a resistance allele at this site, e.g. `["WHO interim", "protocol
    /// 32.43604"]`.
    fn sources(&self, alt: u8, lang: Lang) -> Vec<String> {
        let mut sources = Vec::new();
        if self.who_alts.contains(&alt) {
            sources.push(who_label(self.who_interim_alts.contains(&alt)).to_string());
        }
        if self.protocol_alt == Some(alt) {
            sources.push(protocol_label(lang));
        }
        sources
    }

    /// [`Self::call_tag`] for the reports: empty for a wild-type base, unless the call carries
    /// the insertion (`n.2269_2270insT`).
    pub fn report_tag(&self) -> String {
        let wild_type = self
            .query_base
            .is_some_and(|b| b.eq_ignore_ascii_case(&self.wt_base));
        if wild_type && !self.insertion_t {
            String::new()
        } else {
            self.call_tag_in(Lang::english())
        }
    }

    /// [`Self::report_tag`] in `lang`.
    pub fn report_tag_in(&self, lang: Lang) -> String {
        let wild_type = self
            .query_base
            .is_some_and(|b| b.eq_ignore_ascii_case(&self.wt_base));
        if wild_type && !self.insertion_t {
            String::new()
        } else {
            self.call_tag_in(lang)
        }
    }

    /// Human-readable tag in H37Rv numbering, e.g.
    /// `G2814T (WHO interim, protocol 32.43604; E.coli: G2576T)`,
    /// `G2814K (mixed G/T; WHO interim, protocol 32.43604; E.coli: G2576T)`,
    /// `G2814del (E.coli: G2576del)`, or `G2814?` if not covered. Sites outside the protocol
    /// have no *E. coli* name.
    pub fn call_tag(&self) -> String {
        self.call_tag_in(Lang::english())
    }

    /// [`Self::call_tag`] in `lang`.
    pub fn call_tag_in(&self, lang: Lang) -> String {
        let wt = self.wt_base as char;
        let pos = self.ref_pos + 1;
        let insertion = if self.insertion_t {
            format!("{INSERTION_NAME} ({}), ", who_label(*INSERTION_INTERIM))
        } else {
            String::new()
        };
        let ecoli = |allele: &str| {
            (!self.outside_protocol).then(|| format!("E.coli: {wt}{}{allele}", self.ecoli_pos))
        };
        let Some(base) = self.query_base else {
            if !self.deleted {
                return format!("{insertion}{wt}{pos}?");
            }
            return match ecoli("del") {
                Some(e) => format!("{insertion}{wt}{pos}del ({e})"),
                None => format!("{insertion}{wt}{pos}del"),
            };
        };
        let alt = self.listed_alt();
        let mixed = alt.map_or(String::new(), |a| mixed_note(base, a, lang));
        let mut notes: Vec<String> = Vec::new();
        if let Some(a) = self.resistance_alt() {
            notes.extend(self.sources(a, lang));
        }
        if alt.is_some_and(|a| self.is_pair_half(a)) {
            notes.push(fl_in!(lang, "call-double-half", protocol = "32.43604"));
        }
        if notes.is_empty() && alt.is_some_and(|a| self.uncertain_alts.contains(&a)) {
            notes.push(fl_in!(lang, "call-uncertain"));
        }
        let shown = alt.unwrap_or(base) as char;
        let mut detail = notes.join(", ");
        if let Some(e) = ecoli(&shown.to_string()) {
            if !detail.is_empty() {
                detail.push_str("; ");
            }
            detail.push_str(&e);
        }
        let base = base as char;
        if mixed.is_empty() && detail.is_empty() {
            format!("{insertion}{wt}{pos}{base}")
        } else {
            format!("{insertion}{wt}{pos}{base} ({mixed}{detail})")
        }
    }
}

/// All *M. tuberculosis* rrl susceptibility evidence for one sample, ready for UI display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RrlMtbSusceptibilityCalls {
    /// One call per entry of [`SITES`], then any catalogued allele elsewhere that the read
    /// carries; empty for other reads.
    pub snp_calls: Vec<RrlMtbSnpCall>,
    /// Verdict from [`is_susceptible_rrl_mtb`].
    pub is_susceptible: Option<bool>,
    /// Whether a top hit is of the *M. tuberculosis* complex, the only one the catalogue and
    /// protocol apply to. `false` when there are no calls.
    pub species_validated: bool,
}

impl RrlMtbSusceptibilityCalls {
    /// Warns when the resistant verdict rests only on mixed basecalls. A protocol double
    /// mutation is unambiguous only when both halves are single bases.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        let mut evidence = Vec::new();
        for call in &self.snp_calls {
            if call.insertion_t {
                evidence.push(ResistanceEvidence::Clear);
            }
            let (Some(base), Some(_)) = (call.query_base, call.resistance_alt()) else {
                continue;
            };
            let listed = |b| call.who_alts.contains(&b) || call.protocol_alt == Some(b);
            evidence.push(if mixed_with_susceptible(base, listed) {
                ResistanceEvidence::Mixed(call.call_tag_in(lang))
            } else {
                ResistanceEvidence::Clear
            });
        }
        for pair in PROTOCOL_PAIRS {
            let halves: Vec<(&RrlMtbSnpCall, u8)> = pair
                .iter()
                .filter_map(|&(pos, alt)| {
                    self.snp_calls
                        .iter()
                        .find(|c| !c.outside_protocol && c.ref_pos + 1 == pos && c.shows(alt))
                        .map(|c| (c, alt))
                })
                .collect();
            if halves.len() == pair.len() {
                evidence.push(
                    if halves.iter().all(|&(c, alt)| c.query_base == Some(alt)) {
                        ResistanceEvidence::Clear
                    } else {
                        let tags: Vec<String> =
                            halves.iter().map(|(c, _)| c.call_tag_in(lang)).collect();
                        ResistanceEvidence::Mixed(tags.join(" + "))
                    },
                );
            }
        }
        mixed_resistance_warning_in(evidence, lang)
    }
}

/// Every resistance-conferring mutation in `calls`, each with its source, e.g.
/// `"G2814T (WHO interim, protocol 32.43604)"` or, for a mixed basecall,
/// `"G2814K (mixed G/T; WHO interim, protocol 32.43604)"`. A single half of a protocol pair is
/// not one.
pub fn rrl_mtb_findings(calls: &[RrlMtbSnpCall]) -> Vec<String> {
    rrl_mtb_findings_in(calls, Lang::english())
}

/// [`rrl_mtb_findings`] in `lang`.
pub fn rrl_mtb_findings_in(calls: &[RrlMtbSnpCall], lang: Lang) -> Vec<String> {
    let mut findings = Vec::new();
    for call in calls {
        if call.insertion_t {
            findings.push(format!(
                "{INSERTION_NAME} ({})",
                who_label(*INSERTION_INTERIM)
            ));
        }
        let (Some(base), Some(alt)) = (call.query_base, call.resistance_alt()) else {
            continue;
        };
        findings.push(format!(
            "{}{}{} ({}{})",
            call.wt_base as char,
            call.ref_pos + 1,
            base as char,
            mixed_note(base, alt, lang),
            call.sources(alt, lang).join(", ")
        ));
    }
    for pair in PROTOCOL_PAIRS {
        let observed: Vec<String> = pair
            .iter()
            .filter_map(|&(pos, alt)| {
                let call = calls
                    .iter()
                    .find(|c| !c.outside_protocol && c.ref_pos + 1 == pos)?;
                let base = call.query_base?;
                call.shows(alt).then(|| {
                    let mixed = if base == alt {
                        String::new()
                    } else {
                        format!(
                            " ({})",
                            fl_in!(lang, "call-mixed-bases", bases = (base as char).to_string())
                        )
                    };
                    format!("{}{pos}{}{mixed}", call.wt_base as char, alt as char)
                })
            })
            .collect();
        if observed.len() == pair.len() {
            let note = fl_in!(lang, "call-double-mutation", protocol = "32.43604");
            findings.push(format!("{} ({note})", observed.join(" + ")));
        }
    }
    findings
}

/// Returns `Some(false)` if [`rrl_mtb_findings`] finds a mutation, or `None` otherwise: a
/// wild-type read gets no susceptible verdict.
pub fn is_susceptible_rrl_mtb(calls: &[RrlMtbSnpCall]) -> Option<bool> {
    (!rrl_mtb_findings(calls).is_empty()).then_some(false)
}

/// The resistance statement for the Mtb 23S preview. Never "susceptible": a wild-type read only
/// says that no resistance mutation was found. A protocol site that isn't read (uncovered,
/// deleted, `N` or another ambiguous base) is named.
pub fn rrl_mtb_statement(calls: &[RrlMtbSnpCall]) -> String {
    rrl_mtb_statement_in(calls, Lang::english())
}

/// [`rrl_mtb_statement`] in `lang`.
pub fn rrl_mtb_statement_in(calls: &[RrlMtbSnpCall], lang: Lang) -> String {
    if calls.is_empty() {
        return fl_in!(lang, "call-rrl-mtb-no-align");
    }
    let findings = rrl_mtb_findings_in(calls, lang);
    if !findings.is_empty() {
        return fl_in!(lang, "call-lzd-resistant", findings = findings.join("; "));
    }
    let unread: Vec<String> = calls
        .iter()
        .filter(|c| !c.outside_protocol && !c.is_read())
        .map(|c| (c.ref_pos + 1).to_string())
        .collect();
    if !unread.is_empty() {
        return fl_in!(lang, "call-not-read", sites = unread.join(", "));
    }
    let others: Vec<String> = calls
        .iter()
        .filter(|c| c.is_other_variant())
        .map(|c| c.call_tag_in(lang))
        .collect();
    if others.is_empty() {
        fl_in!(lang, "call-no-resistance-listed")
    } else {
        fl_in!(
            lang,
            "call-no-catalogued-resistance-listed",
            others = others.join(", ")
        )
    }
}

/// H37Rv rrl bytes (uppercase).
static RRL_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_RRL_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// The embedded WHO catalogue.
const MUTATIONS_CSV: &str = include_str!("../../tbprofiler/mutations.csv");

/// One uncalled [`RrlMtbSnpCall`] per entry of [`SITES`], then one per other catalogued
/// linezolid position, with its catalogue alleles.
static CATALOGUE: LazyLock<Vec<RrlMtbSnpCall>> =
    LazyLock::new(|| parse_catalogue(MUTATIONS_CSV, &RRL_H37RV));

/// Whether the catalogue grades [`INSERTION_NAME`] only "Assoc w R - Interim".
static INSERTION_INTERIM: LazyLock<bool> = LazyLock::new(|| {
    linezolid_rows(MUTATIONS_CSV)
        .filter(|(m, _)| m == INSERTION_NAME)
        .map(|(_, rank)| rank)
        .min()
        == Some(1)
});

/// The rrl linezolid rows of the catalogue at rank ≤ 2, as `(mutation, rank)`. Unreadable
/// rows are skipped with a warning.
fn linezolid_rows(csv: &str) -> impl Iterator<Item = (String, u8)> + '_ {
    csv::Reader::from_reader(csv.as_bytes())
        .into_deserialize::<MutationRow>()
        .filter_map(|row| match row {
            Ok(row) => Some(row),
            Err(e) => {
                log::warn!("WHO catalogue: skipping unreadable row: {e}");
                None
            }
        })
        .filter_map(|row| {
            let rank = confidence_rank(row.confidence.trim());
            (row.gene.trim() == "rrl" && row.drug.trim() == "linezolid" && rank <= 2)
                .then(|| (row.mutation.trim().to_string(), rank))
        })
}

/// Parses `n.<pos><wt>><alt>` into `(1-based position, wt, alt)`; `None` for other notations
/// (indels, multi-base changes).
fn parse_substitution(mutation: &str) -> Option<(usize, u8, u8)> {
    let rest = mutation.strip_prefix("n.")?;
    let (from, to) = rest.split_once('>')?;
    let (&wt, digits) = from.as_bytes().split_last()?;
    let pos = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let &[alt] = to.as_bytes() else {
        return None;
    };
    Some((pos, wt, alt))
}

/// One empty call (no read yet) per site to check: every site of [`SITES`], then every other
/// position with a catalogued linezolid substitution (`outside_protocol`). Each lists the
/// catalogue's alternative bases by confidence. Rows that aren't single substitutions are
/// ignored; ones with a base other than A/C/G/T, or that don't match H37Rv, are skipped with a
/// warning.
fn parse_catalogue(csv: &str, h37rv: &[u8]) -> Vec<RrlMtbSnpCall> {
    // `(position, alt)` → best (lowest) rank.
    let mut alts: BTreeMap<(usize, u8), u8> = BTreeMap::new();
    for (m, rank) in linezolid_rows(csv) {
        // Single substitutions only: `n.2814G>T`.
        let Some((pos, wt, alt)) = parse_substitution(&m) else {
            continue;
        };
        let is_base = |b: u8| matches!(b, b'A' | b'C' | b'G' | b'T');
        if !is_base(wt) || !is_base(alt) {
            log::warn!("WHO catalogue rrl: {m} is not an A/C/G/T substitution, skipped");
            continue;
        }
        let ref_base = pos.checked_sub(1).and_then(|p| h37rv.get(p)).copied();
        if ref_base != Some(wt) {
            log::warn!(
                "WHO catalogue rrl: {m} doesn't match H37Rv ({}), skipped",
                ref_base.map_or("outside the gene".to_string(), |b| (b as char).to_string())
            );
            continue;
        }
        let best = alts.entry((pos, alt)).or_insert(rank);
        *best = (*best).min(rank);
    }

    let site = |pos: usize, ecoli_pos: usize, protocol_alt: Option<u8>, outside: bool| {
        let mut who_alts = Vec::new();
        let mut who_interim_alts = Vec::new();
        let mut uncertain_alts = Vec::new();
        for (&(_, alt), &rank) in alts.range((pos, 0)..=(pos, u8::MAX)) {
            match rank {
                0 => who_alts.push(alt),
                1 => {
                    who_alts.push(alt);
                    who_interim_alts.push(alt);
                }
                _ => uncertain_alts.push(alt),
            }
        }
        RrlMtbSnpCall {
            ref_pos: pos - 1,
            query_base: None,
            wt_base: h37rv[pos - 1],
            ecoli_pos,
            who_alts,
            uncertain_alts,
            protocol_alt,
            insertion_t: false,
            who_interim_alts,
            deleted: false,
            outside_protocol: outside,
        }
    };
    let mut calls: Vec<RrlMtbSnpCall> = SITES
        .iter()
        .filter(|&&(pos, _, _)| pos >= 1 && pos <= h37rv.len())
        .map(|&(pos, ecoli_pos, protocol_alt)| site(pos, ecoli_pos, protocol_alt, false))
        .collect();
    let mut others: Vec<usize> = alts
        .keys()
        .map(|&(pos, _)| pos)
        .filter(|pos| !SITES.iter().any(|&(s, _, _)| s == *pos))
        .collect();
    others.dedup();
    calls.extend(others.into_iter().map(|pos| site(pos, 0, None, true)));
    calls
}

/// `true` if the alignment has a single inserted `T` equivalent to `n.2269_2270insT`. Inside a
/// run of `T`s the aligner may place the insertion anywhere in the run, all the same variant.
fn has_insertion_t(ga: &GappedAlignment, reference: &[u8]) -> bool {
    let mut first = INSERTION_BEFORE;
    while first > 0 && reference[first - 1] == b'T' {
        first -= 1;
    }
    let mut last = INSERTION_BEFORE;
    while reference.get(last) == Some(&b'T') {
        last += 1;
    }

    // Inserted bases, grouped by the reference index they precede.
    let mut inserted: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut ref_pos = ga.ref_start;
    for (&q, &r) in ga.gapped_query.iter().zip(&ga.gapped_ref) {
        if r == b'-' {
            inserted
                .entry(ref_pos)
                .or_default()
                .push(q.to_ascii_uppercase());
        } else {
            ref_pos += 1;
        }
    }
    inserted.range(first..=last).any(|(_, bases)| bases == b"T")
}

/// Align `query` (either strand) to H37Rv rrl and call every site of [`SITES`], plus every
/// other catalogued position where the read carries a listed allele. Returns no calls when the
/// read doesn't align to rrl at [`MIN_H37RV_IDENTITY`].
pub fn call_rrl_mtb(query: &[u8]) -> Vec<RrlMtbSnpCall> {
    let reference = &*RRL_H37RV;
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
    let insertion = has_insertion_t(&ga, reference);
    let ref_end = ga.ref_start + ga.gapped_ref.iter().filter(|&&b| b != b'-').count();
    CATALOGUE
        .iter()
        .map(|site| {
            let query_base =
                base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, site.ref_pos)
                    .map(|b| b.to_ascii_uppercase());
            RrlMtbSnpCall {
                query_base,
                deleted: query_base.is_none() && (ga.ref_start..ref_end).contains(&site.ref_pos),
                insertion_t: insertion
                    && !site.outside_protocol
                    && site.ref_pos == INSERTION_BEFORE,
                ..site.clone()
            }
        })
        .filter(|c| !c.outside_protocol || c.listed_alt().is_some())
        .collect()
}

/// NCBI 23S references plus the GTDB SP1 F / SP2 R mod amplicons.
static RRL_MTB_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(
        &[REF_MYCO_RRL],
        &[REF_NTMDB_RRL],
        &[REF_AMPLICON_RRL_MTB],
        |_| true,
    )
});

/// Align an SP1 F / SP2 R mod read against the 23S references and return all hits sorted by
/// identity, with the resistance calls ([`call_rrl_mtb`]) on the top hit.
pub fn identify_sequence_rrl_mtb(query: &[u8]) -> Vec<SeqIdHit> {
    let rc = reverse_complement(query);
    let mut hits: Vec<SeqIdHit> = RRL_MTB_REFS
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
    if let Some(top) = hits.first_mut() {
        top.rrl_mtb_snp_calls = call_rrl_mtb(query);
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch::susceptibility_from_hits;

    /// The 728 bp SP1 F / SP2 R mod product of H37Rv (positions 2199–2926).
    const START: usize = 2198;

    fn amplicon() -> Vec<u8> {
        RRL_H37RV[START..2926].to_vec()
    }

    /// The amplicon with `(H37Rv position, base)` substitutions.
    fn mutated(changes: &[(usize, u8)]) -> Vec<u8> {
        let mut read = amplicon();
        for &(pos, base) in changes {
            read[pos - 1 - START] = base;
        }
        read
    }

    /// Catching wrong reference coordinates.
    #[test]
    fn h37rv_wild_types_and_catalogue_alleles() {
        assert_eq!(RRL_H37RV.len(), 3138);
        let protocol: Vec<&RrlMtbSnpCall> =
            CATALOGUE.iter().filter(|c| !c.outside_protocol).collect();
        let wt: Vec<u8> = protocol.iter().map(|c| c.wt_base).collect();
        assert_eq!(wt, b"GCGACATGGAG");
        let who: Vec<(usize, &[u8])> = protocol
            .iter()
            .filter(|c| !c.who_alts.is_empty())
            .map(|c| (c.ref_pos + 1, c.who_alts.as_slice()))
            .collect();
        assert_eq!(
            who,
            [
                (2270, b"CT".as_slice()),
                (2299, b"T"),
                (2689, b"T"),
                (2746, b"A"),
                (2814, b"T"),
            ]
        );
    }

    #[test]
    fn wild_type_read_has_no_verdict_on_both_strands() {
        for read in [amplicon(), reverse_complement(&amplicon())] {
            let (verdict, calls) = susceptibility_from_hits(&identify_sequence_rrl_mtb(&read));
            assert_eq!(verdict, None);
            assert_eq!(calls.rrl_mtb.snp_calls.len(), SITES.len());
            assert!(
                calls
                    .rrl_mtb
                    .snp_calls
                    .iter()
                    .all(|c| c.query_base == Some(c.wt_base) && !c.insertion_t)
            );
            // No macrolide call for an Mtb read.
            assert!(calls.rrl.position_2058_2059.is_none() && calls.rrl.snp_calls.is_empty());
            assert!(calls.rrl_mtb.species_validated);
        }
    }

    #[test]
    fn who_and_protocol_mutations_are_resistant() {
        for change in [
            (2270, b'C'),
            (2270, b'T'),
            (2299, b'T'),
            (2689, b'T'),
            (2741, b'G'),
            (2742, b'G'),
            (2743, b'A'),
            (2746, b'A'),
            (2814, b'T'),
        ] {
            let calls = call_rrl_mtb(&mutated(&[change]));
            assert_eq!(is_susceptible_rrl_mtb(&calls), Some(false), "{change:?}");
        }
        let (verdict, calls) =
            susceptibility_from_hits(&identify_sequence_rrl_mtb(&mutated(&[(2814, b'T')])));
        assert_eq!(verdict, Some(false));
        assert_eq!(
            rrl_mtb_findings(&calls.rrl_mtb.snp_calls),
            ["G2814T (WHO interim, protocol 32.43604)"]
        );
    }

    #[test]
    fn protocol_pairs_need_both_halves() {
        for pair in PROTOCOL_PAIRS {
            let both = call_rrl_mtb(&mutated(&pair));
            assert_eq!(is_susceptible_rrl_mtb(&both), Some(false), "{pair:?}");
            for half in pair {
                let calls = call_rrl_mtb(&mutated(&[half]));
                assert_eq!(is_susceptible_rrl_mtb(&calls), None, "{half:?}");
                assert!(
                    calls
                        .iter()
                        .any(|c| c.call_tag().contains("part of a double mutation")),
                    "{half:?}"
                );
            }
        }
    }

    #[test]
    fn catalogued_insertion_is_resistant() {
        let mut read = amplicon();
        read.insert(INSERTION_BEFORE - START, b'T');
        for read in [read.clone(), reverse_complement(&read)] {
            assert_eq!(
                rrl_mtb_findings(&call_rrl_mtb(&read)),
                ["n.2269_2270insT (WHO interim)"]
            );
        }
    }

    #[test]
    fn report_keeps_the_insertion_and_drops_wild_type() {
        let tags = |read: &[u8]| -> Vec<String> {
            call_rrl_mtb(read)
                .iter()
                .map(RrlMtbSnpCall::report_tag)
                .filter(|t| !t.is_empty())
                .collect()
        };
        assert!(tags(&amplicon()).is_empty());
        let mut read = amplicon();
        read.insert(INSERTION_BEFORE - START, b'T');
        let kept = tags(&read);
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert!(kept[0].starts_with("n.2269_2270insT"), "{kept:?}");
    }

    #[test]
    fn uncovered_sites_are_reported_and_calls_survive_serialisation() {
        // Ends at position 2760, before 2810 / 2814.
        let calls = call_rrl_mtb(&RRL_H37RV[START..2760]);
        assert_eq!(calls[9].call_tag(), "A2810?");
        assert_eq!(calls[10].call_tag(), "G2814?");
        let json = serde_json::to_string(&calls).unwrap();
        let back: Vec<RrlMtbSnpCall> = serde_json::from_str(&json).unwrap();
        assert_eq!(back[0].call_tag(), calls[0].call_tag());
    }

    #[test]
    fn wild_type_statement() {
        assert_eq!(
            rrl_mtb_statement(&call_rrl_mtb(&amplicon())),
            "No resistance mutation found at the listed positions. No susceptibility verdict."
        );
        assert_eq!(
            rrl_mtb_statement(&[]),
            "Read does not align to M. tuberculosis rrl; resistance not assessed."
        );
    }

    #[test]
    fn n_at_a_site_is_not_read() {
        let calls = call_rrl_mtb(&mutated(&[(2814, b'N')]));
        assert_eq!(is_susceptible_rrl_mtb(&calls), None);
        assert_eq!(
            rrl_mtb_statement(&calls),
            "2814 not read (not covered, deleted or unclear base); resistance not assessed."
        );
        // Uncovered sites are named too.
        let short = call_rrl_mtb(&RRL_H37RV[START..2760]);
        assert!(rrl_mtb_statement(&short).starts_with("2810, 2814 not read"));
    }

    #[test]
    fn mixed_basecall_with_a_resistance_allele_is_resistant() {
        let read = mutated(&[(2814, b'K')]);
        for read in [read.clone(), reverse_complement(&read)] {
            let calls = call_rrl_mtb(&read);
            assert_eq!(is_susceptible_rrl_mtb(&calls), Some(false));
            assert_eq!(
                rrl_mtb_findings(&calls),
                ["G2814K (mixed G/T; WHO interim, protocol 32.43604)"]
            );
            assert_eq!(
                calls[10].call_tag(),
                "G2814K (mixed G/T; WHO interim, protocol 32.43604; E.coli: G2576T)"
            );
        }
        let warning = |changes: &[(usize, u8)]| {
            RrlMtbSusceptibilityCalls {
                snp_calls: call_rrl_mtb(&mutated(changes)),
                ..Default::default()
            }
            .warning()
        };
        assert!(warning(&[(2814, b'K')]).is_some());
        assert_eq!(warning(&[(2814, b'T')]), None);
        // A double mutation warns when a half is mixed, not when both are single bases.
        assert!(warning(&[(2270, b'R'), (2737, b'A')]).is_some());
        assert_eq!(warning(&[(2270, b'A'), (2737, b'A')]), None);
        // Lowercase bases are read the same.
        let lower = mutated(&[(2814, b'T')]).to_ascii_lowercase();
        assert_eq!(is_susceptible_rrl_mtb(&call_rrl_mtb(&lower)), Some(false));
    }

    #[test]
    fn pair_with_a_mixed_half_is_resistant() {
        let read = mutated(&[(2270, b'R'), (2737, b'A')]);
        for read in [read.clone(), reverse_complement(&read)] {
            assert_eq!(
                rrl_mtb_findings(&call_rrl_mtb(&read)),
                ["G2270A (mixed R) + C2737A (protocol 32.43604, double mutation)"]
            );
        }
        // One half alone: no verdict, but named as another variant.
        let calls = call_rrl_mtb(&mutated(&[(2270, b'A')]));
        assert_eq!(is_susceptible_rrl_mtb(&calls), None);
        assert_eq!(
            rrl_mtb_statement(&calls),
            "No catalogued resistance mutation at the listed positions; other variants: G2270A \
             (part of a double mutation in protocol 32.43604; E.coli: G2032A). No susceptibility \
             verdict."
        );
    }

    #[test]
    fn deletion_is_tagged_and_not_read() {
        let mut read = amplicon();
        read.remove(2814 - 1 - START);
        let calls = call_rrl_mtb(&read);
        assert!(calls[10].deleted, "{:?}", calls[10]);
        assert_eq!(calls[10].call_tag(), "G2814del (E.coli: G2576del)");
        assert!(rrl_mtb_statement(&calls).starts_with("2814 not read"));
        let short = call_rrl_mtb(&RRL_H37RV[START..2760]);
        assert!(!short[10].deleted);
        assert_eq!(short[10].call_tag(), "G2814?");
    }

    #[test]
    fn other_catalogued_and_unlisted_variants_are_reported() {
        let extra = CATALOGUE
            .iter()
            .find(|c| c.outside_protocol && c.ref_pos > START + 20 && c.ref_pos < 2900)
            .expect("an uncertain-significance allele inside the amplicon");
        let alt = extra.uncertain_alts[0];
        let calls = call_rrl_mtb(&mutated(&[(extra.ref_pos + 1, alt)]));
        assert_eq!(calls.len(), SITES.len() + 1);
        let tag = calls[SITES.len()].call_tag();
        assert_eq!(
            tag,
            format!(
                "{}{}{} (uncertain significance)",
                extra.wt_base as char,
                extra.ref_pos + 1,
                alt as char
            )
        );
        assert_eq!(is_susceptible_rrl_mtb(&calls), None);
        assert!(rrl_mtb_statement(&calls).contains(&format!("other variants: {tag}")));

        let calls = call_rrl_mtb(&mutated(&[(2814, b'A')]));
        assert!(
            rrl_mtb_statement(&calls).contains("other variants: G2814A (E.coli: G2576A)"),
            "{}",
            rrl_mtb_statement(&calls)
        );
    }

    #[test]
    fn catalogue_rows_that_do_not_fit_h37rv_are_skipped() {
        let csv = "Gene,Mutation,type,drug,original_mutation,confidence,source,comment\n\
                   rrl,n.2814A>T,who_confidence,linezolid,,Assoc w R,,\n\
                   rrl,n.2299G>N,who_confidence,linezolid,,Assoc w R,,\n\
                   rrl,n.2746G>A,who_confidence,linezolid,,Assoc w R,,\n\
                   rrl,n.2689A>T,who_confidence,linezolid,,Assoc w R - Interim,,\n";
        let cat = parse_catalogue(csv, &RRL_H37RV);
        assert!(cat[10].who_alts.is_empty(), "wrong wild type");
        assert!(cat[2].who_alts.is_empty(), "not a base");
        assert_eq!(cat[8].who_alts, b"A");
        assert!(cat[8].who_interim_alts.is_empty());
        assert_eq!(cat[3].who_interim_alts, b"T");
        assert_eq!(parse_substitution("n.2814G>T"), Some((2814, b'G', b'T')));
        assert_eq!(parse_substitution("n.2269_2270insT"), None);
        assert!(*INSERTION_INTERIM);
    }
}
