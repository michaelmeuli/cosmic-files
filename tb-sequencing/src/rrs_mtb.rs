//! *Mycobacterium tuberculosis* complex rrs sequencing (primers #289 / #261, protocol 32.43613):
//! amikacin, kanamycin and capreomycin resistance.
//!
//! The read is aligned to the H37Rv rrs gene ([`REF_RRS_H37RV`]) and the bases at the protocol's
//! positions ([`SITES`]) are read there. Resistance alleles are the WHO catalogue rows at
//! "Assoc w R" or "Assoc w R - Interim". The calls only ever mean resistant or undetermined: a
//! wild-type read gets no susceptible verdict. Other catalogued rrs alleles (mostly "Uncertain
//! significance") are reported when the read carries one. The streptomycin positions of rrs lie
//! outside the amplicon.

use super::pnca::MutationRow;
use super::tb_data::confidence_rank;
use super::{
    REF_AMPLICON_RRS_MTB, REF_MYCO_RRS, REF_NTMDB_RRS, REF_RRS_H37RV, RefEntry, RefPool,
    ResistanceEvidence, SeqIdHit, align_to_ref, base_at_ref_pos, canonical_binomial, iupac_bases,
    listed_alt, mixed_resistance_warning_in, mixed_with_susceptible, parse_fasta_seq, ref_pool,
    reverse_complement, sort_hits_by_identity, trim_alignment_ends,
};
use crate::fl_in;
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// The positions of protocol 32.43613 as `(H37Rv position, E. coli position)`, both 1-based.
const SITES: [(usize, usize); 5] = [
    (1401, 1408),
    (1402, 1409),
    (1403, 1410),
    (1483, 1490),
    (1484, 1491),
];

/// Minimum identity of the read to H37Rv rrs for calls to be made at all.
const MIN_H37RV_IDENTITY: f32 = 80.0;

/// Species epithets of the *M. tuberculosis* complex as the references write them.
const MTBC_EPITHETS: &[&str] = &[
    "tuberculosis",
    "africanum",
    "bovis",
    "canetti",
    "canettii",
    "caprae",
    "microti",
    "mungi",
    "orygis",
    "pinnipedii",
    "suricattae",
];

/// The call at one *M. tuberculosis* rrs site, with what the catalogue says about it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RrsMtbSnpCall {
    /// 0-based position in H37Rv rrs.
    pub ref_pos: usize,
    /// Base observed in the query at this position (uppercase), or `None` if not covered or
    /// deleted.
    pub query_base: Option<u8>,
    /// H37Rv base at this position.
    pub wt_base: u8,
    /// The equivalent 1-based *E. coli* position; `0` for a site outside [`SITES`], whose
    /// *E. coli* position isn't listed.
    pub ecoli_pos: usize,
    /// Maps each resistance-conferring alt base to its drugs.
    #[serde(with = "super::serde_helpers::u8_btree_map")]
    pub resistance_bases: BTreeMap<u8, Vec<String>>,
    /// Alleles the catalogue lists as "Uncertain significance" (and for no drug as resistance).
    pub uncertain_alts: Vec<u8>,
    /// The drugs of `resistance_bases` graded only "Assoc w R - Interim" for that alt.
    #[serde(default, with = "super::serde_helpers::u8_btree_map")]
    pub interim_drugs: BTreeMap<u8, Vec<String>>,
    /// The alignment spans this position but the read has a gap here (a deletion).
    #[serde(default)]
    pub deleted: bool,
    /// Not one of the protocol's [`SITES`]: a catalogued allele elsewhere that the read carries.
    #[serde(default)]
    pub outside_protocol: bool,
}

impl RrsMtbSnpCall {
    /// The resistance alt the read shows here, including through a mixed basecall.
    pub fn resistance_alt(&self) -> Option<u8> {
        listed_alt(self.query_base?, |b| self.resistance_bases.contains_key(&b))
    }

    /// The uncertain-significance alt the read shows here, including through a mixed basecall.
    pub fn uncertain_alt(&self) -> Option<u8> {
        listed_alt(self.query_base?, |b| self.uncertain_alts.contains(&b))
    }

    /// `true` when the read tells something at this site: an A/C/G/T base, or a mixed basecall
    /// that includes a resistance alt. Uncovered, deleted, `N` and other ambiguous bases are
    /// not read.
    pub fn is_read(&self) -> bool {
        self.query_base
            .is_some_and(|b| matches!(b, b'A' | b'C' | b'G' | b'T'))
            || self.resistance_alt().is_some()
    }

    /// `true` when the read carries something other than wild type here that isn't a
    /// resistance allele: an uncertain-significance or unlisted base.
    fn is_other_variant(&self) -> bool {
        self.is_read() && self.resistance_alt().is_none() && self.query_base != Some(self.wt_base)
    }

    /// [`Self::call_tag`] for the reports: empty for a wild-type base.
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

    /// Human-readable tag in H37Rv numbering, e.g.
    /// `A1401G (amikacin, capreomycin, kanamycin, E.coli: A1408G)`,
    /// `A1401R (mixed A/G; amikacin, …, E.coli: A1408G)`,
    /// `C1402T (amikacin (interim), capreomycin, kanamycin (interim), E.coli: C1409T)`,
    /// `A1401del (E.coli: A1408del)`, or `A1401?` if not covered. Sites outside the protocol
    /// have no *E. coli* name.
    pub fn call_tag(&self) -> String {
        self.call_tag_in(Lang::english())
    }

    /// [`Self::call_tag`] in `lang`.
    pub fn call_tag_in(&self, lang: Lang) -> String {
        let wt = self.wt_base as char;
        let pos = self.ref_pos + 1;
        let ecoli = |allele: &str| {
            (!self.outside_protocol).then(|| format!("E.coli: {wt}{}{allele}", self.ecoli_pos))
        };
        let Some(base) = self.query_base else {
            if !self.deleted {
                return format!("{wt}{pos}?");
            }
            return match ecoli("del") {
                Some(e) => format!("{wt}{pos}del ({e})"),
                None => format!("{wt}{pos}del"),
            };
        };
        let mut notes: Vec<String> = Vec::new();
        let alt = self.resistance_alt().or_else(|| self.uncertain_alt());
        if alt.is_some_and(|a| a != base) {
            let bases: Vec<String> = iupac_bases(base)
                .iter()
                .map(|&b| (b as char).to_string())
                .collect();
            notes.push(fl_in!(lang, "call-mixed-bases", bases = bases.join("/")));
        }
        let mut detail = Vec::new();
        if let Some(alt) = self.resistance_alt() {
            let interim = self.interim_drugs.get(&alt);
            detail.extend(self.resistance_bases[&alt].iter().map(|d| {
                if interim.is_some_and(|i| i.contains(d)) {
                    fl_in!(lang, "call-interim", drug = d.as_str())
                } else {
                    d.clone()
                }
            }));
        } else if self.uncertain_alt().is_some() {
            detail.push(fl_in!(lang, "call-uncertain"));
        }
        let shown = (alt.unwrap_or(base)) as char;
        detail.extend(ecoli(&shown.to_string()));
        let mut parts = notes.join("; ");
        if !detail.is_empty() {
            if !parts.is_empty() {
                parts.push_str("; ");
            }
            parts.push_str(&detail.join(", "));
        }
        let base = base as char;
        if parts.is_empty() {
            format!("{wt}{pos}{base}")
        } else {
            format!("{wt}{pos}{base} ({parts})")
        }
    }
}

/// The resistance statement for the Mtb rrs preview. Never "susceptible": a wild-type read only
/// says that no resistance mutation was found. The sites named are the protocol sites that
/// carry a catalogued resistance allele.
pub fn rrs_mtb_statement(calls: &[RrsMtbSnpCall]) -> String {
    rrs_mtb_statement_in(calls, Lang::english())
}

/// [`rrs_mtb_statement`] in `lang`.
pub fn rrs_mtb_statement_in(calls: &[RrsMtbSnpCall], lang: Lang) -> String {
    if calls.is_empty() {
        return fl_in!(lang, "call-rrs-mtb-no-align");
    }
    // drug → graded "interim" by every resistance call that gives it.
    let mut drugs: BTreeMap<&str, bool> = BTreeMap::new();
    for c in calls {
        let Some(alt) = c.resistance_alt() else {
            continue;
        };
        let interim = c.interim_drugs.get(&alt);
        for d in &c.resistance_bases[&alt] {
            let is_interim = interim.is_some_and(|i| i.contains(d));
            drugs
                .entry(d.as_str())
                .and_modify(|all| *all &= is_interim)
                .or_insert(is_interim);
        }
    }
    if !drugs.is_empty() {
        let names: Vec<String> = drugs
            .iter()
            .map(|(d, interim)| {
                if *interim {
                    fl_in!(lang, "call-interim", drug = d.to_string())
                } else {
                    (*d).to_string()
                }
            })
            .collect();
        return fl_in!(lang, "call-predicted-resistance", drugs = names.join("/"));
    }
    let resistance_sites: Vec<&RrsMtbSnpCall> = calls
        .iter()
        .filter(|c| !c.outside_protocol && !c.resistance_bases.is_empty())
        .collect();
    let list = |sites: &[&RrsMtbSnpCall]| {
        sites
            .iter()
            .map(|c| (c.ref_pos + 1).to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let unread: Vec<&RrsMtbSnpCall> = resistance_sites
        .iter()
        .copied()
        .filter(|c| !c.is_read())
        .collect();
    if !unread.is_empty() {
        return fl_in!(lang, "call-not-read", sites = list(&unread));
    }
    let others: Vec<String> = calls
        .iter()
        .filter(|c| c.is_other_variant())
        .map(|c| c.call_tag_in(lang))
        .collect();
    let sites = list(&resistance_sites);
    if others.is_empty() {
        fl_in!(lang, "call-no-resistance-at", sites = sites)
    } else {
        fl_in!(
            lang,
            "call-no-catalogued-resistance-at",
            sites = sites,
            others = others.join(", ")
        )
    }
}

/// H37Rv rrs bytes (uppercase).
static RRS_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_fasta_seq(REF_RRS_H37RV)
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect()
});

/// All *M. tuberculosis* rrs susceptibility evidence for one sample, ready for UI display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RrsMtbSusceptibilityCalls {
    /// One call per entry of [`SITES`], then any catalogued allele elsewhere that the read
    /// carries; empty for other reads.
    pub snp_calls: Vec<RrsMtbSnpCall>,
    /// Verdict from [`is_susceptible_rrs_mtb`].
    pub is_susceptible: Option<bool>,
    /// Whether a top hit is of the *M. tuberculosis* complex, the only one the WHO catalogue
    /// applies to. `false` when there are no calls.
    pub species_validated: bool,
}

impl RrsMtbSusceptibilityCalls {
    /// Warns when the resistant verdict rests only on mixed basecalls.
    pub fn warning(&self) -> Option<String> {
        self.warning_in(Lang::english())
    }

    /// [`Self::warning`] in `lang`.
    pub fn warning_in(&self, lang: Lang) -> Option<String> {
        mixed_resistance_warning_in(
            self.snp_calls.iter().filter_map(|c| {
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
}

/// Returns `Some(false)` if any observed base is a resistance-conferring alt (or a mixed
/// basecall including one), or `None` otherwise: a wild-type read gets no susceptible verdict.
pub fn is_susceptible_rrs_mtb(snp_calls: &[RrsMtbSnpCall]) -> Option<bool> {
    snp_calls
        .iter()
        .any(|c| c.resistance_alt().is_some())
        .then_some(false)
}

/// One uncalled [`RrsMtbSnpCall`] per entry of [`SITES`], then one per other catalogued rrs
/// position, with its alleles.
static CATALOGUE: LazyLock<Vec<RrsMtbSnpCall>> =
    LazyLock::new(|| parse_catalogue(include_str!("../../tbprofiler/mutations.csv"), &RRS_H37RV));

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
/// position with a catalogued rrs substitution (`outside_protocol`). Each lists the resistance
/// bases with their drugs (and which are interim) and the uncertain ones. Rows that aren't
/// single substitutions are ignored; ones with a base other than A/C/G/T, or that don't match
/// H37Rv, are skipped with a warning.
fn parse_catalogue(csv: &str, h37rv: &[u8]) -> Vec<RrsMtbSnpCall> {
    // `(position, alt)` → (drugs at resistance confidence, the interim ones); empty: only
    // uncertain.
    let mut alts: BTreeMap<(usize, u8), (Vec<String>, Vec<String>)> = BTreeMap::new();
    let mut rdr = csv::Reader::from_reader(csv.as_bytes());
    for row in rdr.deserialize::<MutationRow>() {
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                log::warn!("WHO catalogue: skipping unreadable row: {e}");
                continue;
            }
        };
        let rank = confidence_rank(row.confidence.trim());
        if row.gene.trim() != "rrs" || rank > 2 {
            continue;
        }
        let m = row.mutation.trim();
        // Single substitutions only: `n.1401A>G`.
        let Some((pos, wt, alt)) = parse_substitution(m) else {
            continue;
        };
        let is_base = |b: u8| matches!(b, b'A' | b'C' | b'G' | b'T');
        if !is_base(wt) || !is_base(alt) {
            log::warn!("WHO catalogue rrs: {m} is not an A/C/G/T substitution, skipped");
            continue;
        }
        let ref_base = pos.checked_sub(1).and_then(|p| h37rv.get(p)).copied();
        if ref_base != Some(wt) {
            log::warn!(
                "WHO catalogue rrs: {m} doesn't match H37Rv ({}), skipped",
                ref_base.map_or("outside the gene".to_string(), |b| (b as char).to_string())
            );
            continue;
        }
        let (drugs, interim) = alts.entry((pos, alt)).or_default();
        let drug = row.drug.trim().to_string();
        if rank < 2 && !drugs.contains(&drug) {
            if rank == 1 {
                interim.push(drug.clone());
            }
            drugs.push(drug);
        }
    }

    let site = |pos: usize, ecoli_pos: usize, outside_protocol: bool| {
        let mut resistance_bases = BTreeMap::new();
        let mut interim_drugs = BTreeMap::new();
        let mut uncertain_alts = Vec::new();
        for (&(_, alt), (drugs, interim)) in alts.range((pos, 0)..=(pos, u8::MAX)) {
            if drugs.is_empty() {
                uncertain_alts.push(alt);
            } else {
                resistance_bases.insert(alt, drugs.clone());
                if !interim.is_empty() {
                    interim_drugs.insert(alt, interim.clone());
                }
            }
        }
        RrsMtbSnpCall {
            ref_pos: pos - 1,
            query_base: None,
            wt_base: h37rv[pos - 1],
            ecoli_pos,
            resistance_bases,
            uncertain_alts,
            interim_drugs,
            deleted: false,
            outside_protocol,
        }
    };
    let mut calls: Vec<RrsMtbSnpCall> = SITES
        .iter()
        .filter(|&&(pos, _)| pos >= 1 && pos <= h37rv.len())
        .map(|&(pos, ecoli_pos)| site(pos, ecoli_pos, false))
        .collect();
    let mut others: Vec<usize> = alts
        .keys()
        .map(|&(pos, _)| pos)
        .filter(|pos| !SITES.iter().any(|&(s, _)| s == *pos))
        .collect();
    others.dedup();
    calls.extend(others.into_iter().map(|pos| site(pos, 0, true)));
    calls
}

/// `true` if a hit description names a member of the *M. tuberculosis* complex.
pub(crate) fn is_mtbc(description: &str) -> bool {
    canonical_binomial(description).is_some_and(|name| {
        name.strip_prefix("Mycobacterium ")
            .is_some_and(|epithet| MTBC_EPITHETS.contains(&epithet))
    })
}

/// Align `query` (either strand) to H37Rv rrs and call every site of [`SITES`], plus every
/// other catalogued position where the read carries a listed allele. Returns no calls when the
/// read doesn't align to rrs at [`MIN_H37RV_IDENTITY`].
pub fn call_rrs_mtb(query: &[u8]) -> Vec<RrsMtbSnpCall> {
    let reference = &*RRS_H37RV;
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
    let ref_end = ga.ref_start + ga.gapped_ref.iter().filter(|&&b| b != b'-').count();
    CATALOGUE
        .iter()
        .map(|site| {
            let query_base =
                base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, site.ref_pos)
                    .map(|b| b.to_ascii_uppercase());
            RrsMtbSnpCall {
                query_base,
                deleted: query_base.is_none() && (ga.ref_start..ref_end).contains(&site.ref_pos),
                ..site.clone()
            }
        })
        .filter(|c| {
            !c.outside_protocol || c.resistance_alt().is_some() || c.uncertain_alt().is_some()
        })
        .collect()
}

/// NCBI 16S references plus the GTDB #289/#261 amplicons.
static RRS_MTB_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(
        &[REF_MYCO_RRS],
        &[REF_NTMDB_RRS],
        &[REF_AMPLICON_RRS_MTB],
        |_| true,
    )
});

/// Align an rrs #289/#261 read against the 16S references and return all hits sorted by
/// identity, with the resistance calls ([`call_rrs_mtb`]) on the top hit.
pub fn identify_sequence_rrs_mtb(query: &[u8]) -> Vec<SeqIdHit> {
    let rc = reverse_complement(query);
    let mut hits: Vec<SeqIdHit> = RRS_MTB_REFS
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
        top.rrs_mtb_snp_calls = call_rrs_mtb(query);
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch::susceptibility_from_hits;

    /// The 212 bp #289/#261 product of H37Rv (positions 1324–1535).
    fn amplicon() -> Vec<u8> {
        RRS_H37RV[1323..1535].to_vec()
    }

    /// Catching wrong reference coordinates: every catalogued wild type must match H37Rv.
    #[test]
    fn h37rv_wild_type_matches_the_catalogue() {
        assert_eq!(RRS_H37RV.len(), 1537);
        let protocol: Vec<&RrsMtbSnpCall> =
            CATALOGUE.iter().filter(|c| !c.outside_protocol).collect();
        let wt: Vec<u8> = protocol.iter().map(|c| c.wt_base).collect();
        assert_eq!(wt, b"ACGCG");
        let resistance: Vec<(usize, Vec<u8>)> = protocol
            .iter()
            .map(|c| (c.ref_pos + 1, c.resistance_bases.keys().copied().collect()))
            .collect();
        assert_eq!(
            resistance,
            [
                (1401, b"G".to_vec()),
                (1402, b"T".to_vec()),
                (1403, vec![]),
                (1483, vec![]),
                (1484, b"T".to_vec()),
            ]
        );
    }

    #[test]
    fn wild_type_read_has_no_verdict_on_both_strands() {
        for read in [amplicon(), reverse_complement(&amplicon())] {
            let hits = identify_sequence_rrs_mtb(&read);
            let (verdict, calls) = susceptibility_from_hits(&hits);
            assert_eq!(verdict, None);
            assert_eq!(calls.rrs_mtb.snp_calls.len(), 5);
            assert!(calls.rrs3end.snp_calls.is_empty());
            assert!(
                calls
                    .rrs_mtb
                    .snp_calls
                    .iter()
                    .all(|c| c.query_base == Some(c.wt_base))
            );
            assert!(calls.rrs_mtb.species_validated);
        }
    }

    #[test]
    fn a1401g_read_is_resistant() {
        let mut read = amplicon();
        read[1400 - 1323] = b'G';
        let (verdict, calls) = susceptibility_from_hits(&identify_sequence_rrs_mtb(&read));
        assert_eq!(verdict, Some(false));
        assert_eq!(calls.rrs_mtb.is_susceptible, Some(false));
        assert!(calls.rrs3end.snp_calls.is_empty());
        let tag = calls.rrs_mtb.snp_calls[0].call_tag();
        assert!(
            tag.starts_with("A1401G (") && tag.contains("amikacin"),
            "{tag}"
        );
        assert!(tag.ends_with("E.coli: A1408G)"), "{tag}");
    }

    #[test]
    fn uncovered_sites_are_reported_as_such() {
        // Ends at position 1450, before 1483 / 1484.
        let calls = call_rrs_mtb(&RRS_H37RV[1323..1450]);
        let tags: Vec<String> = calls.iter().map(RrsMtbSnpCall::call_tag).collect();
        assert_eq!(tags[3], "C1483?");
        assert_eq!(tags[4], "G1484?");
    }

    #[test]
    fn mtb_calls_survive_serialisation() {
        let calls = call_rrs_mtb(&amplicon());
        let json = serde_json::to_string(&calls).unwrap();
        let back: Vec<RrsMtbSnpCall> = serde_json::from_str(&json).unwrap();
        assert_eq!(back[0].call_tag(), calls[0].call_tag());
        assert_eq!(back[0].ecoli_pos, 1408);
    }

    #[test]
    fn mtbc_names() {
        assert!(is_mtbc("Mycobacterium tuberculosis variant bovis"));
        assert!(is_mtbc("Mycobacterium canettii"));
        assert!(!is_mtbc("Mycobacterium kansasii"));
        assert!(!is_mtbc("Corynebacterium bovis"));
    }

    fn amplicon_with(pos: usize, base: u8) -> Vec<u8> {
        let mut read = amplicon();
        read[pos - 1324] = base;
        read
    }

    #[test]
    fn wild_type_statement_names_the_resistance_sites() {
        assert_eq!(
            rrs_mtb_statement(&call_rrs_mtb(&amplicon())),
            "No resistance mutation found at 1401, 1402, 1484. No susceptibility verdict."
        );
        assert_eq!(
            rrs_mtb_statement(&[]),
            "Read does not align to M. tuberculosis rrs; resistance not assessed."
        );
    }

    #[test]
    fn reverse_strand_mutant_is_resistant() {
        let read = reverse_complement(&amplicon_with(1484, b'T'));
        let (verdict, calls) = susceptibility_from_hits(&identify_sequence_rrs_mtb(&read));
        assert_eq!(verdict, Some(false));
        assert!(
            calls.rrs_mtb.snp_calls[4]
                .call_tag()
                .starts_with("G1484T (amikacin")
        );
    }

    #[test]
    fn n_at_a_resistance_site_is_not_read() {
        let calls = call_rrs_mtb(&amplicon_with(1401, b'N'));
        assert_eq!(is_susceptible_rrs_mtb(&calls), None);
        assert!(!calls[0].is_read());
        assert_eq!(
            rrs_mtb_statement(&calls),
            "1401 not read (not covered, deleted or unclear base); resistance not assessed."
        );
    }

    #[test]
    fn mixed_basecall_with_a_resistance_allele_is_resistant() {
        let calls = call_rrs_mtb(&amplicon_with(1401, b'R'));
        assert_eq!(is_susceptible_rrs_mtb(&calls), Some(false));
        let tag = calls[0].call_tag();
        assert!(tag.starts_with("A1401R (mixed A/G; amikacin"), "{tag}");
        assert!(tag.ends_with("E.coli: A1408G)"), "{tag}");
        assert!(rrs_mtb_statement(&calls).starts_with("Predicted amikacin"));
        let warning = |read: &[u8]| {
            RrsMtbSusceptibilityCalls {
                snp_calls: call_rrs_mtb(read),
                ..Default::default()
            }
            .warning()
        };
        assert!(warning(&amplicon_with(1401, b'R')).is_some());
        assert_eq!(warning(&amplicon_with(1401, b'G')), None);
    }

    /// In German the words around the alleles change; alleles, drugs and E. coli names don't.
    #[test]
    fn mixed_call_in_german() {
        let de = crate::localize::Lang::for_test("de");
        let calls = call_rrs_mtb(&amplicon_with(1401, b'R'));
        let tag = calls[0].call_tag_in(de);
        assert!(tag.starts_with("A1401R (gemischt A/G; amikacin"), "{tag}");
        assert!(tag.ends_with("E.coli: A1408G)"), "{tag}");
        assert!(calls[0].call_tag().starts_with("A1401R (mixed A/G;"));
        assert!(rrs_mtb_statement_in(&calls, de).starts_with("Voraussichtlich Resistenz gegen"));
        let warning = RrsMtbSusceptibilityCalls {
            snp_calls: calls,
            ..Default::default()
        }
        .warning_in(de)
        .unwrap();
        assert!(warning.starts_with("WARNUNG gemischter Read"), "{warning}");
        assert!(warning.contains("A1401R (gemischt A/G;"), "{warning}");
    }

    #[test]
    fn reverse_strand_mixed_basecall_is_resistant() {
        // A/G on the forward strand is read as Y (C/T) on the reverse strand.
        let calls = call_rrs_mtb(&reverse_complement(&amplicon_with(1401, b'R')));
        assert_eq!(is_susceptible_rrs_mtb(&calls), Some(false));
        let tag = calls[0].call_tag();
        assert!(tag.starts_with("A1401R (mixed A/G; amikacin"), "{tag}");
    }

    #[test]
    fn deletion_is_tagged_and_not_read() {
        let mut read = amplicon();
        read.remove(1402 - 1324);
        let calls = call_rrs_mtb(&read);
        assert!(calls[1].deleted, "{:?}", calls[1]);
        assert_eq!(calls[1].call_tag(), "C1402del (E.coli: C1409del)");
        assert!(rrs_mtb_statement(&calls).starts_with("1402 not read"));
        // Uncovered is still `?`, not `del`.
        let short = call_rrs_mtb(&RRS_H37RV[1323..1450]);
        assert!(!short[4].deleted);
    }

    #[test]
    fn interim_drugs_are_marked() {
        let calls = call_rrs_mtb(&amplicon_with(1402, b'T'));
        assert_eq!(
            calls[1].call_tag(),
            "C1402T (amikacin (interim), capreomycin, kanamycin (interim), E.coli: C1409T)"
        );
        assert_eq!(
            rrs_mtb_statement(&calls),
            "Predicted amikacin (interim)/capreomycin/kanamycin (interim) resistance."
        );
        // A1401G is "Assoc w R" for all three: no interim mark.
        let calls = call_rrs_mtb(&amplicon_with(1401, b'G'));
        assert_eq!(
            rrs_mtb_statement(&calls),
            "Predicted amikacin/capreomycin/kanamycin resistance."
        );
    }

    #[test]
    fn uncertain_variant_outside_the_protocol_sites_is_reported() {
        let calls = call_rrs_mtb(&amplicon_with(1404, b'C'));
        assert_eq!(calls.len(), 6);
        assert!(calls[5].outside_protocol);
        assert_eq!(calls[5].call_tag(), "T1404C (uncertain significance)");
        assert_eq!(is_susceptible_rrs_mtb(&calls), None);
        assert_eq!(
            rrs_mtb_statement(&calls),
            "No catalogued resistance mutation at 1401, 1402, 1484; other variants: T1404C \
             (uncertain significance). No susceptibility verdict."
        );
        // An unlisted alt at a protocol site is named too.
        let calls = call_rrs_mtb(&amplicon_with(1401, b'C'));
        assert!(rrs_mtb_statement(&calls).contains("other variants: A1401C (E.coli: A1408C)"));
    }

    #[test]
    fn catalogue_rows_that_do_not_fit_h37rv_are_skipped() {
        let h37rv = &*RRS_H37RV;
        let csv = "Gene,Mutation,type,drug,original_mutation,confidence,source,comment\n\
                   rrs,n.1401C>G,who_confidence,amikacin,,Assoc w R,,\n\
                   rrs,n.1402C>N,who_confidence,amikacin,,Assoc w R,,\n\
                   rrs,n.1484G>T,who_confidence,amikacin,,Assoc w R,,\n";
        let cat = parse_catalogue(csv, h37rv);
        assert!(cat[0].resistance_bases.is_empty(), "wrong wild type");
        assert!(cat[1].resistance_bases.is_empty(), "not a base");
        assert!(cat[4].resistance_bases.contains_key(&b'T'));
        assert_eq!(parse_substitution("n.1401A>G"), Some((1401, b'A', b'G')));
        assert_eq!(parse_substitution("n.1010_1011insC"), None);
        assert_eq!(parse_substitution("n.A>G"), None);
    }
}
