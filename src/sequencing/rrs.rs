//! 16S rRNA (rrs) species identification ([`identify_sequence_16s`]) and aminoglycoside
//! resistance calls. The catalogue SNPs exist for *M. abscessus*, *M. avium* and
//! *M. intracellulare*.
//!
//! Unlike [`rrl`](super::rrl) and [`erm41`](super::erm41), rrs has no single well-characterized
//! diagnostic position — resistance is called purely from the SNP catalogue
//! ([`RRS_RESISTANCE_SNPS`], [`RrsSnpCall`]) parsed from ntm-db's per-species `variants.csv`.
//! See [`rrs3end`](super::rrs3end) for the companion module covering the 3' end of the gene
//! (position 1248).

use super::{
    GappedAlignment, REF_AMPLICON_RRS, REF_MYCO_RRS, RefPool, ResistanceEvidence, SeqIdHit,
    align_to_ref, base_at_ref_pos, ecoli_prefix, iupac_bases, mixed_resistance_warning,
    mixed_with_susceptible, ref_pool, reverse_complement, trim_alignment_ends,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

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
static RRS_REFS: LazyLock<RefPool> =
    LazyLock::new(|| ref_pool(&[REF_MYCO_RRS], &[REF_AMPLICON_RRS], |_| true));

/// `true` when `refseq` carries every catalogue wild-type base at its position, i.e. the
/// reference is in the catalogue's coordinate frame.
fn catalogue_fits(snps: &RrsSnpMap, refseq: &[u8]) -> bool {
    !snps.is_empty()
        && snps
            .iter()
            .all(|(&pos, (wt, _))| refseq.get(pos).is_some_and(|b| b.eq_ignore_ascii_case(wt)))
}

/// Accessions of the references the resistance SNPs are called on: full-gene entries
/// (accession `acc:start-stop`, as ntm-db extracts are written) of a catalogue species whose
/// sequence carries every catalogue wild-type base at its position. A same-species extract in
/// another coordinate frame (e.g. a `sequences.toml` genome slice with flanking sequence) is
/// left out with a warning instead of having positions applied to the wrong bases.
static RRS_SNP_REFS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    RRS_REFS
        .iter()
        .filter(|(_, accession, _, _)| accession.contains(':'))
        .filter_map(|(_, accession, description, refseq)| {
            let snps = RRS_RESISTANCE_SNPS.get(description.as_str())?;
            if catalogue_fits(snps, refseq) {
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
        if self
            .query_base
            .is_some_and(|b| b.eq_ignore_ascii_case(&self.wt_base))
        {
            String::new()
        } else {
            self.call_tag()
        }
    }

    /// Human-readable tag, e.g. `A1401G (amikacin, E.coli: A1401G)` for a resistance alt,
    /// `A1375R (mixed A/G; amikacin, E.coli: A1408G)` for a mixed basecall, `A1375del` for a
    /// deletion, or `A1401A (E.coli: A1401A)` otherwise — always includes the *E. coli*-numbered
    /// equivalent when known, since that's the numbering most aminoglycoside-resistance
    /// literature uses. Empty for a position the read doesn't cover, so panes and reports leave
    /// it out.
    pub fn call_tag(&self) -> String {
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
                format!("mixed {}; ", bases.join("/"))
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
        rrs_mixed_warning(&self.snp_calls)
    }
}

/// The mixed-read warning of rrs catalogue calls, shared with the 16S 3' end.
pub(super) fn rrs_mixed_warning(snp_calls: &[RrsSnpCall]) -> Option<String> {
    mixed_resistance_warning(snp_calls.iter().filter_map(|c| {
        c.resistance_alt()?;
        let listed = |b| c.resistance_bases.contains_key(&b);
        Some(if mixed_with_susceptible(c.query_base?, listed) {
            ResistanceEvidence::Mixed(c.call_tag())
        } else {
            ResistanceEvidence::Clear
        })
    }))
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
///    are removed by [`trim_alignment_ends`]. Identity = matching bases / aligned reference
///    span.
/// 3. **SNP calls**: for references in [`RRS_SNP_REFS`] (full-gene entries of a catalogue
///    species in the catalogue's coordinate frame), each aminoglycoside-resistance SNP's
///    reference position is looked up in the gapped alignment via [`base_at_ref_pos`] to get
///    the query base aligned there.
pub fn identify_sequence_16s(query: &[u8]) -> Vec<SeqIdHit> {
    let rc = reverse_complement(query);
    let mut hits: Vec<SeqIdHit> = RRS_REFS
        .iter()
        .map(|(source, accession, description, refseq)| {
            let fwd = align_to_ref(query, refseq);
            let rev = align_to_ref(&rc, refseq);
            let (ga, is_reverse) = if rev.identity > fwd.identity {
                (rev, true)
            } else {
                (fwd, false)
            };
            let ga = trim_alignment_ends(ga);
            let rrs_snp_calls = rrs_snp_calls_for(accession, description, &ga);
            SeqIdHit {
                accession: accession.clone(),
                description: description.clone(),
                source: *source,
                identity: ga.identity,
                is_reverse,
                rrl_snp_calls: vec![],
                rrs_snp_calls,
                rrs_snp_calls_3end: vec![],
                rrs_mtb_snp_calls: vec![],
                rrl_mtb_snp_calls: vec![],
                erm41_snp_calls: vec![],
                pnca_snp_calls: vec![],
                rpob_snp_calls: vec![],
                aligned_query: ga.gapped_query,
                aligned_ref: ga.gapped_ref,
                ref_start: ga.ref_start,
                erm41_position_28_opt: None,
                rrs3end_position_1248_opt: None,
                rrl_position_2058_2059_opt: None,
                rrl_hidden_peak_opt: None,
            }
        })
        .collect();
    super::sort_hits_by_identity(&mut hits);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut calls = crate::sequencing::SusceptibilityCalls::default();
        calls.rrs.snp_calls = vec![call(None)];
        assert_eq!(calls.to_string(), "");
    }

    #[test]
    fn warning_only_when_resistance_rests_on_a_mix() {
        let warning = |calls: &[Option<u8>]| {
            rrs_mixed_warning(&calls.iter().map(|&b| call(b)).collect::<Vec<_>>())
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
            .find(|(_, acc, desc, _)| {
                desc == "Mycobacterium abscessus" && RRS_SNP_REFS.contains(acc)
            })
            .map(|(_, acc, _, seq)| (acc.clone(), seq.clone()))
            .expect("an ntm-db M. abscessus rrs reference");
        let snps = &RRS_RESISTANCE_SNPS["Mycobacterium abscessus"];
        let (&pos, (wt, alts)) = snps.iter().next().expect("a catalogue site");
        let alt = *alts.keys().next().unwrap();
        let mut read = refseq.clone();
        assert_eq!(read[pos], *wt, "catalogue wild type matches the reference");
        read[pos] = crate::sequencing::iupac_pair(*wt, alt);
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
        };
        assert!(call_rrs_snps(&snps, &ga)[0].deleted);
        let short = GappedAlignment {
            identity: 100.0,
            gapped_ref: b"ACG".to_vec(),
            gapped_query: b"ACG".to_vec(),
            ref_start: 0,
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
                    .any(|(_, acc, desc, _)| desc == species && RRS_SNP_REFS.contains(acc)),
                "{species}: no reference in the catalogue's coordinate frame"
            );
        }
    }
}
