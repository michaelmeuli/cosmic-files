//! pncA pyrazinamide resistance calling for *M. tuberculosis* complex.
//!
//! Unlike the fixed-anchor SNP sets in [`erm41`](super::erm41)/[`rrl`](super::rrl)/
//! [`rrs`](super::rrs), pncA resistance mutations are scattered across the whole gene (plus a
//! promoter region) with no small fixed set of diagnostic positions, so this module dynamically
//! parses the WHO resistance catalogue (`tbprofiler/mutations.csv`) into per-position lookup
//! maps at startup ([`CATALOGUE`]) and calls every site the catalogue mentions
//! ([`PncaSnpCall`]) against the read's alignment. Every insertion or deletion inside the
//! alignment is listed as well, so that a frameshifted gene never looks wildtype, and is looked
//! up among the catalogue's indel rows by its HGVS name ([`CATALOGUE`]). The generic
//! rows (`frameshift_variant`, gene ablations) are not applied. Changes at positions the
//! catalogue doesn't list (a promoter base, or a codon's amino acid, including a premature stop)
//! are listed too, as untested; synonymous ones are not. See [`is_susceptible_pnca`] for how
//! those calls are combined into one verdict.

use super::catalogue_cds::{self, AaSnpMap, Catalogue, CdsEvidence, CdsGene, GeneSpec, NtSnpMap};
use super::{
    GappedAlignment, REF_AMPLICON_PNCA, REF_PNCA, RefEntry, RefPool, RefSource, SeqIdHit,
    align_to_ref, base_at_ref_pos, iupac_bases, mixed_resistance_warning_in, parse_multi_fasta,
    ref_pool, reverse_complement,
};
use crate::localize::Lang;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(crate) use super::catalogue_cds::RESISTANT_RANK_BELOW;
pub(super) use super::catalogue_cds::{AA3, UNRESOLVED_AA};
/// The call type of every WHO-catalogue coding gene; pncA's own name for it.
pub use super::catalogue_cds::{CdsCallKind as PncaCallKind, CdsSnpCall as PncaSnpCall};

/// Extra bases fetched upstream of the start codon when building `pnca/pnca_h37rv.fasta`
/// (must match `upstream_flank` in `res/sequences/sequences.toml`'s pncA `[[genome]]` entry).
/// HGVS `c.-N` positions are resolved against this flank.
pub(super) const UPSTREAM_FLANK: isize = 50;

/// Coding length of pncA behind the flank, stop codon included; it bounds the called region.
/// Named, like the ten sibling genes', so that `docs/SEQUENCING_CONSTANTS.md` can pin it.
pub(super) const CDS_LEN: usize = 561;

/// pncA's coordinate frame, catalogue and reference, for
/// [`catalogue_cds`].
pub(super) static SPEC: GeneSpec = GeneSpec {
    catalogue_gene: "pncA",
    flank: UPSTREAM_FLANK as usize,
    cds_len: CDS_LEN,
    reference: || &PNCA_H37RV,
    catalogue: || &CATALOGUE,
};

/// One row of `tbprofiler/mutations.csv` (the WHO resistance catalogue).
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

/// Translate a single codon to its 3-letter amino acid code (`"*"` for a stop codon).
/// Returns `None` for incomplete codons or non-ACGT bytes.
pub(super) fn translate_codon(codon: &[u8]) -> Option<&'static str> {
    let c = [
        codon.first()?.to_ascii_uppercase(),
        codon.get(1)?.to_ascii_uppercase(),
        codon.get(2)?.to_ascii_uppercase(),
    ];
    Some(match &c {
        b"TTT" | b"TTC" => "Phe",
        b"TTA" | b"TTG" | b"CTT" | b"CTC" | b"CTA" | b"CTG" => "Leu",
        b"ATT" | b"ATC" | b"ATA" => "Ile",
        b"ATG" => "Met",
        b"GTT" | b"GTC" | b"GTA" | b"GTG" => "Val",
        b"TCT" | b"TCC" | b"TCA" | b"TCG" | b"AGT" | b"AGC" => "Ser",
        b"CCT" | b"CCC" | b"CCA" | b"CCG" => "Pro",
        b"ACT" | b"ACC" | b"ACA" | b"ACG" => "Thr",
        b"GCT" | b"GCC" | b"GCA" | b"GCG" => "Ala",
        b"TAT" | b"TAC" => "Tyr",
        b"TAA" | b"TAG" | b"TGA" => "*",
        b"CAT" | b"CAC" => "His",
        b"CAA" | b"CAG" => "Gln",
        b"AAT" | b"AAC" => "Asn",
        b"AAA" | b"AAG" => "Lys",
        b"GAT" | b"GAC" => "Asp",
        b"GAA" | b"GAG" => "Glu",
        b"TGT" | b"TGC" => "Cys",
        b"TGG" => "Trp",
        b"CGT" | b"CGC" | b"CGA" | b"CGG" | b"AGA" | b"AGG" => "Arg",
        b"GGT" | b"GGC" | b"GGA" | b"GGG" => "Gly",
        _ => return None,
    })
}

/// 0-based index into `REF_PNCA` of a signed HGVS coding-sequence position. There is no
/// `c.0` — `c.-1` sits immediately before `c.1` (the `A` of the start codon).
fn nt_pos_to_ref_idx(c_pos: isize) -> Option<usize> {
    catalogue_cds::nt_pos_to_ref_idx(c_pos, SPEC.flank)
}

/// Inverse of [`nt_pos_to_ref_idx`]: the signed HGVS position of a 0-based `REF_PNCA` index.
pub(super) fn ref_idx_to_nt_pos(ref_idx: usize) -> Option<isize> {
    catalogue_cds::ref_idx_to_nt_pos(ref_idx, SPEC.flank)
}

/// 0-based index into `REF_PNCA` of the first base of a 1-based codon number.
fn codon_to_ref_idx(codon: usize) -> Option<usize> {
    catalogue_cds::codon_to_ref_idx(codon, SPEC.flank)
}

/// Parses `tbprofiler/mutations.csv`, keeping only its `pncA` rows
/// ([`catalogue_cds::parse_catalogue`]). The code reads [`CATALOGUE`]; this is what the parser
/// test calls.
#[cfg(test)]
fn parse_pnca_resistance_snps(csv: &str, h37rv: &[u8]) -> (NtSnpMap, AaSnpMap) {
    let catalogue = catalogue_cds::parse_catalogue(csv, "pncA", h37rv, SPEC.flank);
    (catalogue.nt, catalogue.aa)
}

/// H37Rv pncA (promoter flank + CDS, uppercase): the first entry of [`REF_PNCA`], the sequence
/// the catalogue's wild type refers to.
pub(super) static PNCA_H37RV: LazyLock<Vec<u8>> = LazyLock::new(|| {
    parse_multi_fasta(REF_PNCA)
        .into_iter()
        .next()
        .map(|(_, _, seq)| seq.to_ascii_uppercase())
        .unwrap_or_default()
});

/// Assembly of the H37Rv entry in [`REF_AMPLICON_PNCA`].
const H37RV_ASSEMBLY: &str = "GCF_000195955.2";

/// The H37Rv pncA-Ber amplicon (uppercase, primer to primer) and the index at which
/// [`PNCA_H37RV`] starts in it: the reference of the pncA alignment PDFs, which covers the
/// primers' binding sites and the whole read.
pub(super) static PNCA_AMPLICON_H37RV: LazyLock<(Vec<u8>, usize)> = LazyLock::new(|| {
    let amplicon = parse_multi_fasta(REF_AMPLICON_PNCA)
        .into_iter()
        .find(|(acc, _, _)| acc == H37RV_ASSEMBLY)
        .map(|(_, _, seq)| seq.to_ascii_uppercase())
        .expect("pncA_Ber.fasta has the H37Rv amplicon");
    let gene = &*PNCA_H37RV;
    let offset = amplicon
        .windows(gene.len())
        .position(|w| w == gene.as_slice())
        .expect("the H37Rv pncA-Ber amplicon contains H37Rv pncA");
    (amplicon, offset)
});

/// The gene's rows of the WHO catalogue, parsed on first use.
static CATALOGUE: LazyLock<Catalogue> = LazyLock::new(|| {
    catalogue_cds::parse_catalogue(
        include_str!("../../tbprofiler/mutations.csv"),
        SPEC.catalogue_gene,
        &PNCA_H37RV,
        SPEC.flank,
    )
});
/// The amino acid of a read's codon. A codon with a mixed basecall (IUPAC code such as `M` =
/// A/C) gives every amino acid it can encode, sorted and joined by `/` (e.g. `"His/Pro"`), or
/// just one if they all agree; a codon with an `N` or other unresolvable base gives
/// [`UNRESOLVED_AA`].
pub(super) fn translate_read_codon(codon: &[u8]) -> String {
    if let Some(aa) = translate_codon(codon) {
        return aa.to_string();
    }
    let options: Vec<&[u8]> = codon.iter().map(|&b| iupac_bases(b)).collect();
    if options.len() != 3 || options.iter().any(|o| o.is_empty()) {
        return UNRESOLVED_AA.to_string();
    }
    let mut aas = BTreeSet::new();
    for &a in options[0] {
        for &b in options[1] {
            for &c in options[2] {
                aas.extend(translate_codon(&[a, b, c]));
            }
        }
    }
    if aas.is_empty() {
        return UNRESOLVED_AA.to_string();
    }
    aas.into_iter().collect::<Vec<_>>().join("/")
}

/// HGVS protein name of the in-frame change from the amino acids `wt` to `new` (codon 1 first),
/// e.g. `"p.Glu127_Asp129del"`, `"p.Asp63_Ser67delinsGlu"`, `"p.Phe433dup"`. Trimming the
/// common start before the common end places a change inside a repeat at its 3′-most position,
/// as HGVS requires.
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

/// All pncA susceptibility evidence for one sample, ready for UI display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PncaSusceptibilityCalls {
    /// Every catalogued diagnostic site, with whatever allele (if any) was observed.
    pub snp_calls: Vec<PncaSnpCall>,
    /// Verdict from [`is_susceptible_pnca`].
    pub is_susceptible: Option<bool>,
    /// How many of the catalogue's substitution sites the read covers, of how many in all, as
    /// the other ten catalogue genes record it. Derived from [`Self::catalogue_sites_read`]:
    /// pncA's calls hold every site, covered or not, so the count has always been available —
    /// the field puts it in the record, in the shape the rest of the engine uses.
    #[serde(default)]
    pub sites_read: (usize, usize),
}

/// pncA's calls, verdict and site coverage, as [`crate::batch::susceptibility_from_hits`] needs
/// them; the counterpart of [`catalogue_cds::susceptibility_calls`] for the one gene whose
/// calls predate that engine.
pub(crate) fn pnca_susceptibility_calls(hit: &SeqIdHit) -> PncaSusceptibilityCalls {
    let mut calls = PncaSusceptibilityCalls {
        snp_calls: hit.pnca_snp_calls.clone(),
        is_susceptible: is_susceptible_pnca(&hit.pnca_snp_calls),
        sites_read: (0, 0),
    };
    calls.sites_read = calls.catalogue_sites_read();
    calls
}

impl PncaSusceptibilityCalls {
    /// Warns when the resistant verdict rests only on mixed calls.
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

    /// `(read, listed)`: how many of the catalogue's substitution sites the read covers, and
    /// how many there are. Indels and changes at unlisted positions are not sites and are not
    /// counted. Lets the preview tell "every site read as wild type" from "no site reached".
    pub fn catalogue_sites_read(&self) -> (usize, usize) {
        let sites = self.snp_calls.iter().filter_map(|call| match &call.kind {
            _ if call.resistance_alts.is_empty() => None,
            PncaCallKind::Nucleotide { query_base, .. } => Some(query_base.is_some()),
            PncaCallKind::Codon { query_aa, .. } => Some(query_aa.is_some()),
            PncaCallKind::Indel { .. } => None,
        });
        sites.fold((0, 0), |(read, listed), covered| {
            (read + usize::from(covered), listed + 1)
        })
    }

    /// The catalogue sites the read didn't reach that carry no resistance grade, in HGVS with
    /// `?` for the allele, in reference order: what a susceptible verdict deliberately does not
    /// rest on ([`is_susceptible_pnca`]).
    ///
    /// The test is the one [`is_susceptible_pnca`] excuses a site by, so the two cannot drift:
    /// uncovered (`evidence()` is `None`) and carrying no resistance grade. The graded sites a
    /// read stopped short of are the cut-site warning's business
    /// ([`crate::catalogue_cds::cut_graded_sites`]); these are the rest, named so a reader can
    /// see which of the 191 listed sites a verdict of "susceptible" left out. Every site of
    /// pncA's reference lies inside the pncA-Ber product, so there is nothing to filter by
    /// amplicon here: a site this read missed is one a longer read of the same product reaches.
    pub fn ungraded_sites_missed(&self) -> Vec<String> {
        self.snp_calls
            .iter()
            .filter(|call| uncovered_and_ungraded(call))
            .map(PncaSnpCall::site_label)
            .collect()
    }

    /// [`Self::ungraded_sites_missed`] under the verdict that passed those sites over, empty
    /// under any other: the form every reader wants, and the one rule for which verdict that is.
    ///
    /// Only a susceptible verdict passed a site over. A gene with no verdict has the cut-site
    /// warning instead, and naming its ungraded sites too would be noise — a read covering
    /// little of the gene misses dozens of them. A resistant one stands on its finding. Keeping
    /// the test here rather than at each surface is what stops the pane, the CSV and the PDF
    /// from drifting apart (`tickets/mtbc-assays/15`).
    pub fn ungraded_sites_missed_under_verdict(&self) -> Vec<String> {
        match self.is_susceptible {
            Some(true) => self.ungraded_sites_missed(),
            _ => Vec::new(),
        }
    }
}

/// A site [`is_susceptible_pnca`] may pass over: one the read never reached
/// (`evidence()` is `None`) whose listed alleles are all graded too weakly to make a read
/// resistant. The one definition of "the verdict doesn't rest on this site", shared with
/// [`PncaSusceptibilityCalls::ungraded_sites_missed`], which names them.
///
/// A site the catalogue lists **no** allele for is not one of these: `resistance_alts` is
/// recomputed from the catalogue when a record is deserialised, so an empty map means the site
/// and the catalogue have lost touch, and such a site keeps blocking the verdict as before.
/// (`call_read` never produces one; `call_unlisted`'s calls are covered by definition and so
/// never reach this test.)
fn uncovered_and_ungraded(call: &PncaSnpCall) -> bool {
    call.evidence().is_none() && !call.resistance_alts.is_empty() && !call.has_resistance_grade()
}

/// Returns `Some(false)` when any covered site's allele matches a catalogued resistance-
/// conferring alt at confidence rank `< 2` (e.g. "Assoc w R"), also through a mixed basecall.
/// Returns `Some(true)` only when every **graded** site is covered *and* every observed allele
/// is wildtype or graded "Not assoc w R" / "Not assoc w R - Interim" (rank 3 or 4: WHO calls
/// those neutral). Returns `None` whenever a graded site went uncovered, any covered site was
/// unresolved, an uncatalogued variant or an indel was found, uncertain resistance evidence was
/// seen, or no diagnostic site was reached at all.
///
/// A graded site is one with a listed **allele** at rank below [`RESISTANT_RANK_BELOW`]
/// ([`PncaSnpCall::has_resistance_grade`], the shared [`uncovered_and_ungraded`]), i.e. one
/// whose substitution could have made the read resistant. Until `ANALYSIS_VERSION` 98 every
/// listed site had to be covered, which withheld the verdict from reads two sites short of the
/// catalogue's last two rows — codon 183 ("Uncertain significance") and `c.560` ("Not assoc w R
/// - Interim"), neither of which can support a resistance call. The sites the read missed are
/// named instead ([`PncaSusceptibilityCalls::ungraded_sites_missed`]); the graded ones it
/// missed carry the cut-site warning ([`crate::catalogue_cds::cut_graded_sites`]). The
/// catalogue is pinned (`tbprofiler/tbdb.toml`), so a WHO regrade of such a site arrives with a
/// deliberate `just tbdb-pin`, not silently.
///
/// **What the verdict then does not exclude.** The test is on alleles, while the catalogue also
/// grades pncA's loss-of-function *classes* — `frameshift_variant`, `stop_gained` and
/// `start_lost` — at "Assoc w R" wherever they fall ([`crate::catalogue_cds::Catalogue::lof`]).
/// A frameshift or premature stop confined to the stretch the read never reached is therefore
/// outside a susceptible verdict, as it is outside the cut-site warning, which can only name
/// substitution sites. Consulting the classes here would grade every position of the CDS and
/// leave nothing to relax; naming the sites is what points a reader at the unread stretch
/// instead. For this class of reads that stretch is the 15 bases `c.547..c.561`, the last five
/// codons of 187, and a frameshift reaching back into the read would have been called.
/// See `tickets/mtbc-assays/14` and `docs/RESISTANCE.md`.
pub fn is_susceptible_pnca(snp_calls: &[PncaSnpCall]) -> Option<bool> {
    let mut saw_wildtype = false;
    let mut saw_problem = false;
    let mut min_resistant_rank: Option<u8> = None;

    for call in snp_calls {
        match call.evidence() {
            // Uncovered: only a graded site could have changed the verdict.
            None => saw_problem |= !uncovered_and_ungraded(call),
            Some(CdsEvidence::Wildtype) => saw_wildtype = true,
            Some(CdsEvidence::Uncatalogued) => saw_problem = true,
            Some(CdsEvidence::Catalogued(3 | 4)) => saw_wildtype = true,
            Some(CdsEvidence::Catalogued(rank)) => {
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

/// Collect 3 consecutive non-deleted query bases at reference positions `ref_pos..ref_pos+3`.
/// Returns `None` if the position is outside the aligned region or any of the 3 ref positions
/// has a deletion in the query (indels are called separately).
pub(super) fn codon_at_ref_pos(
    gapped_query: &[u8],
    gapped_ref: &[u8],
    ref_start: usize,
    ref_pos: usize,
) -> Option<[u8; 3]> {
    if ref_pos < ref_start {
        return None;
    }
    let mut current = ref_start;
    let mut codon = [0u8; 3];
    let mut idx = 0usize;
    let mut collecting = false;
    for (&q, &r) in gapped_query.iter().zip(gapped_ref.iter()) {
        if r != b'-' {
            if current == ref_pos {
                collecting = true;
            }
            if collecting {
                if q == b'-' {
                    return None;
                }
                codon[idx] = q.to_ascii_uppercase();
                idx += 1;
                if idx == 3 {
                    return Some(codon);
                }
            }
            current += 1;
        }
    }
    None
}

/// Maps each catalogued nucleotide SNP position to the base observed in the query sequence.
fn call_pnca_nt_snps(map: &NtSnpMap, ga: &GappedAlignment) -> Vec<PncaSnpCall> {
    map.iter()
        .filter_map(|(&c_pos, (wt_base, alts))| {
            let ref_pos = nt_pos_to_ref_idx(c_pos)?;
            let query_base =
                base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos)
                    .map(|b| b.to_ascii_uppercase());
            let resistance_alts = catalogue_cds::nt_alts_to_strings(alts);
            Some(PncaSnpCall {
                gene: CdsGene::PncA,
                ref_pos,
                kind: PncaCallKind::Nucleotide {
                    wt_base: *wt_base,
                    query_base,
                },
                resistance_alts,
            })
        })
        .collect()
}

/// Maps each catalogued codon to the amino acid translated from the query's aligned codon.
fn call_pnca_aa_snps(map: &AaSnpMap, ga: &GappedAlignment) -> Vec<PncaSnpCall> {
    map.iter()
        .filter_map(|(&codon, (wt_aa, alts))| {
            let ref_pos = codon_to_ref_idx(codon)?;
            let bases = codon_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos);
            let query_aa = bases.map(|b| translate_read_codon(&b));
            Some(PncaSnpCall {
                gene: CdsGene::PncA,
                ref_pos,
                kind: PncaCallKind::Codon {
                    codon,
                    wt_aa: wt_aa.clone(),
                    query_aa,
                    query_bases: bases.map(|b| String::from_utf8_lossy(&b).to_uppercase()),
                },
                resistance_alts: alts.clone(),
            })
        })
        .collect()
}

/// Calls for the changes the read shows at positions the catalogue doesn't list: promoter bases
/// and codons whose amino acid differs from `h37rv` (synonymous changes are left out). Without
/// these, such a read would look wildtype at every listed site. Indels are called separately.
fn call_pnca_unlisted(
    h37rv: &[u8],
    nt_map: &NtSnpMap,
    aa_map: &AaSnpMap,
    ga: &GappedAlignment,
) -> Vec<PncaSnpCall> {
    let flank = UPSTREAM_FLANK as usize;
    let promoter = (0..flank.min(h37rv.len())).filter_map(|ref_pos| {
        if nt_map.contains_key(&ref_idx_to_nt_pos(ref_pos)?) {
            return None;
        }
        let wt_base = h37rv[ref_pos].to_ascii_uppercase();
        let query_base = base_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos)
            .map(|b| b.to_ascii_uppercase())
            .filter(|&b| b != wt_base)?;
        Some(PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos,
            kind: PncaCallKind::Nucleotide {
                wt_base,
                query_base: Some(query_base),
            },
            resistance_alts: BTreeMap::new(),
        })
    });
    let coding = h37rv
        .get(flank..)
        .unwrap_or_default()
        .chunks_exact(3)
        .enumerate()
        .filter_map(|(i, wt_codon)| {
            let codon = i + 1;
            if aa_map.contains_key(&codon) {
                return None;
            }
            let wt_aa = translate_codon(wt_codon)?;
            let ref_pos = codon_to_ref_idx(codon)?;
            let bases = codon_at_ref_pos(&ga.gapped_query, &ga.gapped_ref, ga.ref_start, ref_pos)?;
            let query_aa = translate_read_codon(&bases);
            (query_aa != wt_aa).then(|| PncaSnpCall {
                gene: CdsGene::PncA,
                ref_pos,
                kind: PncaCallKind::Codon {
                    codon,
                    wt_aa: wt_aa.to_string(),
                    query_aa: Some(query_aa),
                    query_bases: Some(String::from_utf8_lossy(&bases).to_uppercase()),
                },
                resistance_alts: BTreeMap::new(),
            })
        });
    promoter.chain(coding).collect()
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

/// Name of the catalogue row matching the indel of `bases` at `pos` in `reference`.
fn match_pnca_indel(
    reference: &[u8],
    ga: &GappedAlignment,
    pos: usize,
    deletion: bool,
    bases: &str,
) -> Option<String> {
    if !bases.bytes().all(|b| b"ACGT".contains(&b)) {
        return None;
    }
    let listed = |name: Option<String>| name.filter(|n| CATALOGUE.indels.contains_key(n));
    let flank = UPSTREAM_FLANK as usize;
    if pos < flank || (!deletion && pos == flank) {
        return listed(catalogue_cds::promoter_indel_name(
            reference, pos, deletion, bases, flank,
        ));
    }
    let mut mutant = reference.to_vec();
    if deletion {
        mutant.drain(pos..(pos + bases.len()).min(reference.len()));
    } else {
        mutant.splice(pos..pos, bases.bytes());
    }
    if !bases.len().is_multiple_of(3) {
        return listed(catalogue_cds::frameshift_name(reference, &mutant, flank));
    }
    listed(catalogue_cds::in_frame_name(reference, &mutant, flank)).or_else(|| {
        let whole = read_applied(reference, ga)?;
        // Only if the read as a whole keeps the frame.
        if whole.len().abs_diff(reference.len()) % 3 != 0 {
            return None;
        }
        listed(catalogue_cds::in_frame_name(reference, &whole, flank))
    })
}

/// One call per run of inserted or deleted bases inside the alignment, matched against the
/// catalogue. Gaps at either end of the alignment are where the read starts or stops, not indels.
/// `reference` is the sequence `ga` was aligned to.
fn call_pnca_indels(reference: &[u8], ga: &GappedAlignment) -> Vec<PncaSnpCall> {
    crate::gap_runs(
        &ga.gapped_query,
        &ga.gapped_ref,
        ga.ref_start,
        ga.query_start,
    )
    .into_iter()
    .map(|run| {
        let catalogue = match_pnca_indel(reference, ga, run.ref_pos, run.deletion, &run.bases);
        let kind = PncaCallKind::Indel {
            deletion: run.deletion,
            bases: run.bases,
            catalogue,
            trace: catalogue_cds::GapTrace::Unchecked,
        };
        PncaSnpCall {
            gene: CdsGene::PncA,
            resistance_alts: catalogue_cds::catalogue_alts(CdsGene::PncA, run.ref_pos, &kind),
            ref_pos: run.ref_pos,
            kind,
        }
    })
    .collect()
}

/// NCBI pncA references ([`REF_PNCA`], which carry the calls) plus the whole GTDB pncA-Ber
/// amplicon file, for the contamination check ([`crate::batch::not_mtbc`]), as the other
/// catalogue genes keep theirs. The off-target products of other genera are what that check
/// names the organism by; they add no species call, since a pncA read identifies nothing
/// ([`crate::batch::identifying_assay`]).
static PNCA_REFS: LazyLock<RefPool> = LazyLock::new(|| {
    ref_pool(&[REF_PNCA], &[], &[REF_AMPLICON_PNCA], |seq| {
        seq.len() >= super::MIN_PNCA_REF_LEN
    })
});

/// The NCBI part of the database is `REF_PNCA`: the pncA CDS plus a 50bp upstream promoter flank
/// for each *M. tuberculosis* complex member with a distinct sequence (H37Rv `Rv2043c`, bovis
/// AF2122/97, canettii — see `res/sequences/sequences.toml` for the rest, including the bovis BCG
/// Pasteur/africanum/mungi/orygis references that were tried and dropped as exact duplicates
/// of one of these three), fetched from NCBI at build time (via `fetch_sequences_from_toml()`
/// in build.rs). The GTDB part is described at [`PNCA_REFS`].
///
/// Like [`super::rrl::identify_sequence_rrl_ntm`], this aligns the query against every reference
/// in the database (forward and reverse-complement) and returns one [`SeqIdHit`] per reference,
/// so the caller can compare how well the read matches each member of the complex rather than
/// assuming it's H37Rv. The NCBI hits come first, then the GTDB hits, each sorted by identity
/// descending. Only NCBI hits carry resistance calls, since those need the coordinates of the
/// flank + CDS references, and callers read the calls from the first hit.
pub fn identify_sequence_pnca(query: &[u8]) -> Vec<SeqIdHit> {
    let read = query;
    let cut = super::trim_start_end_range(read, super::PNCA_FWD_START, super::PNCA_FWD_END);
    let query = &read[cut.clone()];
    let rc = reverse_complement(query);
    let (nt_map, aa_map) = (&CATALOGUE.nt, &CATALOGUE.aa);

    let mut hits: Vec<SeqIdHit> = PNCA_REFS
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

                let mut pnca_snp_calls = Vec::new();
                if origin.source() == RefSource::Ncbi {
                    pnca_snp_calls.extend(call_pnca_nt_snps(nt_map, &ga));
                    pnca_snp_calls.extend(call_pnca_aa_snps(aa_map, &ga));
                    pnca_snp_calls.extend(call_pnca_indels(refseq, &ga));
                    pnca_snp_calls.extend(call_pnca_unlisted(&PNCA_H37RV, nt_map, aa_map, &ga));
                    catalogue_cds::drop_alternative_start_nucleotides(
                        &mut pnca_snp_calls,
                        UPSTREAM_FLANK as usize,
                    );
                    pnca_snp_calls.sort_by_key(|c| c.ref_pos);
                }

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
                    pnca_snp_calls,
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
                    // In the read as passed in, not in the part between the primers: the trace
                    // check finds a gap's peaks by it.
                    query_start: ga.query_start
                        + if is_reverse {
                            read.len() - cut.end
                        } else {
                            cut.start
                        },
                    erm41_position_28_opt: None,
                    rrs3end_position_1248_opt: None,
                    rrs_position_403_opt: None,
                    rrl_position_2058_2059_opt: None,
                    rrl_hidden_peak_opt: None,
                }
            },
        )
        .collect();

    // Stable, so equally good references keep the pool order (H37Rv first among NCBI ties).
    hits.sort_by(|a, b| {
        (a.source != RefSource::Ncbi)
            .cmp(&(b.source != RefSource::Ncbi))
            .then_with(|| b.identity.total_cmp(&a.identity))
    });
    hits
}

#[cfg(test)]
mod tests {
    use super::super::rrs_mtb::is_mtbc;
    use super::super::tb_data::confidence_rank;
    use super::*;
    use crate::iupac_pair;
    use regex::Regex;

    #[test]
    fn test_translate_codon() {
        assert_eq!(translate_codon(b"ATG"), Some("Met"));
        assert_eq!(translate_codon(b"atg"), Some("Met")); // case-insensitive
        assert_eq!(translate_codon(b"TGA"), Some("*"));
        assert_eq!(translate_codon(b"GCC"), Some("Ala"));
        assert_eq!(translate_codon(b"NNN"), None);
        assert_eq!(translate_codon(b"AT"), None); // incomplete
    }

    #[test]
    fn test_nt_pos_to_ref_idx_and_site_label_roundtrip() {
        // c.1 (the A of ATG) sits right after the upstream flank.
        assert_eq!(nt_pos_to_ref_idx(1), Some(UPSTREAM_FLANK as usize));
        // c.-1 sits immediately before it; there is no c.0.
        assert_eq!(nt_pos_to_ref_idx(-1), Some(UPSTREAM_FLANK as usize - 1));
        assert_eq!(nt_pos_to_ref_idx(103), Some(UPSTREAM_FLANK as usize + 102));

        let nt_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: nt_pos_to_ref_idx(-11).unwrap(),
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: None,
            },
            resistance_alts: BTreeMap::new(),
        };
        assert_eq!(nt_call.site_label(), "c.-11A>?");

        let nt_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: nt_pos_to_ref_idx(103).unwrap(),
            kind: PncaCallKind::Nucleotide {
                wt_base: b'C',
                query_base: None,
            },
            resistance_alts: BTreeMap::new(),
        };
        assert_eq!(nt_call.site_label(), "c.103C>?");

        // With a known alt base.
        let nt_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: nt_pos_to_ref_idx(-11).unwrap(),
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: Some(b'C'),
            },
            resistance_alts: BTreeMap::new(),
        };
        assert_eq!(nt_call.site_label(), "c.-11A>C");

        // Codon label.
        let codon_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: codon_to_ref_idx(102).unwrap(),
            kind: PncaCallKind::Codon {
                codon: 102,
                wt_aa: "Ala".to_string(),
                query_aa: Some("Pro".to_string()),
                query_bases: Some("CCG".to_string()),
            },
            resistance_alts: BTreeMap::new(),
        };
        assert_eq!(codon_call.site_label(), "p.Ala102Pro");
    }

    #[test]
    fn test_codon_to_ref_idx() {
        // Codon 1 is the start codon, sitting right after the flank.
        assert_eq!(codon_to_ref_idx(1), Some(UPSTREAM_FLANK as usize));
        // Codon 2 starts 3 bases later.
        assert_eq!(codon_to_ref_idx(2), Some(UPSTREAM_FLANK as usize + 3));
    }

    #[test]
    fn test_parse_pnca_resistance_snps() {
        let csv = "Gene,Mutation,type,drug,original_mutation,confidence,source,comment\n\
                    pncA,c.-11A>C,drug_resistance,pyrazinamide,c.-11A>C,Assoc w R,WHO catalogue v2,\n\
                    pncA,p.Ala102Pro,drug_resistance,pyrazinamide,p.Ala102Pro,Assoc w R,WHO catalogue v2,\n\
                    pncA,p.Ala102fs,drug_resistance,pyrazinamide,p.Ala102fs,Assoc w R,WHO catalogue v2,\n\
                    pncA,c.-744_492del,drug_resistance,pyrazinamide,c.-744_492del,,tbdb,\n\
                    rrs,n.1473T>C,drug_resistance,amikacin,n.1473T>C,Assoc w R,WHO catalogue v2,\n";
        let (nt_map, aa_map) = parse_pnca_resistance_snps(csv, &PNCA_H37RV);

        // c.-11A>C parsed as a nucleotide SNP.
        assert_eq!(nt_map.len(), 1);
        let (wt, alts) = &nt_map[&-11];
        assert_eq!(*wt, b'A');
        assert!(alts.contains_key(&b'C'));

        // p.Ala102Pro parsed as a codon call; the unpositioned frameshift and large deletion,
        // and the non-pncA row, are all skipped.
        assert_eq!(aa_map.len(), 1);
        let (wt_aa, alts) = &aa_map[&102];
        assert_eq!(wt_aa, "Ala");
        assert!(alts.contains_key("Pro"));
    }

    #[test]
    fn test_is_susceptible_pnca() {
        // No calls at all â†’ unknown (nothing was covered).
        assert_eq!(is_susceptible_pnca(&[]), None);

        let resistance_alts = || {
            BTreeMap::from([(
                "C".to_string(),
                (vec!["pyrazinamide".to_string()], "Assoc w R".to_string()),
            )])
        };

        // A site that the read simply didn't cover â†’ unknown, same as no calls at all.
        let uncovered_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: 0,
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: None,
            },
            resistance_alts: resistance_alts(),
        };
        assert_eq!(is_susceptible_pnca(&[uncovered_call]), None);

        // Wildtype observed â†’ susceptible. A fully wildtype pncA read is real evidence of
        // susceptibility, not an absence of information.
        let wt_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: 0,
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: Some(b'A'),
            },
            resistance_alts: resistance_alts(),
        };
        assert_eq!(
            is_susceptible_pnca(std::slice::from_ref(&wt_call)),
            Some(true)
        );

        // Strong resistance evidence observed â†’ resistant, even alongside wildtype calls
        // elsewhere (the strongest evidence wins).
        let resistant_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: 0,
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: Some(b'C'),
            },
            resistance_alts: resistance_alts(),
        };
        assert_eq!(
            is_susceptible_pnca(&[wt_call.clone(), resistant_call]),
            Some(false)
        );

        // Weak/uncertain catalogue entry â†’ unknown (not enough to call susceptible or resistant).
        let uncertain_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: 0,
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: Some(b'G'),
            },
            resistance_alts: BTreeMap::from([(
                "G".to_string(),
                (
                    vec!["pyrazinamide".to_string()],
                    "Uncertain significance".to_string(),
                ),
            )]),
        };
        assert_eq!(is_susceptible_pnca(&[uncertain_call]), None);

        // A non-wildtype allele with no catalogue entry at all â†’ uncatalogued, unknown.
        let uncatalogued_call = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: 0,
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: Some(b'T'),
            },
            resistance_alts: resistance_alts(),
        };
        assert_eq!(is_susceptible_pnca(&[uncatalogued_call]), None);
    }

    #[test]
    fn test_identify_sequence_pnca_perfect_match() {
        // Aligning the H37Rv reference against the whole database should return one hit per
        // reference: the three NCBI complex members (H37Rv, bovis AF2122/97, canettii) and
        // every pncA-Ber amplicon, with NCBI H37Rv itself sorted first at 100% identity and
        // the complex's own amplicon the best of the GTDB side.
        let (_, _, refseq) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        let hits = identify_sequence_pnca(&refseq);
        let per_source = |source| hits.iter().filter(|h| h.source == source).count();
        assert_eq!(per_source(RefSource::Ncbi), 3);
        assert_eq!(per_source(RefSource::Gtdb), 323);
        let hit = &hits[0];
        assert_eq!(hit.source, RefSource::Ncbi);
        assert_eq!(hit.accession, "NC_000962.3:c2289291-2288681");
        assert!(hit.identity > 99.0);
        assert!(!hit.is_reverse);
        assert!(!hit.pnca_snp_calls.is_empty());

        let gtdb = &hits[3];
        assert_eq!(gtdb.source, RefSource::Gtdb);
        assert_eq!(gtdb.accession, "GCF_000195955.2");
        assert_eq!(gtdb.description, "Mycobacterium tuberculosis");
        assert!(gtdb.identity > 99.0);
        assert!(gtdb.pnca_snp_calls.is_empty());
    }

    /// H37Rv reference (50 bp promoter flank + CDS) and the verdict and non-empty calls of its
    /// best hit after `edit`.
    fn call_edited(edit: impl Fn(&mut Vec<u8>)) -> (Option<bool>, Vec<(String, String)>) {
        call_read(&edited(edit))
    }

    /// The H37Rv reference (50 bp promoter flank + CDS) after `edit`.
    fn edited(edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let (_, _, mut read) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        edit(&mut read);
        read
    }

    /// The verdict and non-empty calls of `read`'s best hit.
    fn call_read(read: &[u8]) -> (Option<bool>, Vec<(String, String)>) {
        let calls = identify_sequence_pnca(read).swap_remove(0).pnca_snp_calls;
        let tagged = calls
            .iter()
            .filter(|c| !c.call_tag().is_empty())
            .map(|c| (c.site_label(), c.call_tag()))
            .collect();
        (is_susceptible_pnca(&calls), tagged)
    }

    /// 0-based reference index of `c.` position `c_pos`.
    fn at(c_pos: isize) -> usize {
        nt_pos_to_ref_idx(c_pos).unwrap()
    }

    #[test]
    fn wildtype_read_is_susceptible() {
        assert_eq!(call_edited(|_| {}), (Some(true), vec![]));
    }

    /// Replaces codon 1 (`c.1..c.3`) with `codon`.
    fn start_codon(codon: &[u8; 3]) -> impl Fn(&mut Vec<u8>) + use<'_> {
        move |r: &mut Vec<u8>| r[at(1)..at(1) + 3].copy_from_slice(codon)
    }

    #[test]
    fn an_alternative_start_codon_stays_susceptible() {
        // GTG starts a third of the H37Rv proteins, so ATG -> GTG is no loss of function —
        // and the read must keep its susceptible verdict, not fall to "no verdict" through the
        // catalogued `c.1` and `c.3` sites.
        let (verdict, calls) = call_edited(start_codon(b"GTG"));
        assert_eq!(verdict, Some(true), "{calls:?}");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, "p.Met1Val");
        assert!(
            calls[0].1.contains("alternative start codon GTG"),
            "{}",
            calls[0].1
        );
    }

    #[test]
    fn a_lost_start_codon_is_resistant() {
        // ATG -> AGG (Arg): no start codon, and no catalogue row names `c.2A>G`, so the
        // loss-of-function class stands.
        let (verdict, calls) = call_edited(start_codon(b"AGG"));
        assert_eq!(verdict, Some(false), "{calls:?}");
        assert!(
            calls.iter().any(|(site, tag)| site == "p.Met1Arg"
                && tag.contains("start codon lost")
                && tag.contains("pyrazinamide")),
            "{calls:?}"
        );
    }

    #[test]
    fn a_catalogued_not_associated_base_beats_the_start_lost_class() {
        // `c.3G>A` makes ATA, which starts nothing — but WHO grades that exact row
        // "Not assoc w R - Interim", and a row naming the base is more specific than a class
        // covering the gene. So no resistant verdict.
        let (verdict, calls) = call_edited(start_codon(b"ATA"));
        assert!(
            calls
                .iter()
                .all(|(_, tag)| !tag.contains("start codon lost")),
            "{calls:?}"
        );
        // The graded base also spares the derived codon change the doubt of an uncatalogued
        // missense, so the read keeps its susceptible verdict.
        assert_eq!(verdict, Some(true), "{calls:?}");
        assert!(
            calls.iter().any(|(site, tag)| site == "c.3G>A"
                && tag.contains("Not assoc w R")
                && tag.contains("pyrazinamide")),
            "{calls:?}"
        );
    }

    #[test]
    fn an_uncovered_site_withholds_the_verdict_only_when_it_is_graded() {
        // A site the read never reached can only have changed the verdict if one of its alleles
        // is graded strongly enough to make a read resistant. An uncovered site whose strongest
        // allele is "Uncertain significance" could not have, so it must not cost the verdict.
        let site = |confidence: &str| PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: 0,
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: None,
            },
            resistance_alts: BTreeMap::from([(
                "C".to_string(),
                (vec!["pyrazinamide".to_string()], confidence.to_string()),
            )]),
        };
        let wt = PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: 1,
            kind: PncaCallKind::Nucleotide {
                wt_base: b'A',
                query_base: Some(b'A'),
            },
            resistance_alts: BTreeMap::from([(
                "C".to_string(),
                (vec!["pyrazinamide".to_string()], "Assoc w R".to_string()),
            )]),
        };
        for ungraded in ["Uncertain significance", "Not assoc w R - Interim"] {
            assert_eq!(
                is_susceptible_pnca(&[wt.clone(), site(ungraded)]),
                Some(true),
                "{ungraded}"
            );
        }
        for graded in ["Assoc w R", "Assoc w R - Interim"] {
            assert_eq!(
                is_susceptible_pnca(&[wt.clone(), site(graded)]),
                None,
                "{graded}"
            );
        }
        // An uncovered ungraded site is no evidence of its own: without a covered wild-type
        // site there is still nothing to call.
        assert_eq!(is_susceptible_pnca(&[site("Uncertain significance")]), None);
    }

    #[test]
    fn a_read_two_ungraded_sites_short_is_still_susceptible() {
        // The pncA-Ber forward read ends at reference 596 of the 611-base called region, in
        // front of codon 183 ("Uncertain significance") and `c.560` ("Not assoc w R - Interim")
        // and of no graded site at all. On the laboratory set this is the largest class of pncA
        // reads; before `ANALYSIS_VERSION` 98 all of them went without a verdict
        // (`tickets/mtbc-assays/14`).
        let read = edited(|_| {});
        let calls = identify_sequence_pnca(&read[..596])
            .swap_remove(0)
            .pnca_snp_calls;
        let sites = PncaSusceptibilityCalls {
            snp_calls: calls.clone(),
            ..Default::default()
        };
        assert_eq!(
            sites.catalogue_sites_read(),
            (189, 191),
            "the class is two listed sites short"
        );
        assert!(
            calls.iter().all(|c| c.call_tag().is_empty()),
            "a wild-type read carries no findings"
        );
        assert_eq!(is_susceptible_pnca(&calls), Some(true));
        // And the sites it missed are named, since the verdict does not rest on them.
        assert_eq!(sites.ungraded_sites_missed(), ["p.Val183?", "c.560G>?"]);
    }

    #[test]
    fn catalogue_sites_read_counts_covered_sites() {
        let sites_read = |read: &[u8]| {
            PncaSusceptibilityCalls {
                snp_calls: identify_sequence_pnca(read).swap_remove(0).pnca_snp_calls,
                is_susceptible: None,
                ..Default::default()
            }
            .catalogue_sites_read()
        };
        let full = edited(|_| {});
        let (read, listed) = sites_read(&full);
        assert!(listed > 0);
        assert_eq!(read, listed, "a full wild-type read covers every site");

        let (read, partial_listed) = sites_read(&full[..300]);
        assert_eq!(partial_listed, listed);
        assert!(0 < read && read < listed, "{read} of {listed}");
    }

    #[test]
    fn unlisted_indels_give_no_verdict() {
        type Edit = fn(&mut Vec<u8>);
        let cases: [(Edit, &str); 2] = [
            (
                |s| {
                    s.drain(at(7)..at(10));
                },
                "in-frame indel (not assessed)",
            ),
            (
                |s| {
                    s.remove(at(-20));
                },
                "promoter indel (not assessed)",
            ),
        ];
        for (edit, tag) in cases {
            let (verdict, calls) = call_edited(edit);
            assert_eq!(verdict, None, "{tag}: {calls:?}");
            assert!(calls.iter().any(|(_, t)| t == tag), "{tag}: {calls:?}");
        }
    }

    #[test]
    fn an_unlisted_frameshift_is_a_loss_of_function() {
        // There is no `p.Met1fs` row, but the catalogue grades `frameshift_variant` "Assoc w R"
        // for the whole gene, so a frameshift it doesn't name is resistant all the same.
        type Edit = fn(&mut Vec<u8>);
        let cases: [Edit; 2] = [
            |s| {
                s.remove(at(2));
            },
            |s| s.insert(at(4), b'G'),
        ];
        for edit in cases {
            let (verdict, calls) = call_edited(edit);
            assert_eq!(verdict, Some(false), "{calls:?}");
            assert!(
                calls
                    .iter()
                    .any(|(_, t)| t == "(pyrazinamide, Assoc w R, loss of function: frameshift)"),
                "{calls:?}"
            );
        }
    }

    /// Catalogue name and confidence of the matched indel, in the tag form.
    fn matched(drugs_confidence: &str, name: &str) -> String {
        format!("(pyrazinamide, {drugs_confidence}, catalogue {name})")
    }

    #[test]
    fn listed_indels_are_resistant() {
        type Edit = fn(&mut Vec<u8>);
        let cases: [(Edit, &str, &str); 4] = [
            (
                |s| {
                    s.remove(at(151));
                },
                "Assoc w R - Interim",
                "p.His51fs",
            ),
            // Codons 127–129.
            (
                |s| {
                    s.drain(at(379)..at(388));
                },
                "Assoc w R",
                "p.Glu127_Asp129del",
            ),
            // Codons 63–67 replaced by one Glu.
            (
                |s| {
                    s.splice(at(187)..at(202), *b"GAG");
                },
                "Assoc w R - Interim",
                "p.Asp63_Ser67delinsGlu",
            ),
            (
                |s| {
                    s.remove(at(-5));
                },
                "Assoc w R",
                "c.-5delG",
            ),
        ];
        for (edit, confidence, name) in cases {
            let (verdict, calls) = call_edited(edit);
            let tag = matched(confidence, name);
            assert!(calls.iter().any(|(_, t)| *t == tag), "{name}: {calls:?}");
            assert_eq!(verdict, Some(false), "{name}: {calls:?}");
        }
    }

    #[test]
    fn matched_indel_survives_serde() {
        let (_, _, mut read) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        read.remove(at(151));
        let calls = identify_sequence_pnca(&read).swap_remove(0).pnca_snp_calls;
        let json = serde_json::to_string(&calls).unwrap();
        let back: Vec<PncaSnpCall> = serde_json::from_str(&json).unwrap();
        assert_eq!(is_susceptible_pnca(&back), Some(false));
        for (a, b) in calls.iter().zip(&back) {
            assert_eq!(a.call_tag(), b.call_tag());
        }
    }

    /// Every resistance-graded frameshift and in-frame deletion row can be produced by the
    /// naming functions from a change to H37Rv, so its residues agree with the reference.
    #[test]
    fn graded_catalogue_indels_are_nameable() {
        static DEL_RE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^p\.[A-Za-z]{3}(\d+)(?:_[A-Za-z]{3}(\d+))?del$").unwrap()
        });
        static FS_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^p\.[A-Za-z]{3}(\d+)fs$").unwrap());
        let (_, _, reference) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        let mut checked = 0;
        for (name, (_, confidence)) in CATALOGUE.indels.iter() {
            if confidence_rank(confidence) >= 2 {
                continue;
            }
            if let Some(caps) = FS_RE.captures(name) {
                let codon: usize = caps[1].parse().unwrap();
                // A deletion of one or two bases, or an inserted base, in or just before this
                // codon. In a run like codon 83 (CCC) a single deletion keeps the residue.
                let first = codon_to_ref_idx(codon).unwrap() - 3;
                let found = (first..first + 6).any(|pos| {
                    let edits = [(1, None), (2, None)]
                        .into_iter()
                        .chain(b"ACGT".iter().map(|&base| (0, Some(base))));
                    edits.into_iter().any(|(deleted, inserted)| {
                        let mut mutant = reference.clone();
                        mutant.splice(pos..pos + deleted, inserted);
                        catalogue_cds::frameshift_name(&reference, &mutant, SPEC.flank).as_ref()
                            == Some(name)
                    })
                });
                assert!(found, "{name}");
                checked += 1;
            } else if let Some(caps) = DEL_RE.captures(name) {
                let from: usize = caps[1].parse().unwrap();
                let to: usize = caps.get(2).map_or(from, |m| m.as_str().parse().unwrap());
                let mut mutant = reference.clone();
                mutant.drain(codon_to_ref_idx(from).unwrap()..codon_to_ref_idx(to + 1).unwrap());
                assert_eq!(
                    catalogue_cds::in_frame_name(&reference, &mutant, SPEC.flank).as_ref(),
                    Some(name)
                );
                checked += 1;
            }
        }
        assert!(checked >= 100, "only {checked} rows checked");
    }

    #[test]
    fn unlisted_changes_give_no_verdict() {
        let (nt_map, aa_map) = (&CATALOGUE.nt, &CATALOGUE.aa);
        let (_, _, h37rv) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        // The first codon, after the start codon, that the catalogue doesn't list and that one
        // base change turns into another amino acid.
        let change = |want_stop: bool| {
            (2..=186)
                .filter(|codon| !aa_map.contains_key(codon))
                .find_map(|codon| {
                    let start = codon_to_ref_idx(codon)?;
                    let wt = translate_codon(&h37rv[start..start + 3])?;
                    (start..start + 3).find_map(|pos| {
                        b"ACGT".iter().find_map(|&base| {
                            let mut codon_bases = h37rv[start..start + 3].to_vec();
                            codon_bases[pos - start] = base;
                            let aa = translate_codon(&codon_bases)?;
                            let c_pos = ref_idx_to_nt_pos(pos)?;
                            (aa != wt && (aa == "*") == want_stop && !nt_map.contains_key(&c_pos))
                                .then_some((pos, base))
                        })
                    })
                })
                .expect("an unlisted codon")
        };
        let promoter = (0..UPSTREAM_FLANK as usize)
            .find(|&i| !nt_map.contains_key(&ref_idx_to_nt_pos(i).unwrap()))
            .map(|i| (i, if h37rv[i] == b'A' { b'C' } else { b'A' }))
            .expect("an unlisted promoter position");
        for ((pos, base), tag) in [
            (change(false), "(mutation, untested)"),
            ((change(false).0, b'N'), "unresolved codon (check read)"),
            (promoter, "(mutation, untested)"),
        ] {
            let (verdict, calls) = call_edited(|s| s[pos] = base);
            assert_eq!(verdict, None, "{tag}: {calls:?}");
            assert!(
                calls.iter().any(|(_, t)| t.ends_with(tag)),
                "{tag}: {calls:?}"
            );
        }

        // A premature stop at a codon the catalogue doesn't list is a loss of function, which
        // it does grade, for the whole gene.
        let (pos, base) = change(true);
        let (verdict, calls) = call_edited(|s| s[pos] = base);
        assert_eq!(verdict, Some(false), "{calls:?}");
        assert!(
            calls
                .iter()
                .any(|(_, t)| t == "(pyrazinamide, Assoc w R, loss of function: premature stop)"),
            "{calls:?}"
        );
    }

    #[test]
    fn synonymous_change_stays_susceptible() {
        let (nt_map, aa_map) = (&CATALOGUE.nt, &CATALOGUE.aa);
        let (_, _, h37rv) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        // Third codon position of an unlisted codon, changed without changing the amino acid.
        let (pos, base) = (2..=186)
            .filter(|codon| !aa_map.contains_key(codon))
            .find_map(|codon| {
                let start = codon_to_ref_idx(codon)?;
                let pos = start + 2;
                let c_pos = ref_idx_to_nt_pos(pos)?;
                b"ACGT".iter().find_map(|&base| {
                    let mut bases = h37rv[start..start + 3].to_vec();
                    bases[2] = base;
                    (!nt_map.contains_key(&c_pos)
                        && base != h37rv[pos].to_ascii_uppercase()
                        && translate_codon(&bases) == translate_codon(&h37rv[start..start + 3]))
                    .then_some((pos, base))
                })
            })
            .expect("a synonymous change");
        assert_eq!(call_edited(|s| s[pos] = base), (Some(true), vec![]));
    }

    #[test]
    fn indel_labels() {
        let call = |c_pos, deletion, bases: &str| PncaSnpCall {
            gene: CdsGene::PncA,
            ref_pos: at(c_pos),
            kind: PncaCallKind::Indel {
                deletion,
                bases: bases.to_string(),
                catalogue: None,
                trace: catalogue_cds::GapTrace::Unchecked,
            },
            resistance_alts: BTreeMap::new(),
        };
        assert_eq!(call(151, true, "A").site_label(), "c.151del");
        assert_eq!(call(151, true, "ACG").site_label(), "c.151_153del");
        assert_eq!(call(151, false, "TT").site_label(), "c.150_151insTT");
        assert_eq!(call(-20, true, "A").site_label(), "c.-20del");
    }

    #[test]
    fn resistance_substitution_wins_over_frameshift() {
        let (verdict, calls) = call_edited(|s| {
            // c.-11A>G ("Assoc w R") plus a frameshift further downstream.
            s[at(-11)] = b'G';
            s.remove(at(151));
        });
        assert_eq!(verdict, Some(false), "{calls:?}");
    }

    #[test]
    fn other_complex_references_have_no_indels() {
        for (_, name, read) in parse_multi_fasta(REF_PNCA) {
            let calls = identify_sequence_pnca(&read).swap_remove(0).pnca_snp_calls;
            assert!(
                !calls
                    .iter()
                    .any(|c| matches!(c.kind, PncaCallKind::Indel { .. })),
                "{name}"
            );
        }
    }

    #[test]
    fn ref_idx_to_nt_pos_inverts_nt_pos_to_ref_idx() {
        for c_pos in [-50, -11, -1, 1, 2, 300, 561] {
            let idx = nt_pos_to_ref_idx(c_pos).unwrap();
            assert_eq!(ref_idx_to_nt_pos(idx), Some(c_pos), "c.{c_pos}");
        }
    }

    #[test]
    fn serde_round_trip_restores_catalogue_alts() {
        let (_, _, refseq) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        let calls = identify_sequence_pnca(&refseq)
            .swap_remove(0)
            .pnca_snp_calls;
        assert!(calls.iter().any(|c| !c.resistance_alts.is_empty()));

        let json = serde_json::to_string(&calls).unwrap();
        assert!(
            !json.contains("resistance_alts"),
            "catalogue copy not stored"
        );
        let back: Vec<PncaSnpCall> = serde_json::from_str(&json).unwrap();

        assert_eq!(back.len(), calls.len());
        for (a, b) in calls.iter().zip(&back) {
            assert_eq!(a.ref_pos, b.ref_pos);
            assert_eq!(
                a.resistance_alts,
                b.resistance_alts,
                "site {}",
                a.site_label()
            );
            assert_eq!(a.call_tag(), b.call_tag());
        }
        assert_eq!(is_susceptible_pnca(&calls), is_susceptible_pnca(&back));
    }

    #[test]
    fn deserializes_records_that_still_carry_resistance_alts() {
        let old = r#"{"ref_pos":11,"kind":{"Nucleotide":{"wt_base":67,"query_base":67}},
                      "resistance_alts":{"T":[["pyrazinamide"],"Uncertain significance"]}}"#;
        let call: PncaSnpCall = serde_json::from_str(old).unwrap();
        assert_eq!(call.ref_pos, 11);
        assert_eq!(
            call.resistance_alts,
            catalogue_cds::catalogue_alts(CdsGene::PncA, 11, &call.kind),
            "taken from the catalogue, not the stored copy"
        );
    }

    /// A single-base change at a catalogued codon that gives an alt of the wanted confidence
    /// rank: `(reference index, base, alt amino acid)`.
    fn codon_change(want: impl Fn(u8) -> bool) -> (usize, u8, String) {
        let aa_map = &CATALOGUE.aa;
        let h37rv = &*PNCA_H37RV;
        aa_map
            .iter()
            .find_map(|(&codon, (_, alts))| {
                let start = codon_to_ref_idx(codon)?;
                (start..start + 3).find_map(|pos| {
                    b"ACGT".iter().find_map(|&base| {
                        let mut bases = h37rv[start..start + 3].to_vec();
                        bases[pos - start] = base;
                        let aa = translate_codon(&bases)?;
                        let (_, conf) = alts.get(aa)?;
                        want(confidence_rank(conf)).then(|| (pos, base, aa.to_string()))
                    })
                })
            })
            .expect("a catalogued codon change")
    }

    #[test]
    fn mixed_codons_translate_to_every_amino_acid() {
        assert_eq!(translate_read_codon(b"CAC"), "His");
        assert_eq!(translate_read_codon(b"CMC"), "His/Pro");
        assert_eq!(translate_read_codon(b"CAY"), "His");
        assert_eq!(translate_read_codon(b"CAN"), UNRESOLVED_AA);
    }

    #[test]
    fn mixed_basecall_at_a_resistance_codon_is_resistant() {
        let (pos, base, alt) = codon_change(|rank| rank < 2);
        let wt = PNCA_H37RV[pos];
        let read = edited(|s| s[pos] = iupac_pair(wt, base));
        for read in [read.clone(), reverse_complement(&read)] {
            let (verdict, tagged) = call_read(&read);
            assert_eq!(verdict, Some(false));
            assert_eq!(tagged.len(), 1, "{tagged:?}");
            let (label, tag) = &tagged[0];
            assert!(label.contains(&alt) && label.contains('/'), "{label}");
            let calls = PncaSusceptibilityCalls {
                snp_calls: identify_sequence_pnca(&read)[0].pnca_snp_calls.clone(),
                is_susceptible: verdict,
                ..Default::default()
            };
            assert!(calls.warning().is_some());
            assert!(tag.contains("(mixed; pyrazinamide"), "{tag}");
        }
    }

    #[test]
    fn mixed_basecall_at_a_resistance_nucleotide_is_resistant() {
        let nt_map = &CATALOGUE.nt;
        let (pos, wt, alt) = nt_map
            .iter()
            .find_map(|(&c_pos, (wt, alts))| {
                let (&alt, _) = alts
                    .iter()
                    .find(|(_, (_, conf))| confidence_rank(conf) < 2)?;
                Some((at(c_pos), *wt, alt))
            })
            .expect("a catalogued resistance nucleotide");
        let code = iupac_pair(wt, alt);
        let read = edited(|s| s[pos] = code);
        let mut bases = [wt as char, alt as char];
        bases.sort_unstable();
        for read in [read.clone(), reverse_complement(&read)] {
            let (verdict, tagged) = call_read(&read);
            assert_eq!(verdict, Some(false));
            let tag = &tagged[0].1;
            assert!(
                tag.starts_with(&format!(
                    "{} (mixed {}/{}; pyrazinamide",
                    code as char, bases[0], bases[1]
                )),
                "{tag}"
            );
        }
    }

    #[test]
    fn unresolved_bases_are_shown_and_give_no_verdict() {
        // A catalogued codon with an `N`: shown, not hidden as uncovered.
        let (pos, _, _) = codon_change(|rank| rank < 2);
        let (verdict, tagged) = call_edited(|s| s[pos] = b'N');
        assert_eq!(verdict, None);
        assert_eq!(tagged.len(), 1, "{tagged:?}");
        assert_eq!(tagged[0].1, "unresolved codon (check read)");
        assert!(tagged[0].0.ends_with('?'), "{tagged:?}");

        // A catalogued nucleotide with an `N`.
        let nt_map = &CATALOGUE.nt;
        let c_pos = *nt_map.keys().next().unwrap();
        let (verdict, tagged) = call_edited(|s| s[at(c_pos)] = b'N');
        assert_eq!(verdict, None);
        assert_eq!(
            tagged,
            [(
                format!("c.{c_pos}{}>N", nt_map[&c_pos].0 as char),
                "N (unresolved base, check read)".to_string()
            )]
        );
    }

    #[test]
    fn neutral_catalogued_variant_stays_susceptible() {
        let (pos, base, _) = codon_change(|rank| rank == 3 || rank == 4);
        let (verdict, tagged) = call_edited(|s| s[pos] = base);
        assert_eq!(verdict, Some(true), "{tagged:?}");
        assert_eq!(tagged.len(), 1, "{tagged:?}");
        assert!(tagged[0].1.contains("Not assoc w R"), "{tagged:?}");
        // An uncertain-significance one still gives no verdict.
        let (pos, base, _) = codon_change(|rank| rank == 2);
        assert_eq!(call_edited(|s| s[pos] = base).0, None);
    }

    #[test]
    fn lowercase_read_is_read_like_uppercase() {
        assert_eq!(
            call_edited(|s| s.make_ascii_lowercase()),
            (Some(true), vec![])
        );
        let (pos, base, _) = codon_change(|rank| rank < 2);
        let (verdict, _) = call_edited(|s| {
            s[pos] = base;
            s.make_ascii_lowercase();
        });
        assert_eq!(verdict, Some(false));
    }

    #[test]
    fn catalogue_rows_that_do_not_fit_h37rv_are_skipped() {
        let h37rv = &*PNCA_H37RV;
        let wt_11 = h37rv[at(-11)];
        let wrong = b"ACGT".iter().copied().find(|&b| b != wt_11).unwrap();
        let other = b"ACGT"
            .iter()
            .copied()
            .find(|&b| b != wt_11 && b != wrong)
            .unwrap();
        let csv = format!(
            "Gene,Mutation,type,drug,original_mutation,confidence,source,comment\n\
             pncA,c.-11{}>{},x,pyrazinamide,,Assoc w R,,\n\
             pncA,c.-90A>G,x,pyrazinamide,,Assoc w R,,\n\
             pncA,p.Trp102Pro,x,pyrazinamide,,Assoc w R,,\n\
             pncA,p.Ala102Pro,x,pyrazinamide,,Assoc w R,,\n",
            wrong as char, other as char
        );
        let (nt_map, aa_map) = parse_pnca_resistance_snps(&csv, h37rv);
        assert!(nt_map.is_empty(), "wrong wild type and outside the flank");
        assert_eq!(aa_map.keys().collect::<Vec<_>>(), [&102]);
        assert_eq!(aa_map[&102].0, "Ala");
    }

    /// The pool's own pncA-Ber entries that are not the complex: the off-target products a
    /// contaminated read can match. Read off [`PNCA_REFS`] rather than filtered out of
    /// [`REF_AMPLICON_PNCA`] again, so the test cannot drift from what [`ref_pool`] keeps.
    fn off_target_amplicons() -> Vec<&'static RefEntry> {
        PNCA_REFS
            .iter()
            .filter(|e| e.origin.source() == RefSource::Gtdb && !is_mtbc(&e.description))
            .collect()
    }

    /// A read of an off-target pncA-Ber product must reach the contamination check and name the
    /// organism it matches. The pool used to hold only the complex, so
    /// [`crate::batch::not_mtbc`]'s "first tied hit that isn't the complex" fallback could only
    /// ever return the complex itself: the warning named *M. tuberculosis* as the best
    /// non-complex match of a read that is not the complex at all.
    #[test]
    fn an_off_target_read_names_its_own_organism_and_not_the_complex() {
        let amplicons = off_target_amplicons();
        // One of another genus and one of a non-complex mycobacterium: the first is named
        // "Nocardia sp." like every hit outside the Mycobacteriaceae
        // ([`crate::display_description`]), the second by its species.
        let cases: Vec<&RefEntry> = ["Nocardia ", "Mycobacterium "]
            .iter()
            .map(|genus| {
                *amplicons
                    .iter()
                    .find(|e| e.description.starts_with(genus))
                    .unwrap_or_else(|| panic!("the pncA pool has {genus}entries"))
            })
            .collect();
        for entry in cases {
            let desc = &entry.description;
            let hits = identify_sequence_pnca(&entry.sequence);
            let not_mtbc = crate::batch::not_mtbc(Some(crate::Ab1Gene::PncA), &hits)
                .expect("an off-target product is not the complex");
            // The read is a copy of a pool entry, so it matches that entry exactly.
            assert_eq!(
                not_mtbc.best,
                crate::display_description(desc),
                "for a {desc} read; best hits {:?}",
                hits.iter()
                    .map(|h| (h.description.clone(), h.identity))
                    .take(3)
                    .collect::<Vec<_>>()
            );
            // Only the NCBI references carry calls, whatever the read matches.
            assert!(
                hits.iter()
                    .filter(|h| h.source == RefSource::Gtdb)
                    .all(|h| h.pnca_snp_calls.is_empty())
            );
        }
    }

    /// A complex read keeps the H37Rv hit on top and is not the contamination case, so widening
    /// the GTDB side changed nothing for the reads the assay is for.
    #[test]
    fn a_complex_read_is_unaffected_by_the_wider_pool() {
        let (_, _, h37rv) = parse_multi_fasta(REF_PNCA).into_iter().next().unwrap();
        let hits = identify_sequence_pnca(&h37rv);
        assert_eq!(hits[0].source, RefSource::Ncbi);
        assert!(hits[0].identity > 99.0, "{}", hits[0].identity);
        assert_eq!(
            crate::batch::not_mtbc(Some(crate::Ab1Gene::PncA), &hits),
            None
        );
        let best_gtdb = hits
            .iter()
            .find(|h| h.source == RefSource::Gtdb)
            .expect("the amplicons are in the pool");
        assert!(
            is_mtbc(&best_gtdb.description),
            "{:?}",
            best_gtdb.description
        );
    }
}
