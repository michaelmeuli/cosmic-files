//! One identification per sample: the reads of a lab number (several genes, cultures, direct
//! detection, repeats) combined as the lab's algorithm for positive cultures does it
//! (Arbeitshandbuch Mykobakteriologie, `ahb_32-50103-15_algorithmus-positive-Kultur`).
//!
//! # Units
//!
//! The file name tells where a read was amplified from ([`ab1_origin`]):
//!
//! - `LC<n>`: a culture of the sample (LightCycler differentiation of cultures, 32.43522);
//! - `MTB`, `MTB<n>`: direct detection from the clinical material (32.43325);
//! - no tag: the refining genes (rpoB, erm(41), hsp65, 16S 3' end, the *M. tuberculosis*
//!   genes) and untagged 16S reads.
//!
//! The number after `LC` doesn't reliably tell cultures apart, so it is not used: every culture
//! read, untagged 16S read and refining read of a sample forms one culture unit, and the direct
//! detection reads form a second unit.
//!
//! # Calls
//!
//! A species call ([`SampleSusceptibilityRecord::species`], else the GTDB one) is read as a set
//! of candidate taxa ([`Taxon`]): a group label ("M. kansasii complex") stands for every species
//! of the group, a tie ("Mycobacterium gastri/kansasii") for each tied species, "Genus sp." for
//! the genus. Reads are combined by intersecting their sets:
//!
//! 1. the reads of one gene in one unit (forward/reverse, repeats, several cultures): if they
//!    share no taxon, the gene is discordant (a mixed culture, several cultures or
//!    contamination);
//! 2. the genes of one unit: 16S names the group, and as in the algorithm the refining gene names
//!    the species within it (rpoB for the *M. chelonae/abscessus* and *M. fortuitum* complexes,
//!    hsp65 for the *M. kansasii* complex, 16S 3' end for *M. marinum/ulcerans*), so a species
//!    call of 16S is widened to its group when a refining read is there. erm(41) names the
//!    *M. abscessus* subspecies by its alignment only (the deletion of *massiliense*; position 28
//!    is a susceptibility call). Two genes that agree on the species but not on the subspecies
//!    (erm(41) vs rpoB) give the species, flagged: "M. abscessus-Komplex (Diskrepanz zw.
//!    erm(41)- und rpoB-Resultat)". Genes that share no taxon make the unit discordant;
//! 3. the culture unit identifies the sample. Direct detection is compared with it and only
//!    flagged when it differs; it identifies the sample only without any culture read.
//!
//! A discordant sample gets flags and no identification, never a chosen winner: the decision
//! stays with the person who signs the report. A non-mycobacterial culture read next to
//! mycobacterial ones is flagged as a possible contaminant.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use tb_refs::names::{canonical_binomial, canonical_genus};

use crate::fl_in;
use crate::localize::Lang;

use super::ab1_filename::{Ab1Gene, Ab1Origin, RpoBRegion, ab1_origin, mtbc_dst_drug};
use super::batch::{
    NO_SPECIES_ASSAY, NO_SPECIES_MATCH, NO_SPECIES_SPAN_PREFIX, SampleSusceptibilityRecord,
    within_report_age,
};
use super::{
    abscessus_subspecies_desc, ncbi_species_name, species_group, species_group_labels,
    species_group_members,
};

/// The Genus+ control strain of the LightCycler differentiation of cultures (32.43522); a
/// patient sample identified as it is flagged.
const GENUS_CONTROL_SPECIES: &str = "Mycobacterium celatum";

/// One candidate taxon of a call: a genus, a species of it or a subspecies of that.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Taxon {
    /// Genus as GTDB writes it ([`canonical_genus`]: *Mycobacterium* for NCBI's split genera).
    genus: String,
    /// NCBI species ([`ncbi_species_name`]), e.g. "Mycobacterium intracellulare".
    species: Option<String>,
    /// Subspecies epithet, e.g. "chimaera", "massiliense".
    subspecies: Option<String>,
}

impl Taxon {
    fn genus(genus: &str) -> Self {
        Self {
            genus: genus.to_string(),
            species: None,
            subspecies: None,
        }
    }

    /// The taxon both `self` and `other` allow, or `None`. With `ignore_subspecies`, differing
    /// subspecies give the species instead of `None`.
    fn meet(&self, other: &Self, ignore_subspecies: bool) -> Option<Self> {
        if self.genus != other.genus {
            return None;
        }
        let species = match (&self.species, &other.species) {
            (Some(a), Some(b)) if a != b => return None,
            (a, b) => a.clone().or_else(|| b.clone()),
        };
        let subspecies = match (&self.subspecies, &other.subspecies) {
            (Some(a), Some(b)) if a != b => {
                if ignore_subspecies {
                    None
                } else {
                    return None;
                }
            }
            (a, b) => a.clone().or_else(|| b.clone()),
        };
        Some(Self {
            genus: self.genus.clone(),
            species,
            subspecies,
        })
    }

    fn name(&self) -> String {
        match (&self.species, &self.subspecies) {
            (None, _) => format!("{} sp.", self.genus),
            (Some(species), None) => species.clone(),
            (Some(species), Some(subspecies)) => format!("{species} subsp. {subspecies}"),
        }
    }

    /// Label of the species group (e.g. "M. kansasii complex") of the species, if any.
    fn group(&self) -> Option<&'static str> {
        self.species.as_deref().and_then(species_group)
    }

    fn is_mycobacterial(&self) -> bool {
        self.genus == "Mycobacterium"
    }
}

/// A call: the candidate taxa, sorted and without duplicates; never empty.
type Call = Vec<Taxon>;

fn normalized(mut call: Call) -> Call {
    call.sort();
    call.dedup();
    call
}

/// Every taxon both calls allow ([`Taxon::meet`]); empty if they share none.
fn meet(a: &[Taxon], b: &[Taxon], ignore_subspecies: bool) -> Call {
    normalized(
        a.iter()
            .flat_map(|x| b.iter().filter_map(move |y| x.meet(y, ignore_subspecies)))
            .collect(),
    )
}

/// `call` with every species of a species group replaced by the whole group: what 16S tells
/// when a refining gene names the species within the group.
fn widened(call: &[Taxon]) -> Call {
    normalized(
        call.iter()
            .flat_map(|t| match t.group().filter(|l| l.starts_with("M. ")) {
                Some(label) => group_taxa(label),
                None => vec![t.clone()],
            })
            .collect(),
    )
}

/// `call` with the species of the *M. tuberculosis* complex replaced by the complex: most genes
/// don't separate its members (GenoType MTBC does).
fn mtbc_widened(call: &[Taxon]) -> Call {
    let Some(mtbc) = species_group("Mycobacterium tuberculosis") else {
        return call.to_vec();
    };
    normalized(
        call.iter()
            .flat_map(|t| {
                if t.group() == Some(mtbc) {
                    group_taxa(mtbc)
                } else {
                    vec![t.clone()]
                }
            })
            .collect(),
    )
}

/// The call as text: one taxon by name, the species of one group by the group label, species of
/// one genus joined by epithet ("Mycobacterium canariasense/goodii"), else the names joined by
/// "/".
fn call_name(call: &[Taxon]) -> String {
    if let [single] = call {
        return single.name();
    }
    let groups: BTreeSet<Option<&str>> = call.iter().map(Taxon::group).collect();
    if let [Some(label)] = groups.into_iter().collect::<Vec<_>>()[..]
        && call
            .iter()
            .all(|t| t.species.is_some() && t.subspecies.is_none())
        && normalized(group_taxa(label)) == call
    {
        return label.to_string();
    }
    let genera: BTreeSet<&str> = call.iter().map(|t| t.genus.as_str()).collect();
    if genera.len() == 1 && call.iter().all(|t| t.species.is_some()) {
        let genus = genera.into_iter().next().unwrap_or_default();
        let epithets: Vec<String> = call
            .iter()
            .map(|t| {
                let name = t.name();
                name.strip_prefix(&format!("{genus} "))
                    .unwrap_or(&name)
                    .to_string()
            })
            .collect();
        return format!("{genus} {}", epithets.join("/"));
    }
    call.iter().map(Taxon::name).collect::<Vec<_>>().join("/")
}

/// How specific a call is.
fn call_level(call: &[Taxon]) -> Level {
    match call {
        [t] if t.subspecies.is_some() => Level::Subspecies,
        [t] if t.species.is_some() => Level::Species,
        [_] => Level::Genus,
        _ => {
            let groups: BTreeSet<Option<&str>> = call.iter().map(Taxon::group).collect();
            let genera: BTreeSet<&str> = call.iter().map(|t| t.genus.as_str()).collect();
            if groups.len() == 1 && groups.first().is_some_and(Option::is_some) {
                Level::Complex
            } else if genera.len() == 1 {
                Level::Genus
            } else {
                Level::SeveralGenera
            }
        }
    }
}

/// The taxa of a species group label: its species for a *Mycobacterium* group ("M. …"), the
/// genus for a genus group ("Corynebacterium", "Nocardia").
fn group_taxa(label: &str) -> Call {
    if !label.starts_with("M. ") {
        return vec![Taxon::genus(label)];
    }
    let members = species_group_members(label);
    if members.is_empty() {
        return vec![Taxon::genus("Mycobacterium")];
    }
    members
        .into_iter()
        .map(|species| Taxon {
            genus: "Mycobacterium".to_string(),
            species: Some(species),
            subspecies: None,
        })
        .collect()
}

/// One named taxon of a call: "Genus sp.", a species or a subspecies, in any of the spellings
/// the records use ("M. abscessus subsp. massiliense", "Mycolicibacterium porcinum",
/// "Mycobacterium chimaera").
fn name_taxon(name: &str) -> Option<Taxon> {
    let name = match name.trim().strip_prefix("M. ") {
        Some(rest) => format!("Mycobacterium {rest}"),
        None => name.trim().to_string(),
    };
    let first = name.split_whitespace().next()?;
    let genus = canonical_genus(first.trim_matches(['[', ']'])).to_string();
    if name.ends_with(" sp.") || name.split_whitespace().count() < 2 {
        return Some(Taxon::genus(&genus));
    }
    let binomial = canonical_binomial(&name)?;
    let abscessus_named = name.contains("subsp.")
        || matches!(
            binomial.as_str(),
            "Mycobacterium massiliense" | "Mycobacterium bolletii"
        );
    if abscessus_named && let Some(desc) = abscessus_subspecies_desc(&name) {
        return Some(Taxon {
            genus: "Mycobacterium".to_string(),
            species: Some("Mycobacterium abscessus".to_string()),
            subspecies: desc.rsplit(' ').next().map(str::to_string),
        });
    }
    let species = ncbi_species_name(&name).unwrap_or_else(|| binomial.clone());
    let subspecies = match name.split_once("subsp. ") {
        Some((_, rest)) => rest.split_whitespace().next().map(str::to_string),
        // A former species name of a subspecies ("Mycobacterium chimaera").
        None if species != binomial => binomial.rsplit(' ').next().map(str::to_string),
        None => None,
    };
    Some(Taxon {
        genus: species
            .split_whitespace()
            .next()
            .map_or(genus, str::to_string),
        species: Some(species),
        subspecies,
    })
}

/// The candidate taxa of a record's species call, or `None` when it names nothing (no call, a
/// best hit below 96 %, no long alignment, an assay that doesn't identify, a 16S 3'-end read
/// that is not diagnostic).
fn parse_call(call: &str) -> Option<Call> {
    let call = call.trim();
    if call.is_empty()
        || call == NO_SPECIES_MATCH
        || call == NO_SPECIES_ASSAY
        || call.starts_with(NO_SPECIES_SPAN_PREFIX)
        || call.starts_with("not diagnostic")
    {
        return None;
    }
    let labels = species_group_labels();
    let mut taxa = Vec::new();
    let mut genus: Option<String> = None;
    let mut rest = call;
    while !rest.is_empty() {
        // Labels may contain "/" ("M. chelonae/abscessus complex"), so they are matched whole.
        if let Some(label) = labels.iter().find(|label| {
            rest.strip_prefix(**label)
                .is_some_and(|after| after.is_empty() || after.starts_with('/'))
        }) {
            taxa.extend(group_taxa(label));
            rest = rest[label.len()..].trim_start_matches('/');
            continue;
        }
        let (part, next) = rest.split_once('/').unwrap_or((rest, ""));
        rest = next;
        let part = part.trim();
        let taxon = if part.contains(' ') {
            name_taxon(part)?
        } else {
            // An epithet joined to the previous name: "Mycobacterium gastri/kansasii".
            name_taxon(&format!("{} {part}", genus.as_deref()?))?
        };
        genus = Some(taxon.genus.clone());
        taxa.push(taxon);
    }
    (!taxa.is_empty()).then(|| normalized(taxa))
}

/// Genes that name the species within the group 16S gives, as the algorithm uses them.
fn is_refining(gene: Ab1Gene) -> bool {
    matches!(
        gene,
        Ab1Gene::RpoB(RpoBRegion::Ntm) | Ab1Gene::Hsp65 | Ab1Gene::Erm41 | Ab1Gene::Rrs3End
    )
}

fn gene_of(record: &SampleSusceptibilityRecord) -> Option<Ab1Gene> {
    let label = record.gene.as_deref()?;
    Ab1Gene::ALL.into_iter().find(|g| g.label() == label)
}

fn gene_index(gene: Ab1Gene) -> usize {
    Ab1Gene::ALL
        .iter()
        .position(|&g| g == gene)
        .unwrap_or(usize::MAX)
}

/// The call of one read: none for a poor read; the NCBI call, *M. tuberculosis* complex species
/// widened to the complex: the complex is differentiated by GenoType MTBC (gyrB, handbook
/// 32.43502), outside this app. Never the GTDB call: the two sources check each other
/// ([`sources_differ`]), so GTDB doesn't stand in where NCBI has no call. The resistance assays of
/// the complex give none ([`crate::batch::identifying_assay`]).
fn read_call(record: &SampleSusceptibilityRecord) -> Option<Call> {
    if record.poor_read.is_some() {
        return None;
    }
    let call = record.species.as_deref().and_then(parse_call)?;
    Some(mtbc_widened(&call))
}

/// The NCBI and GTDB calls of a read, by name, when both name taxa and share none (the
/// *M. tuberculosis* complex widened in both, as in [`read_call`]). `None` for a poor read and
/// when either source has no call.
fn sources_differ(record: &SampleSusceptibilityRecord) -> Option<(String, String)> {
    if record.poor_read.is_some() {
        return None;
    }
    let ncbi = mtbc_widened(&record.species.as_deref().and_then(parse_call)?);
    let gtdb = mtbc_widened(&record.species_gtdb.as_deref().and_then(parse_call)?);
    meet(&ncbi, &gtdb, false)
        .is_empty()
        .then(|| (call_name(&ncbi), call_name(&gtdb)))
}

/// The reads of one gene in one unit, combined.
#[derive(Clone, Debug)]
enum GeneResult {
    Call(Call),
    /// The reads share no taxon: each read's file name and call.
    Discordant(Vec<String>),
}

fn combine_reads(reads: &[(&SampleSusceptibilityRecord, Call)]) -> GeneResult {
    let mut acc: Option<Call> = None;
    for (_, call) in reads {
        acc = Some(match acc {
            None => call.clone(),
            Some(a) => {
                let m = meet(&a, call, false);
                if m.is_empty() {
                    return GeneResult::Discordant(
                        reads
                            .iter()
                            .map(|(r, c)| format!("{}: {}", r.file_name, call_name(c)))
                            .collect(),
                    );
                }
                m
            }
        });
    }
    acc.map_or_else(|| GeneResult::Discordant(Vec::new()), GeneResult::Call)
}

/// Whether a unit is a culture (or untagged reads, treated alike) or direct detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnitKind {
    Culture,
    Direct,
}

impl UnitKind {
    fn label(self, lang: Lang) -> String {
        match self {
            Self::Culture => fl_in!(lang, "summary-unit-culture"),
            Self::Direct => fl_in!(lang, "summary-unit-direct"),
        }
    }
}

struct Unit {
    kind: UnitKind,
    genes: Vec<(Ab1Gene, GeneResult)>,
}

/// A unit's identification.
struct UnitResult {
    kind: UnitKind,
    /// `None` without any call or when its genes are discordant.
    call: Option<Call>,
    discordant: bool,
    genes: Vec<Ab1Gene>,
    flags: Vec<String>,
    notes: Vec<String>,
}

impl UnitResult {
    fn describe(&self, lang: Lang) -> String {
        let genes: Vec<&str> = self.genes.iter().map(|g| g.label()).collect();
        let call = match (&self.call, self.discordant) {
            (_, true) => fl_in!(lang, "summary-unit-discordant"),
            (Some(call), false) => call_name(call),
            (None, false) => fl_in!(lang, "summary-unit-no-call"),
        };
        fl_in!(
            lang,
            "summary-unit",
            unit = self.kind.label(lang),
            genes = genes.join(", "),
            call = call
        )
    }
}

fn resolve_unit(unit: &Unit, lang: Lang) -> UnitResult {
    let refined = unit
        .genes
        .iter()
        .any(|(g, r)| is_refining(*g) && matches!(r, GeneResult::Call(_)));
    let mut genes: Vec<&(Ab1Gene, GeneResult)> = unit.genes.iter().collect();
    genes.sort_by_key(|(g, _)| (*g != Ab1Gene::Rrs16S, gene_index(*g)));
    let label = unit.kind.label(lang);

    let mut result = UnitResult {
        kind: unit.kind,
        call: None,
        discordant: false,
        genes: genes.iter().map(|(g, _)| *g).collect(),
        flags: Vec::new(),
        notes: Vec::new(),
    };
    let mut acc: Option<(Call, Vec<&str>)> = None;
    let mut call_16s: Option<&Call> = None;
    for (gene, gene_result) in genes {
        let call = match gene_result {
            GeneResult::Discordant(reads) => {
                result.discordant = true;
                let reads = reads.join("; ");
                result.flags.push(if unit.kind == UnitKind::Culture {
                    fl_in!(
                        lang,
                        "summary-flag-culture-reads-disagree",
                        unit = label.as_str(),
                        gene = gene.label(),
                        reads = reads
                    )
                } else {
                    fl_in!(
                        lang,
                        "summary-flag-reads-disagree",
                        unit = label.as_str(),
                        gene = gene.label(),
                        reads = reads
                    )
                });
                continue;
            }
            GeneResult::Call(call) => call,
        };
        let call = if *gene == Ab1Gene::Rrs16S && refined {
            call_16s = Some(call);
            widened(call)
        } else {
            call.clone()
        };
        let Some((a, from)) = &mut acc else {
            acc = Some((call, vec![gene.label()]));
            continue;
        };
        let mut m = meet(a, &call, false);
        if m.is_empty() {
            let by_species = meet(a, &call, true);
            let (genes, first, other) = (from.join(" + "), call_name(a), call_name(&call));
            if by_species.is_empty() {
                result.discordant = true;
                result.flags.push(fl_in!(
                    lang,
                    "summary-flag-genes-disagree",
                    unit = label.as_str(),
                    genes = genes,
                    call = first,
                    gene = gene.label(),
                    other = other
                ));
                continue;
            }
            result.flags.push(fl_in!(
                lang,
                "summary-flag-subspecies-disagree",
                unit = label.as_str(),
                genes = genes,
                call = first,
                gene = gene.label(),
                other = other
            ));
            m = by_species;
        }
        *a = m;
        from.push(gene.label());
    }
    if let (Some((call, _)), Some(call_16s)) = (&acc, call_16s)
        && meet(call, call_16s, false).is_empty()
    {
        result.notes.push(fl_in!(
            lang,
            "summary-note-16s-alone",
            unit = label.as_str(),
            call = call_name(call_16s)
        ));
    }
    if !result.discordant {
        result.call = acc.map(|(call, _)| call);
    }
    result
}

/// Identification status of a sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleStatus {
    /// One identification: the culture reads agree (or there is only direct detection).
    Identified,
    /// Reads contradict each other: a mixed culture, several cultures, contamination or a
    /// failed read. Never resolved by the app.
    Discordant,
    /// A culture grown for resistance testing of the *M. tuberculosis* complex
    /// ([`mtbc_dst_drug`]) whose reads also show another organism: identified as the complex,
    /// each other organism flagged as a contamination.
    Contaminated,
    /// No read gives a call.
    NoCall,
}

impl SampleStatus {
    /// The CSV value, English whatever the app language.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identified => "identified",
            Self::Discordant => "discordant",
            Self::Contaminated => "contaminated",
            Self::NoCall => "no call",
        }
    }

    /// The PDF text in `lang`.
    pub fn label(self, lang: Lang) -> String {
        match self {
            Self::Identified => fl_in!(lang, "summary-status-identified"),
            Self::Discordant => fl_in!(lang, "summary-status-discordant"),
            Self::Contaminated => fl_in!(lang, "summary-status-contaminated"),
            Self::NoCall => fl_in!(lang, "summary-status-no-call"),
        }
    }
}

/// How specific an identification is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Subspecies,
    Species,
    /// Several species of one species group.
    Complex,
    /// A genus, or several species of one genus.
    Genus,
    SeveralGenera,
}

impl Level {
    /// The CSV value, English whatever the app language.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Subspecies => "subspecies",
            Self::Species => "species",
            Self::Complex => "complex",
            Self::Genus => "genus",
            Self::SeveralGenera => "several genera",
        }
    }

    /// The PDF text in `lang`.
    pub fn label(self, lang: Lang) -> String {
        match self {
            Self::Subspecies => fl_in!(lang, "summary-level-subspecies"),
            Self::Species => fl_in!(lang, "summary-level-species"),
            Self::Complex => fl_in!(lang, "summary-level-complex"),
            Self::Genus => fl_in!(lang, "summary-level-genus"),
            Self::SeveralGenera => fl_in!(lang, "summary-level-several-genera"),
        }
    }
}

/// The combined result of every read of one sample. Its texts (units, flags, next steps, notes)
/// are in the language it was built in ([`summarize_samples`]).
#[derive(Clone, Debug)]
pub struct SampleSummary {
    pub sample_id: String,
    pub status: SampleStatus,
    /// Only for [`SampleStatus::Identified`] and [`SampleStatus::Contaminated`].
    pub identification: Option<String>,
    pub level: Option<Level>,
    /// The culture unit: genes and call.
    pub cultures: Vec<String>,
    /// The direct-detection unit.
    pub direct: Vec<String>,
    /// What needs a look before reporting.
    pub flags: Vec<String>,
    /// Next steps of the algorithm that have no read yet.
    pub pending: Vec<String>,
    pub notes: Vec<String>,
    /// Reads of a known gene.
    pub reads: usize,
    /// Of those, poor reads and reads without a species call.
    pub reads_without_call: usize,
    pub files: Vec<String>,
}

/// Summaries of every sample in `records`, highest sample ID first (as the report), with their
/// texts in `lang`.
pub fn summarize_samples<'a>(
    records: impl IntoIterator<Item = &'a SampleSusceptibilityRecord>,
    lang: Lang,
) -> Vec<SampleSummary> {
    let mut by_sample: BTreeMap<&str, Vec<&SampleSusceptibilityRecord>> = BTreeMap::new();
    for record in records {
        by_sample
            .entry(record.sample_id.as_str())
            .or_default()
            .push(record);
    }
    by_sample
        .into_iter()
        .rev()
        .map(|(sample_id, records)| summarize_sample(sample_id, &records, lang))
        .collect()
}

/// Summaries of the samples the report lists ([`SampleSusceptibilityRecord::is_listed`], within
/// `report_max_age_days`), each from all of its records, with their texts in `lang`.
pub fn summaries_for_report(
    records: &[SampleSusceptibilityRecord],
    report_max_age_days: u32,
    lang: Lang,
) -> Vec<SampleSummary> {
    let now = std::time::SystemTime::now();
    let listed: HashSet<&str> = records
        .iter()
        .filter(|r| r.is_listed() && within_report_age(r.file_created, report_max_age_days, now))
        .map(|r| r.sample_id.as_str())
        .collect();
    summarize_samples(
        records
            .iter()
            .filter(|r| listed.contains(r.sample_id.as_str())),
        lang,
    )
}

fn summarize_sample(
    sample_id: &str,
    records: &[&SampleSusceptibilityRecord],
    lang: Lang,
) -> SampleSummary {
    let mut summary = SampleSummary {
        sample_id: sample_id.to_string(),
        status: SampleStatus::NoCall,
        identification: None,
        level: None,
        cultures: Vec::new(),
        direct: Vec::new(),
        flags: Vec::new(),
        pending: Vec::new(),
        notes: Vec::new(),
        reads: 0,
        reads_without_call: 0,
        files: Vec::new(),
    };

    // Reads with a call, by unit and gene: the culture unit holds the culture reads, untagged
    // 16S reads and the refining genes; the direct unit the direct-detection reads.
    type ByGene<'r> = BTreeMap<usize, Vec<(&'r SampleSusceptibilityRecord, Call)>>;
    let mut culture: ByGene = BTreeMap::new();
    let mut direct: ByGene = BTreeMap::new();
    let mut genes_called: HashSet<Ab1Gene> = HashSet::new();

    // A culture grown for resistance testing of the M. tuberculosis complex makes the sample the
    // complex; a read of it that shares no taxon with the complex is a contamination, kept out of
    // the units so that it can't make the sample discordant.
    let dst_drugs: BTreeSet<&str> = records
        .iter()
        .filter(|r| gene_of(r).is_some())
        .filter_map(|r| mtbc_dst_drug(&r.file_name))
        .collect();
    let mtbc: Option<Call> = (!dst_drugs.is_empty())
        .then(|| species_group("Mycobacterium tuberculosis"))
        .flatten()
        .map(|label| normalized(group_taxa(label)));
    let mut contaminants: Vec<(&SampleSusceptibilityRecord, Call)> = Vec::new();

    for &record in records {
        let Some(gene) = gene_of(record) else {
            continue;
        };
        summary.reads += 1;
        summary.files.push(record.file_name.clone());
        // A second template under the read's call; the call still counts.
        if let Some(mixed) = record.mixed_trace {
            summary.flags.push(fl_in!(
                lang,
                "summary-flag-mixed-trace",
                file = record.file_name.as_str(),
                sites = mixed.sites
            ));
        }
        // A gene left unjudged because the read ended in front of a graded catalogue site.
        if !record.cut_sites.is_empty() {
            summary.flags.push(fl_in!(
                lang,
                "summary-flag-cut-sites",
                file = record.file_name.as_str(),
                sites = record.cut_sites.len().to_string()
            ));
        }
        // A read of an MTBC resistance assay that isn't the complex; it has no call.
        if let Some(not_mtbc) = &record.not_mtbc {
            summary.flags.push(fl_in!(
                lang,
                "summary-flag-not-mtbc",
                file = record.file_name.as_str(),
                best = not_mtbc.best.as_str(),
                identity = format!("{:.1}", not_mtbc.identity)
            ));
        }
        // The two reference sources check each other; the call is NCBI's.
        if let Some((ncbi, gtdb)) = sources_differ(record) {
            summary.flags.push(fl_in!(
                lang,
                "summary-flag-sources-differ",
                file = record.file_name.as_str(),
                ncbi = ncbi.as_str(),
                gtdb = gtdb.as_str()
            ));
        }
        let Some(call) = read_call(record) else {
            summary.reads_without_call += 1;
            continue;
        };
        if let Some(mtbc) = &mtbc
            && meet(&call, mtbc, false).is_empty()
        {
            contaminants.push((record, call));
            continue;
        }
        genes_called.insert(gene);
        let unit = match ab1_origin(&record.file_name).0 {
            Ab1Origin::Direct => &mut direct,
            Ab1Origin::Culture | Ab1Origin::Untagged => &mut culture,
        };
        unit.entry(gene_index(gene))
            .or_default()
            .push((record, call));
    }
    summary.files.sort();

    // A non-mycobacterial culture read next to mycobacterial ones.
    let culture_reads: Vec<&(&SampleSusceptibilityRecord, Call)> =
        culture.values().flatten().collect();
    if culture_reads
        .iter()
        .any(|(_, c)| c.iter().all(Taxon::is_mycobacterial))
    {
        for (record, call) in &culture_reads {
            if call.iter().all(|t| !t.is_mycobacterial()) {
                summary.flags.push(fl_in!(
                    lang,
                    "summary-flag-not-mycobacterial",
                    file = record.file_name.as_str(),
                    call = call_name(call)
                ));
            }
        }
    }

    let unit = |kind, genes: &ByGene| Unit {
        kind,
        genes: genes
            .iter()
            .map(|(&i, reads)| (Ab1Gene::ALL[i], combine_reads(reads)))
            .collect(),
    };
    let culture =
        (!culture.is_empty()).then(|| resolve_unit(&unit(UnitKind::Culture, &culture), lang));
    let direct = (!direct.is_empty()).then(|| resolve_unit(&unit(UnitKind::Direct, &direct), lang));
    for r in culture.iter().chain(&direct) {
        summary.flags.extend(r.flags.iter().cloned());
        summary.notes.extend(r.notes.iter().cloned());
        match r.kind {
            UnitKind::Culture => summary.cultures.push(r.describe(lang)),
            UnitKind::Direct => summary.direct.push(r.describe(lang)),
        }
    }

    // The resistance-testing culture names the complex, whatever else its reads show.
    if let Some(mtbc) = &mtbc {
        let drugs = dst_drugs.iter().copied().collect::<Vec<_>>().join(", ");
        contaminants.sort_by(|a, b| a.0.file_name.cmp(&b.0.file_name));
        for (record, call) in &contaminants {
            summary.flags.push(fl_in!(
                lang,
                "summary-flag-mtbc-contamination",
                file = record.file_name.as_str(),
                call = call_name(call),
                drugs = drugs.as_str()
            ));
        }
        summary.status = if contaminants.is_empty() {
            SampleStatus::Identified
        } else {
            SampleStatus::Contaminated
        };
        summary.identification = Some(call_name(mtbc));
        summary.level = Some(call_level(mtbc));
        summary.pending = pending_steps(&summary, mtbc, &genes_called, lang);
        return summary;
    }

    let from_culture = culture
        .as_ref()
        .is_some_and(|r| r.call.is_some() || r.discordant);
    let primary = if from_culture {
        culture.as_ref()
    } else {
        if direct.as_ref().is_some_and(|r| r.call.is_some()) {
            summary.notes.push(fl_in!(lang, "summary-note-direct-only"));
        }
        direct.as_ref()
    };
    let Some(primary) = primary else {
        return summary;
    };
    if primary.discordant {
        summary.status = SampleStatus::Discordant;
    } else if let Some(call) = &primary.call {
        summary.status = SampleStatus::Identified;
        summary.identification = Some(call_name(call));
        summary.level = Some(call_level(call));
    }

    // Direct detection against the culture.
    if from_culture
        && let (Some(culture_call), Some(direct)) =
            (culture.as_ref().and_then(|r| r.call.as_ref()), &direct)
        && let Some(direct_call) = &direct.call
        && meet(culture_call, direct_call, true).is_empty()
    {
        summary.flags.push(fl_in!(
            lang,
            "summary-flag-direct-differs",
            direct = call_name(direct_call),
            culture = call_name(culture_call)
        ));
    }

    if let Some(call) = &primary.call
        && call
            .iter()
            .any(|t| t.species.as_deref() == Some(GENUS_CONTROL_SPECIES))
    {
        summary.flags.push(fl_in!(
            lang,
            "summary-flag-control-strain",
            call = call_name(call)
        ));
    }

    if summary.status == SampleStatus::Identified
        && let Some(call) = &primary.call
    {
        summary.pending = pending_steps(&summary, call, &genes_called, lang);
    }
    summary
}

/// The algorithm's next step for an identification that lacks its refining read.
fn pending_steps(
    summary: &SampleSummary,
    call: &[Taxon],
    called: &HashSet<Ab1Gene>,
    lang: Lang,
) -> Vec<String> {
    let in_group = |species: &str| {
        species_group(species).is_some_and(|label| call.iter().all(|t| t.group() == Some(label)))
    };
    let has = |gene| called.contains(&gene);
    let is_complex_level = summary.level == Some(Level::Complex);
    let mut steps = Vec::new();
    if in_group("Mycobacterium abscessus") {
        if !has(Ab1Gene::RpoB(RpoBRegion::Ntm)) {
            steps.push(fl_in!(lang, "summary-step-rpob"));
        }
        let abscessus = call
            .iter()
            .all(|t| t.species.as_deref() == Some("Mycobacterium abscessus"));
        if (is_complex_level || abscessus) && !has(Ab1Gene::Erm41) {
            steps.push(fl_in!(lang, "summary-step-erm41"));
        }
    }
    if in_group("Mycobacterium fortuitum")
        && is_complex_level
        && !has(Ab1Gene::RpoB(RpoBRegion::Ntm))
    {
        steps.push(fl_in!(lang, "summary-step-rpob"));
    }
    if in_group("Mycobacterium kansasii") && !has(Ab1Gene::Hsp65) {
        steps.push(fl_in!(lang, "summary-step-hsp65"));
    }
    if in_group("Mycobacterium marinum") && !has(Ab1Gene::Rrs3End) {
        steps.push(fl_in!(lang, "summary-step-rrs3end"));
    }
    if in_group("Mycobacterium tuberculosis") && is_complex_level {
        steps.push(fl_in!(lang, "summary-step-mtbc"));
    }
    steps
}

/// The columns of [`write_sample_summary_csv`].
const CSV_HEADER: [&str; 12] = [
    "sample_id",
    "status",
    "identification",
    "level",
    "cultures",
    "direct_detection",
    "flags",
    "pending",
    "notes",
    "reads",
    "reads_without_call",
    "files",
];

/// Writes one row per sample to `path`. The status and level columns are always English; the
/// other texts are in the language the summaries were built in (English for the report CSV).
pub fn write_sample_summary_csv(
    summaries: &[SampleSummary],
    path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut wtr = csv::Writer::from_writer(Vec::new());
    wtr.write_record(CSV_HEADER)?;
    for s in summaries {
        wtr.write_record([
            s.sample_id.as_str(),
            s.status.as_str(),
            s.identification.as_deref().unwrap_or(""),
            s.level.map_or("", Level::as_str),
            &s.cultures.join(" | "),
            &s.direct.join(" | "),
            &s.flags.join(" | "),
            &s.pending.join(" | "),
            &s.notes.join(" | "),
            &s.reads.to_string(),
            &s.reads_without_call.to_string(),
            &s.files.join(" | "),
        ])?;
    }
    let bytes = wtr.into_inner()?;
    super::batch::write_file_atomic(path, &bytes)?;
    Ok(())
}

// ── PDF ──────────────────────────────────────────────────────────────────────

const PAGE_W: f32 = 297.0;
const PAGE_H: f32 = 210.0;
const MARGIN_L: f32 = 10.0;
const MARGIN_B: f32 = 12.0;
const MARGIN_T: f32 = 8.0;
const ROW_H: f32 = 5.5;
const LINE_H: f32 = 3.5;
const TABLE_W: f32 = 277.0;
const COL_X: [f32; 5] = [0.0, 22.0, 42.0, 102.0, 182.0];
const COL_CHARS: [usize; 5] = [14, 13, 41, 55, 66];
/// The "Status" column, the first one drawn red in a flagged row.
const FIRST_HIGHLIGHT_COL: usize = 1;

/// Column titles in `lang`, in the order of [`COL_X`].
fn col_headers(lang: Lang) -> [String; 5] {
    [
        fl_in!(lang, "summary-col-sample"),
        fl_in!(lang, "summary-col-status"),
        fl_in!(lang, "summary-col-identification"),
        fl_in!(lang, "summary-col-units"),
        fl_in!(lang, "summary-col-flags"),
    ]
}

/// The cells of a sample's PDF row in `lang` (the summary's own texts are already in it).
/// The texts of a summary in `lang`, as the PDF and the app's sample preview show them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryTexts {
    pub status: String,
    /// The identification with its level; empty without one.
    pub identification: String,
    /// The culture and direct-detection units, then the count of reads without a call.
    pub units: Vec<String>,
    /// The flags (marked `(!)`), then the next steps.
    pub flags: Vec<String>,
    pub notes: Vec<String>,
}

impl SampleSummary {
    /// The texts of this summary in `lang` (build the summary in the same language).
    pub fn texts(&self, lang: Lang) -> SummaryTexts {
        let identification = match (&self.identification, self.level) {
            (Some(id), Some(level)) => format!("{id} ({})", level.label(lang)),
            (Some(id), None) => id.clone(),
            (None, _) => String::new(),
        };
        let mut units: Vec<String> = self.cultures.clone();
        units.extend(self.direct.iter().cloned());
        if self.reads_without_call > 0 {
            units.push(fl_in!(
                lang,
                "summary-reads-without-call",
                without = self.reads_without_call,
                reads = self.reads
            ));
        }
        let mut flags: Vec<String> = self.flags.iter().map(|f| format!("(!) {f}")).collect();
        flags.extend(
            self.pending
                .iter()
                .map(|p| fl_in!(lang, "summary-next-step", step = p.as_str())),
        );
        SummaryTexts {
            status: self.status.label(lang),
            identification,
            units,
            flags,
            notes: self.notes.clone(),
        }
    }
}

fn pdf_cells(s: &SampleSummary, lang: Lang) -> [String; 5] {
    let SummaryTexts {
        status,
        identification,
        units,
        mut flags,
        notes,
    } = s.texts(lang);
    flags.extend(notes);
    [
        s.sample_id.clone(),
        status,
        identification,
        units.join(" / "),
        flags.join(" / "),
    ]
}

/// A landscape A4 PDF with one row per sample, flagged rows in red, with its own texts in
/// `lang` (build `summaries` in the same language).
pub fn build_sample_summary_pdf(summaries: &[SampleSummary], lang: Lang) -> Vec<u8> {
    use printpdf::{BuiltinFont, Color, Greyscale, Line, Mm, PdfDocument, Point, Rgb};

    let title = fl_in!(lang, "summary-title");
    let headers = col_headers(lang);
    let headers: [&str; 5] = std::array::from_fn(|i| headers[i].as_str());
    let (doc, page1, layer1) = PdfDocument::new(&title, Mm(PAGE_W), Mm(PAGE_H), "Layer 1");
    let font = doc.add_builtin_font(BuiltinFont::Helvetica).unwrap();
    let font_bold = doc.add_builtin_font(BuiltinFont::HelveticaBold).unwrap();
    let mut layer = doc.get_page(page1).get_layer(layer1);
    let mut layer_n = 2usize;

    let hline = |layer: &printpdf::PdfLayerReference, y: f32| {
        layer.set_outline_color(Color::Greyscale(Greyscale::new(0.5, None)));
        layer.set_outline_thickness(0.3_f32);
        layer.add_line(Line::from_iter(vec![
            (Point::new(Mm(MARGIN_L), Mm(y)), false),
            (Point::new(Mm(MARGIN_L + TABLE_W), Mm(y)), false),
        ]));
    };
    let write_row = |layer: &printpdf::PdfLayerReference,
                     font: &printpdf::IndirectFontRef,
                     size: f32,
                     y: f32,
                     cells: &[&str],
                     highlight: Option<&printpdf::IndirectFontRef>| {
        for (i, text) in cells.iter().enumerate() {
            let font = match highlight {
                Some(bold) if i >= FIRST_HIGHLIGHT_COL => {
                    layer.set_fill_color(Color::Rgb(Rgb::new(0.8, 0.0, 0.0, None)));
                    bold
                }
                _ => font,
            };
            layer.use_text(
                super::alignment_pdf::canvas::pdf_text(text),
                size,
                Mm(MARGIN_L + COL_X[i]),
                Mm(y),
                font,
            );
        }
        if highlight.is_some() {
            layer.set_fill_color(Color::Greyscale(Greyscale::new(0.0, None)));
        }
    };
    let header = |layer: &printpdf::PdfLayerReference, y: f32| {
        hline(layer, y + 4.0);
        write_row(layer, &font_bold, 7.5, y, &headers, None);
        hline(layer, y + 4.0 - ROW_H);
    };

    let title_y = PAGE_H - MARGIN_T - 2.0;
    layer.use_text(
        super::alignment_pdf::canvas::pdf_text(&fl_in!(
            lang,
            "summary-heading",
            title = title.as_str(),
            date = super::pdf_current_date(),
            count = summaries.len()
        )),
        10.0,
        Mm(MARGIN_L),
        Mm(title_y),
        &font_bold,
    );
    let mut y = title_y - ROW_H * 1.5;
    header(&layer, y);
    y -= ROW_H;
    let page_first_row_y = PAGE_H - MARGIN_T - ROW_H * 2.5;

    for s in summaries {
        let texts = pdf_cells(s, lang);
        let columns: Vec<Vec<String>> = texts
            .iter()
            .zip(COL_CHARS)
            .map(|(t, chars)| super::pdf_wrap(t, chars))
            .collect();
        let line_count = columns.iter().map(Vec::len).max().unwrap_or(0).max(1);
        let extra_h = (line_count - 1) as f32 * LINE_H;
        let keep_together = page_first_row_y - extra_h >= MARGIN_B;
        let highlight =
            (s.status != SampleStatus::Identified || !s.flags.is_empty()).then_some(&font_bold);
        for i in 0..line_count {
            let needed_h = if i == 0 && keep_together {
                extra_h
            } else {
                0.0
            };
            if y - needed_h < MARGIN_B {
                let (page, new_layer) =
                    doc.add_page(Mm(PAGE_W), Mm(PAGE_H), format!("Layer {layer_n}"));
                layer_n += 1;
                layer = doc.get_page(page).get_layer(new_layer);
                y = PAGE_H - MARGIN_T - ROW_H * 1.5;
                header(&layer, y);
                y -= ROW_H;
            }
            let cells: Vec<&str> = columns
                .iter()
                .map(|lines| lines.get(i).map_or("", String::as_str))
                .collect();
            write_row(&layer, &font, 7.0, y, &cells, highlight);
            if i + 1 < line_count {
                y -= LINE_H;
            }
        }
        y -= ROW_H;
        hline(&layer, y + 4.0);
    }
    doc.save_to_bytes().unwrap_or_default()
}

/// Writes the summary of the samples the report lists ([`summaries_for_report`]): the CSV in
/// English to `csv_path`, the PDF in the app language to `pdf_path`. Returns the PDF for the
/// email.
pub fn write_sample_summary_files(
    records: &[SampleSusceptibilityRecord],
    report_max_age_days: u32,
    csv_path: &Path,
    pdf_path: &Path,
) -> Vec<u8> {
    let english = summaries_for_report(records, report_max_age_days, Lang::english());
    if let Err(e) = write_sample_summary_csv(&english, csv_path) {
        log::warn!("sample summary CSV write failed: {e}");
    }
    let lang = Lang::app();
    let pdf = build_sample_summary_pdf(
        &summaries_for_report(records, report_max_age_days, lang),
        lang,
    );
    if let Err(e) = super::batch::write_file_atomic(pdf_path, &pdf) {
        log::warn!("sample summary PDF write failed: {e}");
    }
    pdf
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::SusceptibilityCalls;
    use crate::ab1_filename::parse_ab1_filename;
    use crate::batch::ANALYSIS_VERSION;

    fn rec(file_name: &str, species: &str) -> SampleSusceptibilityRecord {
        let (sample_id, gene) = parse_ab1_filename(file_name);
        SampleSusceptibilityRecord {
            sample_id,
            gene: gene.map(|g| g.label().to_string()),
            file_name: file_name.to_string(),
            file_path: PathBuf::from(file_name),
            file_created: None,
            susceptibility_calls: SusceptibilityCalls::default(),
            species: (!species.is_empty()).then(|| species.to_string()),
            identity: Some(99.0),
            species_gtdb: None,
            identity_gtdb: None,
            is_susceptible: None,
            seq_id_hits: Vec::new(),
            analysis_version: ANALYSIS_VERSION,
            iupac_alignment: false,
            poor_read: None,
            mixed_trace: None,
            not_mtbc: None,
            cut_sites: Vec::new(),
        }
    }

    fn one(records: &[SampleSusceptibilityRecord]) -> SampleSummary {
        let mut s = summarize_samples(records, Lang::english());
        assert_eq!(s.len(), 1);
        s.remove(0)
    }

    /// GTDB doesn't stand in for NCBI: a read with only a GTDB call has no call.
    #[test]
    fn gtdb_is_no_fallback_for_ncbi() {
        let mut only_gtdb = rec("2026900076 LC4_Mbak14.ab1", "");
        only_gtdb.species_gtdb = Some("Mycobacterium kansasii".to_string());
        let s = one(&[only_gtdb]);
        assert_eq!(s.status, SampleStatus::NoCall, "{s:?}");
        assert_eq!(s.reads_without_call, 1);
    }

    /// The two sources check each other: a read whose NCBI and GTDB calls share no taxon is
    /// flagged, and the call stays NCBI's; agreeing sources give no flag.
    #[test]
    fn sources_that_share_no_taxon_are_flagged() {
        let mut differ = rec("2026900076 LC4_Mbak14.ab1", "Mycobacterium vulneris");
        differ.species_gtdb = Some("Mycobacterium kansasii".to_string());
        let s = one(&[differ]);
        assert_eq!(
            s.identification.as_deref(),
            Some("Mycobacterium vulneris"),
            "{s:?}"
        );
        assert_eq!(
            s.flags,
            [
                "2026900076 LC4_Mbak14.ab1: NCBI (Mycobacterium vulneris) and GTDB \
                 (Mycobacterium kansasii) share no taxon - check the alignments"
            ]
        );
        let mut agree = rec("2026900076 LC4_Mbak14.ab1", "Mycobacterium vulneris");
        agree.species_gtdb = Some("Mycobacterium vulneris".to_string());
        assert!(one(&[agree]).flags.is_empty());
    }

    /// A read of an MTBC resistance assay names nothing; when it isn't the complex, the sample is
    /// flagged.
    #[test]
    fn mtbc_assay_reads_only_flag() {
        let mut pnca = rec(
            "2026900076 pncA_pncA-Ber-fw.ab1",
            crate::batch::NO_SPECIES_ASSAY,
        );
        let s = one(std::slice::from_ref(&pnca));
        assert_eq!(s.status, SampleStatus::NoCall, "{s:?}");
        assert!(s.flags.is_empty(), "{s:?}");
        pnca.not_mtbc = Some(crate::batch::NotMtbc {
            best: "Mycobacterium avium".to_string(),
            identity: 84.5,
        });
        assert_eq!(
            one(&[pnca]).flags,
            [
                "2026900076 pncA_pncA-Ber-fw.ab1: MTBC resistance assay, but best match \
                 Mycobacterium avium (84.5 %), not the M. tuberculosis complex - contamination?"
            ]
        );
    }

    /// A mixed trace flags the sample but keeps its call.
    #[test]
    fn mixed_trace_flags_the_sample_and_keeps_the_call() {
        let mut mixed = rec("2026900076 LC4_Mbak14.ab1", "Mycobacterium vulneris");
        mixed.mixed_trace = Some(crate::mixed_trace::MixedTrace {
            sites: 85,
            examined: 820,
        });
        let s = one(&[mixed]);
        assert_eq!(s.status, SampleStatus::Identified, "{s:?}");
        assert_eq!(
            s.flags,
            [
                "2026900076 LC4_Mbak14.ab1: second peak at 85 positions of the trace - mixed \
              culture or contamination?"
            ]
        );
        let clean = one(&[rec("2026900076 LC4_Mbak14.ab1", "Mycobacterium vulneris")]);
        assert!(clean.flags.is_empty(), "{clean:?}");
    }

    #[test]
    fn parses_calls() {
        let c = parse_call("Mycobacterium gastri/kansasii").unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(call_name(&c), "Mycobacterium gastri/kansasii");
        let c = parse_call("M. chelonae/abscessus complex").unwrap();
        assert!(c.len() > 2, "{c:?}");
        assert_eq!(call_name(&c), "M. chelonae/abscessus complex");
        let c = parse_call("M. abscessus subsp. massiliense").unwrap();
        assert_eq!(c[0].subspecies.as_deref(), Some("massiliense"));
        let c = parse_call("Mycolicibacterium porcinum").unwrap();
        assert_eq!(call_name(&c), "Mycobacterium porcinum");
        let c = parse_call("Mycobacterium intracellulare subsp. chimaera").unwrap();
        assert_eq!(
            c[0].species.as_deref(),
            Some("Mycobacterium intracellulare")
        );
        assert_eq!(
            call_name(&c),
            "Mycobacterium intracellulare subsp. chimaera"
        );
        assert_eq!(
            call_name(&parse_call("Corynebacterium sp.").unwrap()),
            "Corynebacterium sp."
        );
        assert!(parse_call(NO_SPECIES_MATCH).is_none());
        assert!(parse_call(NO_SPECIES_ASSAY).is_none());
        assert!(parse_call("no alignment >= 400 bp").is_none());
        assert!(parse_call("not diagnostic (top: M. marinum)").is_none());
    }

    #[test]
    fn refining_gene_names_the_species_in_the_16s_group() {
        // 2026900089: 16S fortuitum complex + rpoB porcinum.
        let s = one(&[
            rec("2026900089 TB LC1_Mbak14.ab1", "M. fortuitum complex"),
            rec(
                "2026900089 rpoB_rpoB-2573f.ab1",
                "Mycolicibacterium porcinum",
            ),
        ]);
        assert_eq!(s.status, SampleStatus::Identified, "{s:?}");
        assert_eq!(s.identification.as_deref(), Some("Mycobacterium porcinum"));
        assert!(s.flags.is_empty(), "{s:?}");
        // 2026900101: 16S kansasii complex + hsp65 kansasii.
        let s = one(&[
            rec("2026900101 LC2_Mbak14.ab1", "M. kansasii complex"),
            rec("2026900101 65KDa_Tb-11.ab1", "Mycobacterium kansasii"),
        ]);
        assert_eq!(s.identification.as_deref(), Some("Mycobacterium kansasii"));
        assert_eq!(s.level, Some(Level::Species));
    }

    #[test]
    fn erm41_and_rpob_subspecies_discrepancy() {
        // 2026900102: erm(41) massiliense (alignment), rpoB abscessus.
        let s = one(&[
            rec("2026900102 LC5_Mbak14.ab1", "M. chelonae/abscessus complex"),
            rec(
                "2026900102 erm_erm41f2.ab1",
                "M. abscessus subsp. massiliense",
            ),
            rec(
                "2026900102 erm_erm41r2.ab1",
                "M. abscessus subsp. massiliense",
            ),
            rec(
                "2026900102 rpoB_rpoB-2573f.ab1",
                "M. abscessus subsp. abscessus",
            ),
        ]);
        assert_eq!(s.status, SampleStatus::Identified, "{s:?}");
        assert_eq!(s.identification.as_deref(), Some("Mycobacterium abscessus"));
        assert!(s.flags.iter().any(|f| f.contains("subspecies")), "{s:?}");
        // 2026900100: all agree.
        let s = one(&[
            rec("2026900100 LC2_Mbak14.ab1", "M. chelonae/abscessus complex"),
            rec(
                "2026900100 erm fw_erm41f2.ab1",
                "M. abscessus subsp. abscessus",
            ),
            rec(
                "2026900100 rpoB_rpoB-2573f.ab1",
                "M. abscessus subsp. abscessus",
            ),
        ]);
        assert_eq!(
            s.identification.as_deref(),
            Some("Mycobacterium abscessus subsp. abscessus")
        );
        assert!(s.flags.is_empty() && s.pending.is_empty(), "{s:?}");
    }

    #[test]
    fn culture_reads_that_disagree_are_discordant() {
        // 2026900087: LC1 M. avium, LC2 kansasii complex.
        let s = one(&[
            rec("2026900087 TB LC2_Mbak14.ab1", "M. kansasii complex"),
            rec("2026900087 TB LC1_Mbak14.ab1", "Mycobacterium avium"),
        ]);
        assert_eq!(s.status, SampleStatus::Discordant, "{s:?}");
        assert!(s.identification.is_none());
        assert!(s.flags.iter().any(|f| f.contains("mixed culture")), "{s:?}");
        // Cultures that agree, one more specific than the other.
        let s = one(&[
            rec("2026900094 LC5_Mbak14.ab1", "Mycobacterium avium"),
            rec("2026900094 LC1_Mbak14.ab1", "M. avium complex (MAC)"),
        ]);
        assert_eq!(s.identification.as_deref(), Some("Mycobacterium avium"));
    }

    #[test]
    fn direct_detection_is_only_flagged() {
        // 2026900092: LC1 chimaera, MTB Corynebacterium.
        let s = one(&[
            rec("2026900092 MTB_Mbak14.ab1", "Corynebacterium sp."),
            rec(
                "2026900092 LC1_Mbak14.ab1",
                "Mycobacterium intracellulare subsp. chimaera",
            ),
        ]);
        assert_eq!(s.status, SampleStatus::Identified, "{s:?}");
        assert_eq!(
            s.identification.as_deref(),
            Some("Mycobacterium intracellulare subsp. chimaera")
        );
        assert!(
            s.flags.iter().any(|f| f.contains("direct detection")),
            "{s:?}"
        );
        // Direct detection alone identifies, with a note.
        let s = one(&[
            rec("2026900093 MTB_Mbak14.ab1", "Corynebacterium sp."),
            rec("2026900093 MTB_Mbak14_rep1.ab1", "Corynebacterium sp."),
        ]);
        assert_eq!(s.identification.as_deref(), Some("Corynebacterium sp."));
        assert!(s.notes.iter().any(|n| n.contains("direct detection only")));
    }

    #[test]
    fn same_gene_reads_that_disagree_are_discordant() {
        let s = one(&[
            rec("2026900076 LC1_Mbak14.ab1", "Mycobacterium avium"),
            rec("2026900076 LC1_Mbak14_rep1.ab1", "M. kansasii complex"),
        ]);
        assert_eq!(s.status, SampleStatus::Discordant, "{s:?}");
        assert!(s.identification.is_none());
    }

    /// The NTM 23S read (MCLR, 32.43605) is a resistance test on an isolate already identified:
    /// a read whose hits are another species than the 16S names takes no part in the
    /// identification (`tickets/lab-comparison/06`). Named, it would make the sample discordant.
    #[test]
    fn ntm_23s_read_that_disagrees_with_16s_is_not_discordant() {
        let amplicon = crate::parse_multi_fasta(crate::REF_AMPLICON_RRL)
            .into_iter()
            .find(|(acc, desc, _)| {
                acc.starts_with("GCF_000069185") && desc == "Mycobacterium abscessus"
            })
            .map(|(_, _, seq)| seq.to_ascii_uppercase())
            .expect("the MCLR amplicon of M. abscessus");
        let file_name = "2026900099 rrl_MCLR 19F.ab1";
        let (sample_id, gene) = parse_ab1_filename(file_name);
        assert_eq!(gene, Some(Ab1Gene::Rrl));
        let rrl = crate::batch::record_from_hits(
            sample_id,
            gene,
            file_name.to_string(),
            PathBuf::from(file_name),
            None,
            None,
            crate::batch::hits_for_read(Ab1Gene::Rrl, &amplicon),
        );
        assert_eq!(rrl.species.as_deref(), Some(NO_SPECIES_ASSAY));
        assert_eq!(rrl.species_gtdb.as_deref(), Some(NO_SPECIES_ASSAY));
        assert!(!rrl.seq_id_hits.is_empty(), "its hits are still kept");
        let mac = rec("2026900099 LC1_Mbak14.ab1", "M. avium complex (MAC)");

        let s = one(&[mac.clone(), rrl]);
        assert_eq!(s.status, SampleStatus::Identified, "{s:?}");
        assert_eq!(s.identification.as_deref(), Some("M. avium complex (MAC)"));

        // What it gave while the read still named its species.
        let named = rec(file_name, "Mycobacterium abscessus");
        assert_eq!(one(&[mac, named]).status, SampleStatus::Discordant);
    }

    #[test]
    fn rpob_that_contradicts_16s_is_discordant() {
        let s = one(&[
            rec("2026900077 LC1_Mbak14.ab1", "M. avium complex (MAC)"),
            rec(
                "2026900077 rpoB_rpoB-2573f.ab1",
                "M. abscessus subsp. abscessus",
            ),
        ]);
        assert_eq!(s.status, SampleStatus::Discordant, "{s:?}");
        assert!(
            s.flags
                .iter()
                .any(|f| f.contains("16S") && f.contains("rpoB")),
            "{s:?}"
        );
    }

    #[test]
    fn pending_steps_follow_the_algorithm() {
        let s = one(&[rec(
            "2026900078 LC1_Mbak14.ab1",
            "M. chelonae/abscessus complex",
        )]);
        assert!(s.pending.iter().any(|p| p.starts_with("rpoB")), "{s:?}");
        assert!(s.pending.iter().any(|p| p.starts_with("erm(41)")), "{s:?}");
        let s = one(&[rec("2026900079 LC1_Mbak14.ab1", "M. kansasii complex")]);
        assert!(s.pending.iter().any(|p| p.starts_with("hsp65")), "{s:?}");
        let s = one(&[rec(
            "2026900080 LC1_Mbak14.ab1",
            "M. marinum/ulcerans group",
        )]);
        assert!(s.pending.iter().any(|p| p.contains("3' end")), "{s:?}");
    }

    #[test]
    fn poor_and_uncalled_reads_are_counted() {
        let mut poor = rec("2026900091 LC3_Mbak14.ab1", "");
        poor.poor_read = Some(crate::PoorRead::LowQuality { mean: 12.0 });
        let s = one(&[
            poor,
            rec("2026900091 LC5_Mbak14.ab1", "Mycobacterium canariasense"),
            rec("2026900091 LC4_Mbak14.ab1", "Mycobacterium canariasense"),
        ]);
        assert_eq!(s.reads, 3);
        assert_eq!(s.reads_without_call, 1);
        assert_eq!(
            s.identification.as_deref(),
            Some("Mycobacterium canariasense")
        );
    }

    /// The contamination flags of a summary.
    fn contamination_flags(s: &SampleSummary) -> Vec<&String> {
        s.flags
            .iter()
            .filter(|f| f.contains("MTBC resistance testing"))
            .collect()
    }

    #[test]
    fn mtbc_resistance_culture_with_another_organism_is_contaminated() {
        // 2026900086: the only read, of the INH culture, names M. avium.
        let s = one(&[rec("2026900086 INH LC1_Mbak14.ab1", "Mycobacterium avium")]);
        assert_eq!(s.status, SampleStatus::Contaminated, "{s:?}");
        assert_eq!(s.identification.as_deref(), Some("M. tuberculosis complex"));
        assert_eq!(s.level, Some(Level::Complex));
        let flags = contamination_flags(&s);
        assert_eq!(flags.len(), 1, "{s:?}");
        assert!(
            flags[0].contains("INH LC1") && flags[0].contains("Mycobacterium avium"),
            "{s:?}"
        );
        assert!(
            s.pending.iter().any(|p| p.contains("GenoType MTBC")),
            "{s:?}"
        );

        // 2023900052: MAC in the INH culture and a plain culture, the RMP read poor, pncA MTBC.
        let mut poor = rec("2023900052 RMP LC15_Mbak14.ab1", "");
        poor.poor_read = Some(crate::PoorRead::LowQuality { mean: 12.0 });
        let s = one(&[
            rec("2023900052 INH LC14_Mbak14.ab1", "M. avium complex (MAC)"),
            rec("2023900052 LC3_Mbak14.ab1", "M. avium complex (MAC)"),
            poor,
            rec(
                "2023900052 pncA-forward_pncA-forward.ab1",
                "Mycobacterium tuberculosis",
            ),
        ]);
        assert_eq!(s.status, SampleStatus::Contaminated, "{s:?}");
        assert_eq!(s.identification.as_deref(), Some("M. tuberculosis complex"));
        let flags = contamination_flags(&s);
        assert_eq!(flags.len(), 2, "{s:?}");
        assert!(flags.iter().all(|f| f.contains("(INH, RMP)")), "{s:?}");
        assert!(!s.flags.iter().any(|f| f.contains("disagree")), "{s:?}");

        // 2023900051: plain cultures disagree (LC2 MAC, LC4 MTBC); the tag decides.
        let s = one(&[
            rec("2023900051 INH LC12_Mbak14.ab1", ""),
            rec("2023900051 RMP LC13_Mbak14.ab1", "M. avium complex (MAC)"),
            rec("2023900051 LC2_Mbak14.ab1", "M. avium complex (MAC)"),
            rec("2023900051 LC4_Mbak14.ab1", "Mycobacterium tuberculosis"),
            rec(
                "2023900051 pncA for_pncA-forward.ab1",
                "Mycobacterium tuberculosis",
            ),
        ]);
        assert_eq!(s.status, SampleStatus::Contaminated, "{s:?}");
        assert_eq!(s.identification.as_deref(), Some("M. tuberculosis complex"));
        let flags = contamination_flags(&s);
        assert_eq!(flags.len(), 2, "{s:?}");
        assert!(
            flags.iter().any(|f| f.contains("RMP LC13"))
                && flags.iter().any(|f| f.contains("LC2_")),
            "{s:?}"
        );
    }

    #[test]
    fn mtbc_resistance_culture_without_another_organism_is_identified() {
        let s = one(&[rec(
            "2026900086 INH LC1_Mbak14.ab1",
            "Mycobacterium tuberculosis",
        )]);
        assert_eq!(s.status, SampleStatus::Identified, "{s:?}");
        assert_eq!(s.identification.as_deref(), Some("M. tuberculosis complex"));
        assert!(contamination_flags(&s).is_empty(), "{s:?}");
        // A genus-level read is no contamination.
        let s = one(&[rec("2026900086 RMP LC2_Mbak14.ab1", "Mycobacterium sp.")]);
        assert_eq!(s.status, SampleStatus::Identified, "{s:?}");
        assert!(contamination_flags(&s).is_empty(), "{s:?}");
    }

    #[test]
    fn without_the_resistance_tag_the_same_reads_stay_discordant() {
        let s = one(&[
            rec("2023900052 LC14_Mbak14.ab1", "M. avium complex (MAC)"),
            rec(
                "2023900052 pncA-forward_pncA-forward.ab1",
                "Mycobacterium tuberculosis",
            ),
        ]);
        assert_eq!(s.status, SampleStatus::Discordant, "{s:?}");
        assert!(s.identification.is_none());
        assert!(contamination_flags(&s).is_empty(), "{s:?}");
    }

    #[test]
    fn texts_follow_the_language() {
        let records = [
            rec("2026900087 TB LC2_Mbak14.ab1", "M. kansasii complex"),
            rec("2026900087 TB LC1_Mbak14.ab1", "Mycobacterium avium"),
            rec("2026900087 MTB_Mbak14.ab1", "Corynebacterium sp."),
        ];
        let de = Lang::for_test("de");
        let s = summarize_samples(&records, de).remove(0);
        let cells = pdf_cells(&s, de);
        assert_eq!(cells[1], "widersprüchlich");
        assert!(
            cells[3].starts_with("Kultur (16S): widersprüchlich"),
            "{cells:?}"
        );
        assert!(cells[4].contains("Mischkultur"), "{cells:?}");
        // The CSV values stay English.
        assert_eq!(s.status.as_str(), "discordant");
        let en = summarize_samples(&records, Lang::english()).remove(0);
        assert!(en.flags[0].contains("mixed culture"), "{:?}", en.flags);
    }

    #[test]
    fn pdf_and_csv_are_written() {
        let records = [
            rec("2026900087 TB LC2_Mbak14.ab1", "M. kansasii complex"),
            rec("2026900087 TB LC1_Mbak14.ab1", "Mycobacterium avium"),
        ];
        let summaries = summarize_samples(&records, Lang::english());
        let pdf = build_sample_summary_pdf(&summaries, Lang::english());
        assert!(pdf.starts_with(b"%PDF"));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.csv");
        write_sample_summary_csv(&summaries, &path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("2026900087,discordant"), "{text}");
    }
}

/// Comparison with the lab's identifications (`just lab-id-test`, ignored by default).
#[cfg(test)]
pub(crate) mod lab_comparison;
