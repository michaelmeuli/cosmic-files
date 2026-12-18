//! Species groups (complexes) of the family *Mycobacteriaceae* plus curated extra NCBI taxa: NCBI
//! taxonomy and the curated `data/species_groups.tsv` (cosmic-seq `scripts/04_ncbi_species_groups.py`).
//!
//! 1. Every `SPECIES_GROUP` / `SPECIES_SUBGROUP` node below the family (found, not listed by hand).
//! 2. For each group, every node of rank `SPECIES` below it. Placeholders ("Mycobacterium sp. …",
//!    "cf.", quoted isolate names) are counted in `groups.tsv` but left out of
//!    `species_groups.tsv`. Each `SUBSPECIES` "G e subsp. s" and `BIOTYPE` "G e variant s" below a
//!    species is also listed as species "G s" unless that species exists: NCBI demoted former
//!    species to subspecies (*M. chimaera* → *M. intracellulare* subsp.) and to variants
//!    (*M. bovis* → *M. tuberculosis* variant), and old deflines still use the species names.
//! 3. NCBI taxa of another rank named by a `taxid` row of the curated table (genus
//!    *Mycobacteroides*, subgenus *Mycolicibacterium*, …) are collected the same way; the node's
//!    NCBI name must equal the row's `group`.
//! 4. The curated table adds the groups NCBI lacks (kansasii) and gives every group its display
//!    label. A curated species that is also in an NCBI group is an error unless its note says
//!    `override`.
//!
//! Species are written with the genus as GTDB has it ([`canonical_species`]); column `ncbi_name`
//! keeps the NCBI spelling where it differs. The answers of the NCBI Datasets taxonomy API come
//! from a [`Taxonomy`]: [`RawDir`] reads answers saved earlier (`--from-raw`), `ncbi::LiveTaxonomy`
//! (feature `fetch`) asks NCBI and saves them.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use ordermap::OrderMap;
use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

use crate::names::canonical_species;
use crate::tsv::{Table, render, write_atomic};
use crate::{Error, Result};

pub const MYCOBACTERIACEAE_TAXID: u64 = 1762;
pub const GROUP_RANKS: [&str; 2] = ["SPECIES_GROUP", "SPECIES_SUBGROUP"];
/// Ranks below a species that are listed under their former species name
/// ([`subspecies_as_species`]). NCBI demoted the *M. tuberculosis* complex members to `BIOTYPE`
/// nodes ("Mycobacterium tuberculosis variant bovis"), not `SUBSPECIES`.
pub const SUBSPECIES_RANKS: &[&str] = &["SUBSPECIES", "BIOTYPE"];
pub const SPECIES_GROUPS_HEADER: [&str; 8] = [
    "group",
    "label",
    "species",
    "source",
    "group_taxid",
    "species_taxid",
    "ncbi_assemblies",
    "ncbi_name",
];
pub const GROUPS_HEADER: [&str; 7] = [
    "group",
    "label",
    "source",
    "group_taxid",
    "species",
    "formal_species",
    "species_with_assemblies",
];

/// One node of a taxonomy answer.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct Edge {
    #[serde(default)]
    pub scientific_name: String,
    #[serde(default)]
    pub rank: Option<String>,
    #[serde(default)]
    pub assembly_count: Option<u64>,
    #[serde(default)]
    pub children_status: Option<String>,
}

impl Edge {
    fn has_rank(&self, rank: &str) -> bool {
        self.rank.as_deref() == Some(rank)
    }
}

/// The `edges` of an answer (taxid → node), in the order of the JSON object, as Python's `dict`
/// keeps it: the API's order for a live answer, sorted keys for a saved one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Edges(pub Vec<(String, Edge)>);

impl Edges {
    #[must_use]
    pub fn get(&self, taxid: &str) -> Option<&Edge> {
        self.0
            .iter()
            .find(|(key, _)| key == taxid)
            .map(|(_, edge)| edge)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Edge)> {
        self.0.iter().map(|(key, edge)| (key.as_str(), edge))
    }
}

impl<'de> Deserialize<'de> for Edges {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderedEdges;
        impl<'de> Visitor<'de> for OrderedEdges {
            type Value = Edges;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of taxid to taxonomy node")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Edges, A::Error> {
                let mut edges = Vec::new();
                while let Some(entry) = map.next_entry::<String, Edge>()? {
                    edges.push(entry);
                }
                Ok(Edges(edges))
            }
        }
        deserializer.deserialize_map(OrderedEdges)
    }
}

/// The `edges` of a `filtered_subtree` answer; `origin` (file or URL) names it in errors.
///
/// # Errors
///
/// Invalid JSON, or an answer without edges.
pub fn parse_answer(text: &str, taxid: u64, origin: &str) -> Result<Edges> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        edges: Option<Edges>,
    }
    let answer: Answer = serde_json::from_str(text).map_err(|source| Error::Json {
        origin: origin.to_owned(),
        source,
    })?;
    match answer.edges {
        Some(edges) if !edges.0.is_empty() => Ok(edges),
        _ => Err(Error::SpeciesGroups(format!(
            "taxon {taxid}: no subtree in the answer ({origin})"
        ))),
    }
}

/// Which subtree is asked for: below a group or family (saved as `raw/<taxid>.json`) or the
/// subspecies below a species (`raw/species/<taxid>.json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Level {
    Group,
    Species,
}

impl Level {
    /// Where the answer for `taxid` is saved below the raw directory.
    #[must_use]
    pub fn raw_path(self, raw_dir: &Path, taxid: u64) -> PathBuf {
        match self {
            Self::Group => raw_dir.join(format!("{taxid}.json")),
            Self::Species => raw_dir.join("species").join(format!("{taxid}.json")),
        }
    }
}

/// Source of `filtered_subtree` answers.
pub trait Taxonomy {
    /// The edges of the subtree of `taxid`, limited to `ranks`.
    ///
    /// # Errors
    ///
    /// The answer can't be had or has no edges.
    fn subtree(&mut self, taxid: u64, ranks: &[&str], level: Level) -> Result<Edges>;
}

/// Answers saved by an earlier run (`--from-raw`): `<dir>/<taxid>.json`, `<dir>/species/<taxid>.json`.
pub struct RawDir(pub PathBuf);

impl Taxonomy for RawDir {
    fn subtree(&mut self, taxid: u64, _ranks: &[&str], level: Level) -> Result<Edges> {
        let path = level.raw_path(&self.0, taxid);
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        parse_answer(&text, taxid, &path.display().to_string())
    }
}

/// A validly named species, not a placeholder ("Mycobacterium sp. X", "cf. triplex", "'isolate 23'").
#[must_use]
pub fn is_formal(name: &str) -> bool {
    !name.contains(" sp.") && !name.contains(" cf.") && !name.contains(['\'', '"'])
}

/// "Mycobacterium intracellulare subsp. chimaera" → "Mycobacterium chimaera" (canonical genus),
/// and the same for NCBI's "variant" biotypes, how the *M. tuberculosis* complex members are
/// named since they were demoted from species ("Mycobacterium tuberculosis variant bovis" →
/// "Mycobacterium bovis"); `None` for any other name.
#[must_use]
pub fn subspecies_as_species(name: &str) -> Option<String> {
    let (head, rest) = name
        .split_once(" subsp. ")
        .or_else(|| name.split_once(" variant "))?;
    let epithet = rest.split_whitespace().next()?;
    let canonical = canonical_species(head);
    let genus = canonical.split_whitespace().next().unwrap_or_default();
    Some(format!("{genus} {epithet}"))
}

/// Display label of a group without a curated one: "Mycobacterium simiae complex" →
/// "M. simiae complex".
#[must_use]
pub fn short_label(group: &str) -> String {
    match group.split_once(' ') {
        Some((genus, rest)) if !rest.is_empty() => {
            let initial: String = genus.chars().take(1).collect();
            format!("{initial}. {rest}")
        }
        _ => group.to_owned(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Ncbi,
    Curated,
}

impl Source {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ncbi => "ncbi",
            Self::Curated => "curated",
        }
    }
}

/// One row of `species_groups.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub group: String,
    pub label: String,
    /// Canonical species name ([`canonical_species`]).
    pub species: String,
    pub source: Source,
    pub group_taxid: String,
    pub species_taxid: String,
    pub ncbi_assemblies: String,
    /// NCBI spelling where it differs from `species`.
    pub ncbi_name: String,
}

impl Member {
    fn curated(group: &str, label: &str, species: String) -> Self {
        Self {
            group: group.to_owned(),
            label: label.to_owned(),
            species,
            source: Source::Curated,
            group_taxid: String::new(),
            species_taxid: String::new(),
            ncbi_assemblies: String::new(),
            ncbi_name: String::new(),
        }
    }

    fn row(&self) -> Vec<&str> {
        vec![
            &self.group,
            &self.label,
            &self.species,
            self.source.as_str(),
            &self.group_taxid,
            &self.species_taxid,
            &self.ncbi_assemblies,
            &self.ncbi_name,
        ]
    }
}

/// One row of `groups.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    pub group: String,
    pub label: String,
    pub source: Source,
    pub group_taxid: Option<u64>,
    /// Species nodes below the group, placeholders included (curated: the curated species).
    pub species: usize,
    pub formal_species: usize,
    /// Formal species with at least one assembly (`None` for a curated group).
    pub species_with_assemblies: Option<usize>,
}

impl GroupRow {
    fn row(&self) -> Vec<String> {
        vec![
            self.group.clone(),
            self.label.clone(),
            self.source.as_str().to_owned(),
            self.group_taxid.map(|t| t.to_string()).unwrap_or_default(),
            self.species.to_string(),
            self.formal_species.to_string(),
            self.species_with_assemblies
                .map(|n| n.to_string())
                .unwrap_or_default(),
        ]
    }
}

/// The curated table: group → label, the curated species with their note, and the extra NCBI
/// taxa (taxid → group).
#[derive(Clone, Debug, Default)]
pub struct Curated {
    pub labels: OrderMap<String, String>,
    pub members: Vec<(Member, String)>,
    pub extra_taxa: BTreeMap<u64, String>,
}

/// Parses the curated `species_groups.tsv` (group, label, species, taxid, note); `file` names it
/// in error messages.
///
/// # Errors
///
/// A missing column, a row without group or label, a group with two labels, a row with both
/// species and taxid, a taxid or group listed twice, or a taxid that is no number.
pub fn parse_curated(file: &str, text: &str) -> Result<Curated> {
    let table = Table::parse(file, text)?;
    table.require(&["group", "label", "species"])?;
    let mut curated = Curated::default();
    for row in table.rows() {
        let error = |message: String| Error::Curated {
            file: file.to_owned(),
            line: row.line,
            message,
        };
        let (group, label, species) = (
            row.get("group").trim(),
            row.get("label").trim(),
            row.get("species").trim(),
        );
        let taxid = row.get("taxid").trim();
        if group.is_empty() || label.is_empty() {
            return Err(error("group and label are required".to_owned()));
        }
        let known = curated
            .labels
            .entry(group.to_owned())
            .or_insert_with(|| label.to_owned());
        if known != label {
            return Err(error(format!(
                "group {group:?} has labels {known:?} and {label:?}"
            )));
        }
        if !taxid.is_empty() && !species.is_empty() {
            return Err(error("a row has either a species or a taxid".to_owned()));
        }
        if !taxid.is_empty() {
            let number: u64 = taxid.parse().map_err(|_| Error::NotANumber {
                file: file.to_owned(),
                line: row.line,
                column: "taxid".to_owned(),
                value: taxid.to_owned(),
            })?;
            if curated.extra_taxa.contains_key(&number)
                || curated.extra_taxa.values().any(|g| g == group)
            {
                return Err(error(format!(
                    "taxid {taxid} / group {group:?} listed twice"
                )));
            }
            curated.extra_taxa.insert(number, group.to_owned());
        }
        if !species.is_empty() {
            curated.members.push((
                Member::curated(group, label, canonical_species(species)),
                row.get("note").to_owned(),
            ));
        }
    }
    Ok(curated)
}

/// Reads the curated table. See [`parse_curated`].
///
/// # Errors
///
/// As [`parse_curated`], or the file can't be read.
pub fn load_curated(path: &Path) -> Result<Curated> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    parse_curated(&path.display().to_string(), &text)
}

/// Result of the species-groups step.
#[derive(Clone, Debug, Default)]
pub struct SpeciesGroups {
    /// Sorted by (group, species).
    pub members: Vec<Member>,
    pub groups: Vec<GroupRow>,
    /// Progress lines (what the Python script prints on stdout).
    pub log: Vec<String>,
    pub warnings: Vec<String>,
}

impl SpeciesGroups {
    #[must_use]
    pub fn species_groups_tsv(&self) -> String {
        let rows: Vec<Vec<&str>> = self.members.iter().map(Member::row).collect();
        render(&SPECIES_GROUPS_HEADER, &rows)
    }

    #[must_use]
    pub fn groups_tsv(&self) -> String {
        let rows: Vec<Vec<String>> = self.groups.iter().map(GroupRow::row).collect();
        render(&GROUPS_HEADER, &rows)
    }

    /// Writes `species_groups.tsv` and `groups.tsv` to `dir` (created if needed).
    ///
    /// # Errors
    ///
    /// A file can't be written.
    pub fn write(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir).map_err(|source| Error::Io {
            path: dir.to_owned(),
            source,
        })?;
        write_atomic(&dir.join("species_groups.tsv"), self.species_groups_tsv())?;
        write_atomic(&dir.join("groups.tsv"), self.groups_tsv())
    }
}

struct Collector<'t, T: Taxonomy + ?Sized> {
    taxonomy: &'t mut T,
    by_species: HashMap<String, Member>,
    log: Vec<String>,
}

impl<T: Taxonomy + ?Sized> Collector<'_, T> {
    /// Adds the formal species below an NCBI taxon, and their subspecies under the species name
    /// the subspecies epithet makes ([`subspecies_as_species`]); returns the `groups.tsv` row.
    fn collect_group(
        &mut self,
        group_taxid: u64,
        group_name: &str,
        label: &str,
        edges: &Edges,
    ) -> Result<GroupRow> {
        let species: Vec<(&str, &Edge)> = edges
            .iter()
            .filter(|(_, e)| e.has_rank("SPECIES"))
            .collect();
        let formal: Vec<(&str, &Edge)> = species
            .iter()
            .copied()
            .filter(|(_, e)| is_formal(&e.scientific_name))
            .collect();
        for &(taxid, edge) in &formal {
            let ncbi_name = &edge.scientific_name;
            let name = canonical_species(ncbi_name);
            if let Some(known) = self.by_species.get(&name) {
                return Err(Error::SpeciesGroups(format!(
                    "{name}: in NCBI groups {:?} and {group_name:?}",
                    known.group
                )));
            }
            let member = Member {
                group: group_name.to_owned(),
                label: label.to_owned(),
                species: name.clone(),
                source: Source::Ncbi,
                group_taxid: group_taxid.to_string(),
                species_taxid: taxid.to_owned(),
                ncbi_assemblies: edge.assembly_count.unwrap_or(0).to_string(),
                ncbi_name: if *ncbi_name == name {
                    String::new()
                } else {
                    ncbi_name.clone()
                },
            };
            self.by_species.insert(name, member);
        }
        let mut subspecies: Vec<(String, Member)> = Vec::new();
        for &(taxid, edge) in &formal {
            if edge.children_status.as_deref() == Some("NO_VISIBLE_CHILDREN") {
                continue;
            }
            let number: u64 = taxid.parse().map_err(|_| {
                Error::SpeciesGroups(format!("taxid {taxid:?} of {group_name:?} is no number"))
            })?;
            let mut below = self
                .taxonomy
                .subtree(number, SUBSPECIES_RANKS, Level::Species)?;
            below.0.sort_by(|a, b| a.0.cmp(&b.0));
            let parent = canonical_species(&edge.scientific_name);
            for (sub_taxid, sub_edge) in below.iter() {
                let ncbi_name = &sub_edge.scientific_name;
                if !SUBSPECIES_RANKS.iter().any(|r| sub_edge.has_rank(r)) || !is_formal(ncbi_name) {
                    continue;
                }
                let Some(name) = subspecies_as_species(ncbi_name) else {
                    continue;
                };
                if name != parent {
                    let member = Member {
                        group: group_name.to_owned(),
                        label: label.to_owned(),
                        species: name.clone(),
                        source: Source::Ncbi,
                        group_taxid: group_taxid.to_string(),
                        species_taxid: sub_taxid.to_owned(),
                        ncbi_assemblies: sub_edge.assembly_count.unwrap_or(0).to_string(),
                        ncbi_name: ncbi_name.clone(),
                    };
                    subspecies.push((name, member));
                }
            }
        }
        let mut n_subspecies = 0;
        for (name, member) in subspecies {
            // A species of that name (or an earlier subspecies) wins.
            if let std::collections::hash_map::Entry::Vacant(slot) = self.by_species.entry(name) {
                slot.insert(member);
                n_subspecies += 1;
            }
        }
        let n_assembly = formal
            .iter()
            .filter(|(_, e)| e.assembly_count.unwrap_or(0) > 0)
            .count();
        self.log.push(format!(
            "{group_name} ({group_taxid}): {} species, {} formal ({} placeholders left out), \
             {n_assembly} with assemblies, {n_subspecies} subspecies listed as species",
            species.len(),
            formal.len(),
            species.len() - formal.len()
        ));
        Ok(GroupRow {
            group: group_name.to_owned(),
            label: label.to_owned(),
            source: Source::Ncbi,
            group_taxid: Some(group_taxid),
            species: species.len(),
            formal_species: formal.len(),
            species_with_assemblies: Some(n_assembly),
        })
    }
}

/// Builds the species groups below `family_taxid` from `taxonomy` and the curated table
/// (`curated_name` names it in error messages).
///
/// # Errors
///
/// A taxonomy answer is missing or invalid, or a check of step 04 fails: a species in two NCBI
/// groups, a curated taxid that is already an NCBI group or whose NCBI name differs from its
/// group, a species curated twice, or a curated species already in an NCBI group without
/// `override` in its note.
pub fn build<T: Taxonomy + ?Sized>(
    curated: &Curated,
    curated_name: &str,
    family_taxid: u64,
    taxonomy: &mut T,
) -> Result<SpeciesGroups> {
    let family = taxonomy.subtree(family_taxid, &GROUP_RANKS, Level::Group)?;
    let mut groups: Vec<(u64, &Edge)> = Vec::new();
    for (taxid, edge) in family.iter() {
        if GROUP_RANKS.iter().any(|rank| edge.has_rank(rank)) {
            let number = taxid.parse().map_err(|_| {
                Error::SpeciesGroups(format!("taxid {taxid:?} of the family is no number"))
            })?;
            groups.push((number, edge));
        }
    }
    groups.sort_by(|a, b| a.1.scientific_name.cmp(&b.1.scientific_name));
    if groups.is_empty() {
        return Err(Error::SpeciesGroups(format!(
            "no {} node below taxon {family_taxid}",
            GROUP_RANKS.join("/")
        )));
    }

    let mut collector = Collector {
        taxonomy,
        by_species: HashMap::new(),
        log: Vec::new(),
    };
    let mut group_rows = Vec::new();
    for &(group_taxid, group) in &groups {
        let group_name = &group.scientific_name;
        let label = curated
            .labels
            .get(group_name)
            .cloned()
            .unwrap_or_else(|| short_label(group_name));
        let edges = collector
            .taxonomy
            .subtree(group_taxid, &["SPECIES"], Level::Group)?;
        group_rows.push(collector.collect_group(group_taxid, group_name, &label, &edges)?);
    }

    let group_taxids: HashSet<u64> = groups.iter().map(|(taxid, _)| *taxid).collect();
    let mut ncbi_groups: HashSet<String> = groups
        .iter()
        .map(|(_, g)| g.scientific_name.clone())
        .collect();
    for (&taxid, group_name) in &curated.extra_taxa {
        if group_taxids.contains(&taxid) {
            return Err(Error::SpeciesGroups(format!(
                "taxid {taxid} ({group_name:?}) is already an NCBI species group; drop its taxid"
            )));
        }
        let edges = collector
            .taxonomy
            .subtree(taxid, &["SPECIES"], Level::Group)?;
        let node_name = edges
            .get(&taxid.to_string())
            .map(|e| e.scientific_name.as_str())
            .unwrap_or_default();
        if node_name != group_name {
            return Err(Error::SpeciesGroups(format!(
                "taxid {taxid} is {node_name:?} in NCBI, not {group_name:?} as in {curated_name}"
            )));
        }
        group_rows.push(collector.collect_group(
            taxid,
            group_name,
            &curated.labels[group_name],
            &edges,
        )?);
        ncbi_groups.insert(group_name.clone());
    }

    let warnings = unused_labels(curated, &ncbi_groups);
    let mut by_species = collector.by_species;
    let mut log = collector.log;
    merge_curated(
        curated,
        &ncbi_groups,
        &mut by_species,
        &mut group_rows,
        &mut log,
    )?;

    let mut members: Vec<Member> = by_species.into_values().collect();
    members.sort_by(|a, b| (&a.group, &a.species).cmp(&(&b.group, &b.species)));
    log.push(format!(
        "{} species of {} groups",
        members.len(),
        group_rows.len()
    ));
    Ok(SpeciesGroups {
        members,
        groups: group_rows,
        log,
        warnings,
    })
}

/// A warning for each curated label of a group that is neither an NCBI group nor has curated
/// species, sorted by group.
fn unused_labels(curated: &Curated, ncbi_groups: &HashSet<String>) -> Vec<String> {
    let curated_groups: HashSet<&str> = curated
        .members
        .iter()
        .map(|(m, _)| m.group.as_str())
        .collect();
    let mut unused: Vec<&String> = curated
        .labels
        .keys()
        .filter(|g| !ncbi_groups.contains(*g) && !curated_groups.contains(g.as_str()))
        .collect();
    unused.sort();
    unused
        .into_iter()
        .map(|g| {
            format!("curated label for {g:?}, which is no NCBI group and has no curated species")
        })
        .collect()
}

/// Adds the curated species (step 4 of the module docs) and a `groups.tsv` row per curated group
/// that is no NCBI group.
fn merge_curated(
    curated: &Curated,
    ncbi_groups: &HashSet<String>,
    by_species: &mut HashMap<String, Member>,
    group_rows: &mut Vec<GroupRow>,
    log: &mut Vec<String>,
) -> Result<()> {
    let mut curated_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (original, note) in &curated.members {
        let mut member = original.clone();
        if let Some(known) = by_species.get(&member.species) {
            if known.source == Source::Curated {
                return Err(Error::SpeciesGroups(format!(
                    "{}: listed twice in the curated table (genus synonyms count as one)",
                    member.species
                )));
            }
            if !note.contains("override") {
                return Err(Error::SpeciesGroups(format!(
                    "{}: curated in {:?} but already in {:?} ({}); write `override` in the note to move it",
                    member.species,
                    member.group,
                    known.group,
                    known.source.as_str()
                )));
            }
            member.ncbi_name.clone_from(&known.ncbi_name);
        }
        if !ncbi_groups.contains(&member.group) {
            *curated_counts.entry(original.group.as_str()).or_default() += 1;
        }
        by_species.insert(member.species.clone(), member);
    }
    for (group_name, count) in curated_counts {
        group_rows.push(GroupRow {
            group: group_name.to_owned(),
            label: curated.labels[group_name].clone(),
            source: Source::Curated,
            group_taxid: None,
            species: count,
            formal_species: count,
            species_with_assemblies: None,
        });
        log.push(format!("{group_name} (curated): {count} species"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers held in memory, keyed by (taxid, level).
    struct Fake(HashMap<(u64, Level), Edges>);

    impl Taxonomy for Fake {
        fn subtree(&mut self, taxid: u64, _: &[&str], level: Level) -> Result<Edges> {
            self.0
                .get(&(taxid, level))
                .cloned()
                .ok_or_else(|| Error::SpeciesGroups(format!("no answer for {taxid}")))
        }
    }

    fn edge(name: &str, rank: &str, assemblies: Option<u64>, children: bool) -> Edge {
        Edge {
            scientific_name: name.to_owned(),
            rank: Some(rank.to_owned()),
            assembly_count: assemblies,
            children_status: Some(
                if children {
                    "HAS_MORE_CHILDREN"
                } else {
                    "NO_VISIBLE_CHILDREN"
                }
                .to_owned(),
            ),
        }
    }

    fn edges(list: &[(&str, Edge)]) -> Edges {
        Edges(
            list.iter()
                .map(|(k, e)| ((*k).to_owned(), e.clone()))
                .collect(),
        )
    }

    /// Family 1 with group 10 (MAC: avium with subspecies, intracellulare with subsp.
    /// chimaera, a placeholder) and genus 20 (Mycobacteroides, extra taxon).
    fn fake() -> Fake {
        let mut answers = HashMap::new();
        answers.insert(
            (1, Level::Group),
            edges(&[
                ("1", edge("Mycobacteriaceae", "FAMILY", None, true)),
                (
                    "10",
                    edge(
                        "Mycobacterium avium complex (MAC)",
                        "SPECIES_GROUP",
                        None,
                        true,
                    ),
                ),
            ]),
        );
        answers.insert(
            (10, Level::Group),
            edges(&[
                ("11", edge("Mycobacterium avium", "SPECIES", Some(5), true)),
                (
                    "12",
                    edge("Mycobacterium intracellulare", "SPECIES", Some(0), true),
                ),
                (
                    "13",
                    edge("Mycobacterium sp. MAC-1", "SPECIES", Some(2), false),
                ),
            ]),
        );
        answers.insert(
            (11, Level::Species),
            edges(&[(
                "111",
                edge(
                    "Mycobacterium avium subsp. avium",
                    "SUBSPECIES",
                    Some(1),
                    false,
                ),
            )]),
        );
        answers.insert(
            (12, Level::Species),
            edges(&[
                (
                    "122",
                    edge(
                        "Mycobacterium intracellulare subsp. yongonense",
                        "SUBSPECIES",
                        Some(1),
                        false,
                    ),
                ),
                (
                    "121",
                    edge(
                        "Mycobacterium intracellulare subsp. chimaera",
                        "SUBSPECIES",
                        Some(3),
                        false,
                    ),
                ),
                (
                    "123",
                    edge("Mycobacterium intracellulare 9", "STRAIN", None, false),
                ),
            ]),
        );
        answers.insert(
            (20, Level::Group),
            edges(&[
                ("20", edge("Mycobacteroides", "GENUS", None, true)),
                (
                    "21",
                    edge("Mycobacteroides abscessus", "SPECIES", Some(9), false),
                ),
                (
                    "22",
                    edge("Mycobacteroides chelonae", "SPECIES", Some(4), false),
                ),
            ]),
        );
        Fake(answers)
    }

    const CURATED: &str = "group\tlabel\tspecies\ttaxid\tnote
Mycobacterium avium complex (MAC)\tM. avium complex (MAC)\t\t\t
Mycobacterium kansasii complex\tM. kansasii complex\tMycobacterium kansasii\t\t
Mycobacterium kansasii complex\tM. kansasii complex\tMycolicibacter gastri\t\t
Mycobacteroides\tM. chelonae/abscessus complex\t\t20\t
Unused group\tU\t\t\t
";

    #[test]
    fn builds_groups() {
        let curated = parse_curated("c.tsv", CURATED).unwrap();
        let result = build(&curated, "c.tsv", 1, &mut fake()).unwrap();
        let rows: Vec<(&str, &str, &str, &str)> = result
            .members
            .iter()
            .map(|m| {
                (
                    m.group.as_str(),
                    m.species.as_str(),
                    m.species_taxid.as_str(),
                    m.ncbi_name.as_str(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            // Sorted by (group, species) as Python sorts strings: "Mycobacterium …" < "Mycobacteroides".
            [
                (
                    "Mycobacterium avium complex (MAC)",
                    "Mycobacterium avium",
                    "11",
                    ""
                ),
                (
                    "Mycobacterium avium complex (MAC)",
                    "Mycobacterium chimaera",
                    "121",
                    "Mycobacterium intracellulare subsp. chimaera"
                ),
                (
                    "Mycobacterium avium complex (MAC)",
                    "Mycobacterium intracellulare",
                    "12",
                    ""
                ),
                (
                    "Mycobacterium avium complex (MAC)",
                    "Mycobacterium yongonense",
                    "122",
                    "Mycobacterium intracellulare subsp. yongonense"
                ),
                (
                    "Mycobacterium kansasii complex",
                    "Mycobacterium gastri",
                    "",
                    ""
                ),
                (
                    "Mycobacterium kansasii complex",
                    "Mycobacterium kansasii",
                    "",
                    ""
                ),
                (
                    "Mycobacteroides",
                    "Mycobacterium abscessus",
                    "21",
                    "Mycobacteroides abscessus"
                ),
                (
                    "Mycobacteroides",
                    "Mycobacterium chelonae",
                    "22",
                    "Mycobacteroides chelonae"
                ),
            ]
        );
        assert_eq!(
            result.groups_tsv(),
            "group\tlabel\tsource\tgroup_taxid\tspecies\tformal_species\tspecies_with_assemblies
Mycobacterium avium complex (MAC)\tM. avium complex (MAC)\tncbi\t10\t3\t2\t1
Mycobacteroides\tM. chelonae/abscessus complex\tncbi\t20\t2\t2\t2
Mycobacterium kansasii complex\tM. kansasii complex\tcurated\t\t2\t2\t
"
        );
        assert_eq!(result.warnings.len(), 1);
        assert!(result.warnings[0].contains("Unused group"));
        // `intracellulare` has assembly_count 0: written as 0.
        let intracellulare = result
            .members
            .iter()
            .find(|m| m.species == "Mycobacterium intracellulare")
            .unwrap();
        assert_eq!(intracellulare.ncbi_assemblies, "0");
    }

    #[test]
    fn curated_species_in_ncbi_group_needs_override() {
        let text = format!(
            "{CURATED}Mycobacterium kansasii complex\tM. kansasii complex\tMycobacterium chimaera\t\tmoved\n"
        );
        let curated = parse_curated("c.tsv", &text).unwrap();
        let error = build(&curated, "c.tsv", 1, &mut fake()).unwrap_err();
        assert!(
            error.to_string().contains("write `override` in the note"),
            "{error}"
        );

        let text = text.replace("\tmoved", "\toverride: moved");
        let curated = parse_curated("c.tsv", &text).unwrap();
        let result = build(&curated, "c.tsv", 1, &mut fake()).unwrap();
        let chimaera = result
            .members
            .iter()
            .find(|m| m.species == "Mycobacterium chimaera")
            .unwrap();
        assert_eq!(chimaera.group, "Mycobacterium kansasii complex");
        assert_eq!(chimaera.source, Source::Curated);
        assert_eq!(
            chimaera.ncbi_name,
            "Mycobacterium intracellulare subsp. chimaera"
        );
    }

    #[test]
    fn curated_species_twice() {
        let text = format!(
            "{CURATED}Mycobacterium kansasii complex\tM. kansasii complex\tMycobacterium gastri\t\t\n"
        );
        let curated = parse_curated("c.tsv", &text).unwrap();
        let error = build(&curated, "c.tsv", 1, &mut fake()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("listed twice in the curated table")
        );
    }

    #[test]
    fn extra_taxon_name_must_match() {
        let text = CURATED.replace("Mycobacteroides\tM.", "Mycobacteroidaceae\tM.");
        let curated = parse_curated("c.tsv", &text).unwrap();
        let error = build(&curated, "c.tsv", 1, &mut fake()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "taxid 20 is \"Mycobacteroides\" in NCBI, not \"Mycobacteroidaceae\" as in c.tsv"
        );
        let text = CURATED.replace("\t20\t", "\t10\t");
        let curated = parse_curated("c.tsv", &text).unwrap();
        let error = build(&curated, "c.tsv", 1, &mut fake()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("is already an NCBI species group")
        );
    }

    #[test]
    fn species_in_two_ncbi_groups() {
        let mut fake = fake();
        fake.0.get_mut(&(20, Level::Group)).unwrap().0.push((
            "23".to_owned(),
            edge("Mycolicibacterium avium", "SPECIES", None, false),
        ));
        let curated = parse_curated("c.tsv", CURATED).unwrap();
        let error = build(&curated, "c.tsv", 1, &mut fake).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Mycobacterium avium: in NCBI groups \"Mycobacterium avium complex (MAC)\" and \"Mycobacteroides\""
        );
    }

    #[test]
    fn curated_table_checks() {
        let header = "group\tlabel\tspecies\ttaxid\tnote\n";
        let check = |rows: &str| parse_curated("c.tsv", &format!("{header}{rows}"));
        assert!(matches!(
            check("G\t\tM. x\t\t\n"),
            Err(Error::Curated { line: 2, .. })
        ));
        let error = check("G\tA\t\t\t\nG\tB\t\t\t\n").unwrap_err();
        assert_eq!(
            error.to_string(),
            "c.tsv:3: group \"G\" has labels \"A\" and \"B\""
        );
        assert!(
            check("G\tA\tM. x\t5\t\n")
                .unwrap_err()
                .to_string()
                .contains("either a species or a taxid")
        );
        assert!(
            check("G\tA\t\t5\t\nH\tB\t\t5\t\n")
                .unwrap_err()
                .to_string()
                .contains("listed twice")
        );
        assert!(
            check("G\tA\t\t5\t\nG\tA\t\t6\t\n")
                .unwrap_err()
                .to_string()
                .contains("listed twice")
        );
        assert!(matches!(
            check("G\tA\t\tx5\t\n"),
            Err(Error::NotANumber { .. })
        ));
    }

    #[test]
    fn name_helpers() {
        assert!(is_formal("Mycobacterium avium"));
        assert!(!is_formal("Mycobacterium sp. 1"));
        assert!(!is_formal("Mycobacterium cf. triplex"));
        assert!(!is_formal("Mycobacteriaceae bacterium 'ARUP UnID 416'"));
        assert_eq!(
            subspecies_as_species("Mycolicibacterium fortuitum subsp. acetamidolyticum").as_deref(),
            Some("Mycobacterium acetamidolyticum")
        );
        assert_eq!(subspecies_as_species("Mycobacterium avium"), None);
        assert_eq!(subspecies_as_species("Mycobacterium avium subsp. "), None);
        assert_eq!(
            short_label("Mycobacterium simiae complex"),
            "M. simiae complex"
        );
        assert_eq!(short_label("Nocardia"), "Nocardia");
    }

    #[test]
    fn answers_keep_json_order() {
        let text = r#"{"edges": {"9": {"scientific_name": "b", "rank": "SPECIES"},
                                  "10": {"scientific_name": "a", "visible_children": [1]}}}"#;
        let edges = parse_answer(text, 1, "x").unwrap();
        assert_eq!(
            edges.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            ["9", "10"]
        );
        assert!(matches!(
            parse_answer(r#"{"edges": {}}"#, 1, "x"),
            Err(Error::SpeciesGroups(_))
        ));
        assert!(matches!(
            parse_answer("{}", 1, "x"),
            Err(Error::SpeciesGroups(_))
        ));
        assert!(matches!(parse_answer("[", 1, "x"), Err(Error::Json { .. })));
    }
}
