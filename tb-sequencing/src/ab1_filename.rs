//! Parsing of routine Sanger (AB1) file names into a sample ID and the gene/amplicon sequenced.
//!
//! Naming conventions (lab numbers, rpoB regions, label-only 16S reads) are documented in
//! `docs/FILENAME_PARSING.md`; primer names are those of `tb-refs/data/primers.tsv` (the lab's
//! primer table, described in `docs/PRIMERS.md`; `tb-refs/data/PRIMERS.md` is the frozen
//! description from the handbooks).
//!
//! A name looks like `<lab number><sep><marker/primer part>[_<run date>_<time>_<well>].ab1`, e.g.
//! `2014900010_clr_mclr_21r_2014-08-04_12-04-17_H05.ab1` or `2025900075 rpoB_rpoB-2573f.ab1`.
//! Gene keywords are matched only in the marker part, so digits of the lab number or run date
//! never trigger a rule.

use std::collections::HashMap;
use std::ops::Range;
use std::path::Path;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

pub use super::rpob::RpoBRegion;

/// Gene/amplicon an AB1 read was sequenced for, i.e. which `identify_sequence_*` analysis it gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ab1Gene {
    /// erm(41), *M. abscessus* macrolide resistance (erm41f/r, erm41f2/r2, ermprom).
    Erm41,
    /// hsp65 / groEL2 (TB-11 / TB-12(w), "65kDa").
    Hsp65,
    /// rpoB, with the region the read covers (NTM 2573f/3337r or one of the Mtb regions).
    RpoB(RpoBRegion),
    /// 16S rRNA 5' part (Mbak283f/264r/259r, sequenced with Mbak14).
    Rrs16S,
    /// 16S rRNA 3' end (Bact-1098s / 1525a), species ID.
    Rrs3End,
    /// *M. tuberculosis* complex rrs, aminoglycoside / capreomycin resistance (#289 / #261).
    RrsMtb,
    /// 23S rRNA, NTM macrolide resistance (MCLR 19F / 21R).
    Rrl,
    /// *M. tuberculosis* complex 23S rRNA, linezolid resistance (SP1 F / SP2 R mod).
    RrlMtb,
    /// pncA (pncA-Ber-fw / rv).
    PncA,
    /// inhA and its fabG1 promoter, isoniazid / ethionamide resistance (inhA-for/-rev,
    /// inhAprom-for/-rev).
    InhA,
    /// katG, isoniazid resistance (katG_core_for/_rev).
    KatG,
    /// Rv0678 (mmpR5), bedaquiline / clofazimine resistance (Rv0678-F4/-R1 and the
    /// protocol's alternative primers -F1, -F2, -R2).
    Rv0678,
    /// atpE, bedaquiline resistance (atpE Forward/Reverse).
    AtpE,
    /// ethA, ethionamide resistance (ethAf1_mod/ethAr1_mod and ethAf2_mod/ethAr2_mod).
    EthA,
    /// ddn (Rv3547), delamanid / pretomanid resistance (Rv3547_F/_R).
    Ddn,
    /// embB, ethambutol resistance (embB-1f_mod2/embB-1r and embB-2f/embB-2r).
    EmbB,
    /// gyrA, fluoroquinolone resistance of the complex (gyrA 174-f1/gyrA 72-r2).
    GyrA,
    /// rpsL, streptomycin resistance of the complex (S13/S16).
    RpsL,
    /// tlyA, capreomycin resistance of the complex (tlyAF3/tlyAR3 and the Mtb_tlyA pairs).
    TlyA,
}

impl Ab1Gene {
    /// Every analyzed gene/amplicon, in menu order.
    pub const ALL: [Self; 22] = [
        Self::Erm41,
        Self::Hsp65,
        Self::RpoB(RpoBRegion::Ntm),
        Self::RpoB(RpoBRegion::MtbRrdr),
        Self::RpoB(RpoBRegion::Mtb5Prime),
        Self::RpoB(RpoBRegion::MtbXpert),
        Self::Rrs16S,
        Self::Rrs3End,
        Self::RrsMtb,
        Self::Rrl,
        Self::RrlMtb,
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

    /// `true` for the resistance assays of the *M. tuberculosis* complex (handbook 32.43600,
    /// *Spezielle Untersuchungen*): rpoB RRDR (TR1/TR2b, 32.43612), rpoB 5' (Tb176, 32.43619),
    /// rpoB Xpert region (research protocol NZM 21), rrs (#289/#261, 32.43613), 23S
    /// (SP1 F / SP2 R mod, 32.43604), pncA (pncA-Ber, 32.43616), inhA with its fabG1
    /// promoter (32.43609), katG (32.43610), Rv0678 / mmpR5 (32.43620), atpE (32.43618), ethA
    /// (32.43607), ddn (research protocol NZM 1), embB (32.43603), gyrA (32.43611), rpsL
    /// (32.43615) and tlyA (32.43621).
    /// They are run on cultures or
    /// extracts already known to be the complex, from the LightCycler MTB probe (32.43522), the
    /// MPT64 antigen test or GenoType MTBC (32.43502), none of which this app sees; so their
    /// reads identify nothing ([`crate::batch::identifying_assay`]) and only warn when they
    /// don't look like the complex ([`crate::batch::NotMtbc`]).
    #[must_use]
    pub const fn is_mtbc_resistance_assay(self) -> bool {
        matches!(
            self,
            Self::RpoB(RpoBRegion::MtbRrdr | RpoBRegion::Mtb5Prime | RpoBRegion::MtbXpert)
                | Self::RrsMtb
                | Self::RrlMtb
                | Self::PncA
                | Self::InhA
                | Self::KatG
                | Self::Rv0678
                | Self::AtpE
                | Self::EthA
                | Self::Ddn
                | Self::EmbB
                | Self::GyrA
                | Self::RpsL
                | Self::TlyA
        )
    }

    /// Bit of this gene in an [`Ab1GeneSet`]. The values are saved in the config, so an
    /// existing one must not change.
    const fn bit(self) -> u32 {
        let index = match self {
            Self::Erm41 => 0,
            Self::Hsp65 => 1,
            Self::RpoB(RpoBRegion::Ntm) => 2,
            Self::RpoB(RpoBRegion::MtbRrdr) => 3,
            Self::RpoB(RpoBRegion::Mtb5Prime) => 4,
            Self::RpoB(RpoBRegion::MtbXpert) => 5,
            Self::Rrs16S => 6,
            Self::Rrs3End => 7,
            Self::RrsMtb => 8,
            Self::Rrl => 9,
            Self::RrlMtb => 10,
            Self::PncA => 11,
            Self::InhA => 12,
            Self::KatG => 13,
            Self::Rv0678 => 14,
            Self::AtpE => 15,
            Self::EthA => 16,
            Self::Ddn => 17,
            Self::EmbB => 18,
            Self::GyrA => 19,
            Self::RpsL => 20,
            Self::TlyA => 21,
        };
        1 << index
    }

    /// The gene label stored in [`SampleSusceptibilityRecord::gene`](super::batch::SampleSusceptibilityRecord)
    /// (and therefore in the disk cache and CSV exports).
    pub fn label(self) -> &'static str {
        match self {
            Self::Erm41 => "erm(41)",
            Self::Hsp65 => "hsp65",
            Self::RpoB(region) => region.label(),
            Self::Rrs16S => "16S",
            Self::Rrs3End => "16S 3'-End",
            Self::RrsMtb => "rrs Mtb",
            Self::Rrl => "rrl",
            Self::RrlMtb => "rrl Mtb",
            Self::PncA => "pncA",
            Self::InhA => "inhA",
            Self::KatG => "katG",
            Self::Rv0678 => "Rv0678",
            Self::AtpE => "atpE",
            Self::EthA => "ethA",
            Self::Ddn => "ddn",
            Self::EmbB => "embB",
            Self::GyrA => "gyrA",
            Self::RpsL => "rpsL",
            Self::TlyA => "tlyA",
        }
    }
}

/// A selection of [`Ab1Gene`]s. It stores the deselected genes, so the default selects every
/// gene, including ones added after the config was saved.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Deserialize, Serialize)]
pub struct Ab1GeneSet {
    /// One bit per [`Ab1Gene`] that is *not* selected.
    deselected: u32,
}

impl Ab1GeneSet {
    pub const ALL: Self = Self { deselected: 0 };

    pub const fn contains(self, gene: Ab1Gene) -> bool {
        self.deselected & gene.bit() == 0
    }

    pub const fn toggle(&mut self, gene: Ab1Gene) {
        self.deselected ^= gene.bit();
    }
}

/// Extract `(sample_id, gene)` from an AB1 filename.
///
/// `sample_id` is the normalised 10-digit lab number (`YYYY` + 6-digit counter, see
/// [`find_lab_number`]), or the whole file stem when the name carries none.
/// `gene` is inferred from keywords in the marker part of the name (see [`gene_from_marker`]);
/// `None` means no analysis applies (unknown marker, or an rpoB read of a region without
/// references, e.g. the *M. abscessus* MAB amplicon).
pub fn parse_ab1_filename(name: &str) -> (String, Option<Ab1Gene>) {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let lab = find_lab_number(stem);
    let marker = marker_part(stem, lab.as_ref().map(|(_, span)| span.clone()));
    let sample_id = lab.map_or_else(|| stem.to_string(), |(id, _)| id);
    (sample_id, gene_from_marker(&marker))
}

/// The lab number (TNR) of an AB1 file name: normalised to 10 digits (the sample ID of
/// [`parse_ab1_filename`]) and as written in the name (`2010_900008`, `900002` for a name of a
/// run up to 2012), which a file-name search finds. `None` if the name carries none.
pub fn lab_number(name: &str) -> Option<(String, String)> {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    find_lab_number(stem).map(|(id, span)| (id, stem[span].to_string()))
}

/// What a read was amplified from, as the marker part of its file name tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ab1Origin {
    /// A culture of the sample: `LC<n>` (`LC1`, `TB LC2`), from the LightCycler differentiation
    /// of cultures (handbook 32.43522). The number is not used: it doesn't reliably tell
    /// cultures apart.
    Culture,
    /// Direct detection from the clinical material, without culture: `MTB`, `MTB1`, `Mtb E12`
    /// (handbook 32.43325). Only 16S reads carry it; elsewhere "Mtb" names an *M. tuberculosis*
    /// region.
    Direct,
    /// No tag: the reads of the refining genes (rpoB, erm(41), hsp65, 16S 3' end, …) and
    /// untagged 16S reads.
    Untagged,
}

/// The origin of a read ([`Ab1Origin`]) and whether it is a repeat of an earlier read of the
/// same extract (`rep`, `rep1`, `wdh`), from its file name.
pub fn ab1_origin(name: &str) -> (Ab1Origin, bool) {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let lab = find_lab_number(stem);
    let marker = marker_part(stem, lab.map(|(_, span)| span));
    let toks = tokens(&marker);
    let tagged = |prefix: &str| toks.iter().any(|t| is_tag(t, prefix));
    let repeat = tagged("rep") || tagged("wdh");
    let origin = if tagged("lc") {
        Ab1Origin::Culture
    } else if gene_from_marker(&marker) == Some(Ab1Gene::Rrs16S)
        && toks.iter().any(|t| is_direct_tag(t))
    {
        Ab1Origin::Direct
    } else {
        Ab1Origin::Untagged
    };
    (origin, repeat)
}

/// `true` if `token` is `prefix` alone or followed by digits only (`lc`, `lc12`, `rep1`).
fn is_tag(token: &str, prefix: &str) -> bool {
    token
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.bytes().all(|c| c.is_ascii_digit()))
}

/// `true` if `token` is a plate well, `a1` to `h12`.
fn is_well(token: &str) -> bool {
    let b = token.as_bytes();
    matches!(b.first(), Some(b'a'..=b'h'))
        && (2..=3).contains(&b.len())
        && b[1..].iter().all(u8::is_ascii_digit)
}

/// `true` if `token` is a direct-detection tag: `mtb`, `mtb<n>`, or one joined to its well by a
/// hyphen (`MTB-A5` → `mtba5`).
fn is_direct_tag(token: &str) -> bool {
    is_tag(token, "mtb") || token.strip_prefix("mtb").is_some_and(is_well)
}

/// The drugs whose MGIT cultures for resistance testing of the *M. tuberculosis* complex are
/// sequenced, as the lowercase token of the file name and as reports write it. Add a drug here
/// when its cultures are named the same way.
const MTBC_DST_DRUGS: [(&str, &str); 2] = [("inh", "INH"), ("rmp", "RMP")];

/// The drug of a read from an MGIT culture grown for resistance testing of the
/// *M. tuberculosis* complex: a drug token directly before the culture tag
/// (`2023900052 INH LC14_Mbak14`, `RMP LC15`). Such a culture is the complex by how it was set
/// up, so another organism in it is a contamination. A drug elsewhere in the name
/// (`katG ab INH 0.1`) is not this.
pub fn mtbc_dst_drug(name: &str) -> Option<&'static str> {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let lab = find_lab_number(stem);
    let marker = marker_part(stem, lab.map(|(_, span)| span));
    tokens(&marker).windows(2).find_map(|pair| {
        if !is_tag(&pair[1], "lc") {
            return None;
        }
        MTBC_DST_DRUGS
            .iter()
            .find(|(token, _)| pair[0] == *token)
            .map(|&(_, written)| written)
    })
}

/// `true` if `b[start..start + len]` is a run of ASCII digits not embedded in a longer digit run.
fn is_isolated_digits(b: &[u8], start: usize, len: usize) -> bool {
    start + len <= b.len()
        && b[start..start + len].iter().all(u8::is_ascii_digit)
        && (start == 0 || !b[start - 1].is_ascii_digit())
        && b.get(start + len).is_none_or(|c| !c.is_ascii_digit())
}

/// The last run year whose names can carry a six-digit lab number (form 3 of
/// [`find_lab_number`]); newer names carry the 10-digit form, and a six-digit number in them is
/// something else (`QCCH_2023_1_900105_…`, a QC strain).
const LAST_SIX_DIGIT_RUN_YEAR: u16 = 2012;

/// The year of the run suffix (`_YYYY-MM-DD…`) of a file stem, if it has one.
fn run_year(stem: &str) -> Option<u16> {
    let start = run_suffix_start(stem)? + 1;
    stem.get(start..start + 4)?.parse().ok()
}

/// Find the lab number (TNR) in a file stem and return it normalised to 10 digits, together
/// with the byte range it occupies in `stem`. Forms, tried in this order over the whole stem:
///
/// 1. `YYYYNNNNNN` — 10 digits starting with `20` (2011 onwards);
/// 2. `YYYY_NNNNNN` / `YYYY NNNNNN` (e.g. `2010_900008`);
/// 3. `NNNNNN` before the run suffix of a name from a run up to [`LAST_SIX_DIGIT_RUN_YEAR`],
///    with the year of the run date (`900002-08rpob_2008-08-11_…` → `2008900002`,
///    `900005k_2008-08-11_…` → `2008900005`).
///    What follows the six digits is never read as a year: after a dash it is as often a gene
///    (`-65kDa`, `-16S`) or a volume (`-10`) as two digits that look like one, and it stays in
///    the marker part.
///
/// Six-digit numbers in names without a run suffix (common before 2011) are not unique across
/// years and are not returned.
fn find_lab_number(stem: &str) -> Option<(String, Range<usize>)> {
    let b = stem.as_bytes();
    let starts_20 = |i: usize| b[i..].starts_with(b"20");

    if let Some(i) = (0..b.len()).find(|&i| starts_20(i) && is_isolated_digits(b, i, 10)) {
        return Some((stem[i..i + 10].to_string(), i..i + 10));
    }
    if let Some(i) = (0..b.len()).find(|&i| {
        starts_20(i)
            && is_isolated_digits(b, i, 4)
            && matches!(b.get(i + 4), Some(b'_' | b' '))
            && is_isolated_digits(b, i + 5, 6)
    }) {
        return Some((
            format!("{}{}", &stem[i..i + 4], &stem[i + 5..i + 11]),
            i..i + 11,
        ));
    }
    let run = run_year(stem).filter(|&y| y <= LAST_SIX_DIGIT_RUN_YEAR)?;
    let end = run_suffix_start(stem)?;
    (0..end)
        .find(|&i| i + 6 <= end && is_isolated_digits(b, i, 6))
        .map(|i| (format!("{run}{}", &stem[i..i + 6]), i..i + 6))
}

/// The lowercase marker/primer part of a file stem (docs/FILENAME_PARSING.md, step 3): the lab
/// number is blanked out, and `_Peaktraced` plus the run suffix (`_YYYY-MM-DD_hh-mm-ss_A01`,
/// before 2009 `_YYYY-MM-DD_NN_A01`) are removed.
fn marker_part(stem: &str, lab_span: Option<Range<usize>>) -> String {
    // ASCII lowercasing keeps byte offsets, so `lab_span` stays valid.
    let mut s = stem.to_ascii_lowercase();
    if let Some(span) = lab_span {
        s.replace_range(span, " ");
    }
    if let Some(cut) = run_suffix_start(&s) {
        s.truncate(cut);
    }
    s.replace("_peaktraced", " ")
}

/// Byte offset of the run suffix (`_YYYY-MM-DD…` or ` YYYY-MM-DD…`) in a file stem, if any.
fn run_suffix_start(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let is_date = |i: usize| {
        let d = |j: usize| b.get(i + j).is_some_and(u8::is_ascii_digit);
        (0..4).all(d)
            && b.get(i + 4) == Some(&b'-')
            && (5..7).all(d)
            && b.get(i + 7) == Some(&b'-')
            && (8..10).all(d)
    };
    (0..b.len()).find(|&i| matches!(b[i], b'_' | b' ') && is_date(i + 1))
}

/// Which strand a sequencing primer reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimerDirection {
    Forward,
    Reverse,
}

/// The primer an AB1 read was sequenced with, as far as its file name tells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Primer {
    /// The lab's name of a known primer (`tb-refs/data/primers.tsv`), or the primer part of the
    /// file name as written.
    pub name: String,
    pub direction: Option<PrimerDirection>,
}

impl std::fmt::Display for Primer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)?;
        match self.direction {
            Some(PrimerDirection::Forward) => f.write_str(" (forward)"),
            Some(PrimerDirection::Reverse) => f.write_str(" (reverse)"),
            None => Ok(()),
        }
    }
}

/// A known sequencing primer: its spellings in the compacted marker part (lowercase
/// alphanumerics only), the lab's name and the direction.
type KnownPrimer = (
    &'static [&'static str],
    &'static str,
    Option<PrimerDirection>,
);

/// The lab's sequencing primers (`tb-refs/data/primers.tsv`).
const KNOWN_PRIMERS: &[KnownPrimer] = {
    use PrimerDirection::{Forward as F, Reverse as R};
    &[
        (&["erm41f2"], "erm41f2", Some(F)),
        (&["erm41r2"], "erm41r2", Some(R)),
        (&["erm41f"], "erm41f", Some(F)),
        (&["erm41r"], "erm41r", Some(R)),
        // The erm(41) promoter amplicon; a bare `ermprom` names no primer.
        (
            &["ermpromfor", "ermpromfw", "ermpromf"],
            "ermpromfor",
            Some(F),
        ),
        (
            &["ermpromrev", "ermpromrv", "ermpromr"],
            "ermpromrev",
            Some(R),
        ),
        (&["ermprom"], "ermprom", None),
        (&["tb11"], "TB-11", Some(F)),
        (&["tb12w"], "TB-12w", Some(R)),
        (&["tb12"], "TB-12", Some(R)),
        (&["2573f"], "rpoB-2573f", Some(F)),
        (&["3337r"], "rpoB-3337r", Some(R)),
        (&["tr1"], "TR1", Some(F)),
        (&["tr2b"], "TR2b", Some(R)),
        (&["tb176f"], "Tb176-f", Some(F)),
        (&["tb176r"], "Tb176-r", Some(R)),
        (&["rpobf1"], "rpoB-F1", Some(F)),
        (&["rpobf2"], "rpoB-F2", Some(F)),
        (&["rpobr2"], "rpoB-R2", Some(R)),
        (&["mbak14"], "Mbak14", None),
        (&["mbak283f"], "Mbak283f", Some(F)),
        (&["mbak259r"], "Mbak259r", Some(R)),
        (&["mbak264r"], "Mbak264r", Some(R)),
        (&["1098s"], "Bact-1098s", Some(F)),
        (&["1525a"], "Bact-1525a", Some(R)),
        (&["mclr19f", "mcrl19f"], "MCLR 19F", Some(F)),
        (&["mclr21r", "mcrl21r"], "MCLR 21R", Some(R)),
        (&["sp1f"], "SP1 F", Some(F)),
        (&["sp2r"], "SP2 R mod", Some(R)),
        (&["pncaberfw", "pncaberfor"], "pncA-Ber-fw", Some(F)),
        (&["pncaberrv", "pncaberrev"], "pncA-Ber-rv", Some(R)),
        // The inhA promoter amplicon before the gene one, since both start with `inha`.
        (
            &["inhapromfor", "inhapromfw", "inhapromf"],
            "inhAprom-for",
            Some(F),
        ),
        (
            &["inhapromrev", "inhapromrv", "inhapromr"],
            "inhAprom-rev",
            Some(R),
        ),
        // `inhafro` is the lab\x27s recurring typo for `inhA-for`.
        (&["inhafor", "inhafw", "inhafro"], "inhA-for", Some(F)),
        (&["inharev", "inharv"], "inhA-rev", Some(R)),
        (
            &["katgcorefor", "katgcoref", "katgnewfor", "katgfor"],
            "katG_core_for",
            Some(F),
        ),
        (&["rv0678f4"], "Rv0678-F4", Some(F)),
        (&["rv0678r1"], "Rv0678-R1", Some(R)),
        (&["rv0678f1"], "Rv0678-F1", Some(F)),
        (&["rv0678f2"], "Rv0678-F2", Some(F)),
        (&["rv0678r2"], "Rv0678-R2", Some(R)),
        (
            &["atpeforward", "atpefor", "atpefw", "atpef"],
            "atpE Forward",
            Some(F),
        ),
        (
            &["atpereverse", "atperev", "atperv", "atper"],
            "atpE Reverse",
            Some(R),
        ),
        (&["ethaf1mod", "ethaf1"], "ethAf1_mod", Some(F)),
        (&["ethar1mod", "ethar1"], "ethAr1_mod", Some(R)),
        (&["ethaf2mod", "ethaf2"], "ethAf2_mod", Some(F)),
        (&["ethar2mod", "ethar2"], "ethAr2_mod", Some(R)),
        (&["rv3547f"], "Rv3547_F", Some(F)),
        (&["rv3547r"], "Rv3547_R", Some(R)),
        (&["embb1fmod2", "embb1f"], "embB-1f_mod2", Some(F)),
        (&["embb1r"], "embB-1r", Some(R)),
        (&["embb2f"], "embB-2f", Some(F)),
        (&["embb2r"], "embB-2r", Some(R)),
        (&["gyra174f1", "gyra174f"], "gyrA 174-f1", Some(F)),
        (&["gyra72r2", "gyra72r"], "gyrA 72-r2", Some(R)),
        // tlyA (32.43621): the routine pair and the four alternative ones. The `-mod` spellings
        // extend the plain ones, and `known_primer` keeps the match that ends last, so
        // `tlya1fmod` wins over `tlya1f`.
        (&["tlyaf3"], "tlyAF3", Some(F)),
        (&["tlyar3"], "tlyAR3", Some(R)),
        (&["tlya1fmod"], "Mtb_tlyA-1f-mod", Some(F)),
        (&["tlya1f"], "Mtb_tlyA-1f", Some(F)),
        (&["tlya1r"], "Mtb_tlyA-1r", Some(R)),
        (&["tlya2fmod"], "Mtb_tlyA-2f-mod", Some(F)),
        (&["tlya2f"], "Mtb_tlyA-2f", Some(F)),
        (&["tlya2rmod"], "Mtb_tlyA-2r-mod", Some(R)),
        (&["tlya2r"], "Mtb_tlyA-2r", Some(R)),
        (&["tlya3f"], "Mtb_tlyA-3f", Some(F)),
        (
            &[
                "katgcorerev",
                "katgcorerv",
                "katgcorer",
                "katgnewrev",
                "katgrev",
            ],
            "katG_core_rev",
            Some(R),
        ),
    ]
};

/// The primer named in an AB1 file name. A known primer ([`KNOWN_PRIMERS`]; the one ending
/// last in the name wins, as the primer ends Microsynth names) is given by the lab's name;
/// otherwise the text after the last `_` of the name (without lab number and run suffix) is
/// taken as written. `None` if the name has no such part.
pub fn primer_from_filename(name: &str) -> Option<Primer> {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let lab_span = find_lab_number(stem).map(|(_, span)| span);
    let marker = marker_part(stem, lab_span.clone());
    let mut primer = known_primer(&marker).or_else(|| primer_as_written(stem, lab_span))?;
    if primer.direction.is_none() {
        primer.direction = PRIMER_TABLE
            .get(&compact_primer_name(&primer.name))
            .and_then(|(_, direction)| *direction);
    }
    Some(primer)
}

/// The lab's primer table (`name`, `sequence` 5'→3', `direction` F/R), exported with the
/// reference amplicons by `tb-refs` from `tb-refs/data/primers.tsv`.
const PRIMERS_TSV: &str = include_str!("../../res/sequences/references/tables/primers.tsv");

/// A row of [`PRIMERS_TSV`]: the sequence (uppercase) and the direction.
type PrimerEntry = (Vec<u8>, Option<PrimerDirection>);

/// [`PRIMERS_TSV`] by [compacted](compact_primer_name) name: sequence (uppercase) and direction.
static PRIMER_TABLE: LazyLock<HashMap<String, PrimerEntry>> = LazyLock::new(|| {
    tb_refs::bundle::parse_primers_tsv(PRIMERS_TSV)
        .into_iter()
        .map(|primer| {
            let direction = primer.direction.map(|direction| match direction {
                tb_refs::Direction::Forward => PrimerDirection::Forward,
                tb_refs::Direction::Reverse => PrimerDirection::Reverse,
            });
            (
                compact_primer_name(primer.name),
                (primer.sequence.into_bytes(), direction),
            )
        })
        .collect()
});

/// The lab's primer pairs (`name`, `forward`, `reverse`), exported with the reference amplicons
/// by `tb-refs` from `tb-refs/data/amplicons.tsv`; `name` is the stem of the amplicon's
/// FASTA in `res/sequences/references/`.
const AMPLICONS_TSV: &str = include_str!("../../res/sequences/references/tables/amplicons.tsv");

/// One primer pair of [`AMPLICONS_TSV`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmpliconPrimers {
    /// E.g. `hsp65_TB11_TB12`.
    pub name: &'static str,
    pub forward: Primer,
    pub reverse: Primer,
}

static AMPLICON_TABLE: LazyLock<Vec<AmpliconPrimers>> = LazyLock::new(|| {
    let primer = |name: &str, direction| Primer {
        name: name.to_string(),
        direction: Some(direction),
    };
    tb_refs::bundle::parse_amplicons_tsv(AMPLICONS_TSV)
        .into_iter()
        .map(|a| AmpliconPrimers {
            name: a.name,
            forward: primer(a.forward, PrimerDirection::Forward),
            reverse: primer(a.reverse, PrimerDirection::Reverse),
        })
        .collect()
});

/// The primer pair of the amplicon `name` (a FASTA stem of the reference bundle).
#[must_use]
pub fn amplicon_primers(name: &str) -> Option<&'static AmpliconPrimers> {
    AMPLICON_TABLE.iter().find(|a| a.name == name)
}

// A primer name in lowercase alphanumerics only, so `SP2 R mod`, `sp2rmod` and `SP2-R-mod` are
// the same name (shared with the generator, which checks the names are unique).
use tb_refs::bundle::compact_primer_name;

impl Primer {
    /// The primer's sequence (5'→3', uppercase, IUPAC codes possible) from the lab's
    /// primer table ([`PRIMERS_TSV`]), if it lists the primer.
    #[must_use]
    pub fn sequence(&self) -> Option<&'static [u8]> {
        PRIMER_TABLE
            .get(&compact_primer_name(&self.name))
            .map(|(sequence, _)| sequence.as_slice())
    }
}

/// Primers matched only as a whole token of the marker, never as a substring of the compacted
/// name: `(exact token spellings, name, direction)`. See [`known_primer`] for why.
static TOKEN_ONLY_PRIMERS: &[(&[&str], &str, Option<PrimerDirection>)] = &[
    (&["289", "rrs289"], "#289", None),
    (&["261", "rrs261"], "#261", None),
    (&["s13"], "S13", Some(PrimerDirection::Forward)),
    (&["s16"], "S16", Some(PrimerDirection::Reverse)),
];

fn known_primer(marker: &str) -> Option<Primer> {
    // Primers whose names are too short and too generic to look for in the compacted marker,
    // where they would also match inside a longer one: #289 / #261 (Mtb rrs), because bare
    // numbers are common, and S13 / S16 (rpsL, 32.43615), two letters and a number, which
    // `rrs16S` would hold as a substring and which the laboratory also writes in other short
    // `S<nn>` tokens such as `S18_FungiQuant F`, a fungal 18S assay. Each is taken only as a
    // whole token, and a gene name decides those reads instead (see `gene_from_marker`).
    let toks = tokens(marker);
    for &(spellings, name, direction) in TOKEN_ONLY_PRIMERS {
        if toks.iter().any(|t| spellings.contains(&t.as_str())) {
            return Some(Primer {
                name: name.to_string(),
                direction,
            });
        }
    }
    let compact: String = marker.chars().filter(char::is_ascii_alphanumeric).collect();
    let b = compact.as_bytes();
    // (end, length, name, direction) of the match ending last, the longer one on a tie.
    let mut best: Option<(usize, usize, &str, Option<PrimerDirection>)> = None;
    for &(spellings, name, direction) in KNOWN_PRIMERS {
        for pat in spellings {
            let ends_in_digit = pat.as_bytes().last().is_some_and(u8::is_ascii_digit);
            for (i, _) in compact.match_indices(pat) {
                let end = i + pat.len();
                // `tr1` must not match `tr12`, `rpobf1` not `rpobf10`.
                if ends_in_digit && b.get(end).is_some_and(u8::is_ascii_digit) {
                    continue;
                }
                if best.is_none_or(|(e, l, ..)| (end, pat.len()) > (e, l)) {
                    best = Some((end, pat.len(), name, direction));
                }
            }
        }
    }
    best.map(|(_, _, name, direction)| Primer {
        name: name.to_string(),
        direction,
    })
}

/// The text after the last `_` of the stem, without run suffix and `_Peaktraced`, if it lies
/// after the lab number.
fn primer_as_written(stem: &str, lab_span: Option<Range<usize>>) -> Option<Primer> {
    const PEAKTRACED: &str = "_peaktraced";
    let mut s = &stem[..run_suffix_start(stem).unwrap_or(stem.len())];
    if s.len() >= PEAKTRACED.len()
        && s.is_char_boundary(s.len() - PEAKTRACED.len())
        && s[s.len() - PEAKTRACED.len()..].eq_ignore_ascii_case(PEAKTRACED)
    {
        s = &s[..s.len() - PEAKTRACED.len()];
    }
    let underscore = s.rfind('_')?;
    if lab_span.is_some_and(|span| underscore < span.end) {
        return None;
    }
    let name = s[underscore + 1..].trim();
    if name.is_empty() {
        return None;
    }
    let last = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .rfind(|t| !t.is_empty())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let direction = match last.as_str() {
        "f" | "fw" | "fwd" | "for" | "forward" => Some(PrimerDirection::Forward),
        "r" | "rv" | "rev" | "reverse" => Some(PrimerDirection::Reverse),
        _ => None,
    };
    Some(Primer {
        name: name.to_string(),
        direction,
    })
}

/// Split the marker part into tokens on `_`, space and `.`, dropping punctuation that primer
/// names carry inside a token (`rpoB-2573f` → `rpob2573f`, `erm(41)` → `erm41`, `TB-12w` → `tb12w`).
fn tokens(marker: &str) -> Vec<String> {
    marker
        .split(['_', ' ', '.'])
        .map(|t| {
            t.chars()
                .filter(|c| !matches!(c, '-' | '(' | ')' | '#' | '`' | '\''))
                .collect::<String>()
        })
        .filter(|t| !t.is_empty())
        .collect()
}

/// `true` if `num` occurs in `s` with no digit directly before or after it.
fn has_standalone_num(s: &str, num: &str) -> bool {
    let b = s.as_bytes();
    s.match_indices(num).any(|(i, _)| {
        (i == 0 || !b[i - 1].is_ascii_digit())
            && b.get(i + num.len()).is_none_or(|c| !c.is_ascii_digit())
    })
}

/// `true` if `s` contains `pat` not directly followed by a digit.
fn contains_not_before_digit(s: &str, pat: &str) -> bool {
    let b = s.as_bytes();
    s.match_indices(pat)
        .any(|(i, _)| b.get(i + pat.len()).is_none_or(|c| !c.is_ascii_digit()))
}

/// `tr\s?\d` — the Mtb RRDR primers TR1 / TR2b (and typos such as `TR26`, `TR 2`).
fn has_tr_primer(s: &str) -> bool {
    let b = s.as_bytes();
    s.match_indices("tr").any(|(i, _)| {
        let mut j = i + 2;
        if b.get(j) == Some(&b' ') {
            j += 1;
        }
        b.get(j).is_some_and(u8::is_ascii_digit)
    })
}

/// `rpoB-?[FR]\d(?!\d)` — the Xpert-region primers rpoB-F1, -F2, -R2.
fn has_xpert_primer(s: &str) -> bool {
    let b = s.as_bytes();
    s.match_indices("rpob").any(|(i, _)| {
        let mut j = i + 4;
        if b.get(j) == Some(&b'-') {
            j += 1;
        }
        matches!(b.get(j), Some(b'f' | b'r'))
            && b.get(j + 1).is_some_and(u8::is_ascii_digit)
            && b.get(j + 2).is_none_or(|c| !c.is_ascii_digit())
    })
}

/// Classify an rpoB-selected marker part (docs/FILENAME_PARSING.md, rpoB regions; first match
/// wins). The NTM species-ID region and the three Mtb rifampicin regions each map to their
/// [`RpoBRegion`]; the *M. abscessus* (MAB) and *M. marinum* (RPO F/R) amplicons and other
/// genera have no references and return `None`.
///
/// Not covered (needs folder context): bare `rpoB-R` in the August 2018 GeneXpert runs, which
/// is the Xpert reverse primer but is classified here as NTM.
fn rpob_region(m: &str) -> Option<Ab1Gene> {
    let region = if m.contains("strep") || m.contains("univ") || m.contains("grpob") {
        return None; // other genus
    } else if m.contains("mab") || m.contains("marinum") {
        return None; // M. abscessus / M. marinum amplicons, 2015 only
    } else if contains_not_before_digit(m, "tb176") {
        RpoBRegion::Mtb5Prime
    } else if m.contains("genexpert") || has_xpert_primer(m) {
        RpoBRegion::MtbXpert
    } else if has_standalone_num(m, "81")
        || has_tr_primer(m)
        || m.contains("core")
        || m.contains("mut")
        || m.contains("rpobc")
    {
        RpoBRegion::MtbRrdr
    } else {
        // NTM 2573f/3337r (`25[67][2-5]`, `573f`, `258f`, `3?337r`, `myco`) or no primer token,
        // which the corpus shows is the NTM species-ID assay as well (rule 5).
        RpoBRegion::Ntm
    };
    Some(Ab1Gene::RpoB(region))
}

/// Infer the gene from the marker part. Rules are checked in this order; the first match wins.
fn gene_from_marker(m: &str) -> Option<Ab1Gene> {
    let toks = tokens(m);
    let compact: String = m.chars().filter(char::is_ascii_alphanumeric).collect();
    let any_tok = |f: &dyn Fn(&str) -> bool| toks.iter().any(|t| f(t.as_str()));
    let no_digit_at = |t: &str, i: usize| t.as_bytes().get(i).is_none_or(|c| !c.is_ascii_digit());

    // erm(41): `erm`, `erm41…`, `ermprom…`, `ermf`/`ermr2`; not erm(38/39/40) (`erm39`, CME-1Y).
    if any_tok(&|t| {
        t.strip_prefix("erm").is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with("41")
                || rest.starts_with("prom")
                || (rest.len() <= 3 && rest.starts_with(['f', 'r']))
        })
    }) {
        return Some(Ab1Gene::Erm41);
    }

    // hsp65: `hsp65`, `65kDa`, primers TB-11 / TB-12 / TB-12w.
    if compact.contains("hsp65")
        || compact.contains("65kda")
        || any_tok(&|t| t.starts_with("tb11") || t.starts_with("tb12"))
    {
        return Some(Ab1Gene::Hsp65);
    }

    // rpoB: selected by `rpo|TR\s?\d|81\s?bp|Tb176(?!\d)` (TR1/TR2b reads often lack "rpoB");
    // a selected file is decided by `rpob_region` and never falls through to other genes.
    if m.contains("rpo")
        || has_tr_primer(m)
        || m.contains("81bp")
        || m.contains("81 bp")
        || contains_not_before_digit(m, "tb176")
    {
        return rpob_region(m);
    }

    // 16S 5' part: Mbak283f / Mbak264r / Mbak259r / Mbak14, also inside a token, since a
    // hyphen joins it to the culture tag (`LC2-Mbak259r` → `lc2mbak259r`).
    if any_tok(&|t| t.contains("mbak")) {
        return Some(Ab1Gene::Rrs16S);
    }

    // 16S 3' end: Bact-1098s / Bact-1525a.
    if compact.contains("1098s") || compact.contains("1525a") {
        return Some(Ab1Gene::Rrs3End);
    }

    // Mtb rrs amplicon: `#289` / `#261`, or `rrs` with a standalone 289 / 261. Any other `rrs`
    // name is a 16S 3' end read.
    let rrs_token = any_tok(&|t| t.starts_with("rrs"));
    if m.contains("#289")
        || m.contains("#261")
        || (rrs_token && (has_standalone_num(m, "289") || has_standalone_num(m, "261")))
    {
        return Some(Ab1Gene::RrsMtb);
    }
    if rrs_token {
        return Some(Ab1Gene::Rrs3End);
    }

    // Mtb 23S: SP1 F / SP2 R mod. Checked first: these names often say `rrl` too.
    if any_tok(&|t| (t.starts_with("sp1") || t.starts_with("sp2")) && no_digit_at(t, 3)) {
        return Some(Ab1Gene::RrlMtb);
    }

    // NTM 23S: `rrl`, MCLR 19F / 21R (also typed `MCRL`), `clr`. A bare `23S` is not enough: in the routine corpus it only occurs on non-mycobacterial 23S reads
    // (*H. pylori* `Hpy_23S_fw`, `23S ExoSAP_MN23SVDFn`), while every mycobacterial rrl read
    // also names one of the primers above.
    if any_tok(&|t| {
        t.starts_with("rrl") || t.starts_with("mclr") || t.starts_with("mcrl") || t == "clr"
    }) {
        return Some(Ab1Gene::Rrl);
    }

    if any_tok(&|t| t.starts_with("pnca")) {
        return Some(Ab1Gene::PncA);
    }

    // inhA, gene and fabG1 promoter: `inhA`, `inhA-for`, `inhAprom-rev` (one token once the
    // hyphen is dropped), and the typo `inhaA`. A bare `INH` is the drug tag of a resistance-
    // testing culture (`INH LC1`, [`mtbc_dst_drug`]), not this gene, and does not match.
    if any_tok(&|t| t.starts_with("inha")) {
        return Some(Ab1Gene::InhA);
    }

    // katG: `katG`, `katG_core_rev`, also written `kat G` (two tokens, hence `compact`).
    if any_tok(&|t| t.starts_with("katg")) || compact.contains("katg") {
        return Some(Ab1Gene::KatG);
    }

    // Rv0678 (mmpR5): `Rv0678`, `Rv0678-F4`, also written `Rv 0678` or `Rv - F4_Rv0678-F4`
    // (hence `compact`). A bare `0678` does not match: lab numbers contain such digits
    // (`2023920678_eub`).
    if any_tok(&|t| t.starts_with("rv0678")) || compact.contains("rv0678") {
        return Some(Ab1Gene::Rv0678);
    }

    // atpE: `atpE`, `atpE F`, `atpE Forward`.
    if any_tok(&|t| t.starts_with("atpe")) {
        return Some(Ab1Gene::AtpE);
    }

    // ethA: `ethA`, `ethAf1_mod`, `ethA1`/`ethA2` (the two amplicons, in the old underscore
    // names), also written `eth A` (hence `compact`). Only the gene's own spellings: `ethR` is
    // an assay of its own, and no drug name may match, so "Ethambutol" (embB) is not ethA.
    if any_tok(&|t| {
        t.strip_prefix("etha").is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with(['f', 'r'])
                || rest.starts_with(|c: char| c.is_ascii_digit())
        })
    }) || compact.contains("ethaf")
        || compact.contains("ethar")
    {
        return Some(Ab1Gene::EthA);
    }

    // ddn: named after the locus (`Rv3547`, `Rv3547_F`, also written `Rv 3547`) or the gene.
    if any_tok(&|t| t.starts_with("rv3547") || t.starts_with("ddn")) || compact.contains("rv3547") {
        return Some(Ab1Gene::Ddn);
    }

    // embB: `embB`, `embB-1`, `embB-1f_mod2`, `embB_2r`. Only the gene's own name: the research
    // pair `emb 151` / `emb 131` (NZM 28) is no MTBC assay, and the drug name "Ethambutol"
    // holds no `embb`.
    if any_tok(&|t| t.starts_with("embb")) {
        return Some(Ab1Gene::EmbB);
    }

    // gyrA of the complex (gyrA 174-f1 / gyrA 72-r2, protocol 32.43611). Unlike every other gene
    // here, the gene name alone is not enough: the laboratory sequences gyrA of *Helicobacter
    // pylori* (`Hp1_gyrA_fw`, `HpgyrA-f`) and of *Mycoplasma genitalium* (`MG-gyrA-F`) far more
    // often, and writes those reads with the bare gene name too (`gyrA_F`, `gyrA_gyrA-R`,
    // `gyrA 10ul_gyrA-F`), which a rule on `gyrA` would align to H37Rv. So one of the two
    // primers of the protocol must be named as well. The NTM gyrA protocols (NZM 3, 15, 16:
    // Pri8/Pri9/Pri10, gyrA-Mchim, mabs-gyrA) are not wired in and name no gene either.
    let gyra_primer = |t: &str| {
        t.strip_prefix("174")
            .is_some_and(|rest| rest.starts_with('f'))
            || t.strip_prefix("72")
                .is_some_and(|rest| rest.starts_with('r'))
    };
    if (any_tok(&|t| t.starts_with("gyra")) && any_tok(&gyra_primer))
        || compact.contains("gyra174f")
        || compact.contains("gyra72r")
    {
        return Some(Ab1Gene::GyrA);
    }

    // rpsL of the complex (S13 / S16, protocol 32.43615). The gene's own name only, and the
    // reverse of the gyrA rule: the primer names are two letters and a number, too short and
    // too generic to dispatch a read on their own (the laboratory writes `S18_FungiQuant F`
    // for a fungal 18S assay in the same place), while `rpsL` is unambiguous — in the routine
    // archive every name holding `rps` is this assay.
    if any_tok(&|t| t.starts_with("rpsl")) {
        return Some(Ab1Gene::RpsL);
    }

    // tlyA of the complex (tlyAF3 / tlyAR3 and the four alternative Mtb_tlyA pairs, protocol
    // 32.43621). The gene's own name, like embB and rpsL: it is the only tlyA the laboratory
    // sequences, and every one of its reads carries the name.
    if any_tok(&|t| t.starts_with("tlya")) {
        return Some(Ab1Gene::TlyA);
    }

    // A label only (`LC1`, `MTB`, `MTB A5`, `LC3 wdh`), without primer or gene: the 2022–2023
    // 16S reads, sequenced with Mbak14. In the lab-comparison reads every readable one of them
    // aligns to the 16S, from just after the Mbak14 site (docs/PRIMERS.md).
    if is_label_only(&toks) {
        return Some(Ab1Gene::Rrs16S);
    }

    None
}

/// `true` if the marker holds a culture (`LC<n>`) or direct-detection (`MTB<n>`, `MTB-A5`) tag
/// and nothing but such tags, wells (`A5`), repeat marks (`rep`, `wdh`), a version (`v5`) and
/// `TB`.
fn is_label_only(toks: &[String]) -> bool {
    let is_origin_tag = |t: &str| is_tag(t, "lc") || is_direct_tag(t);
    toks.iter().any(|t| is_origin_tag(t))
        && toks.iter().all(|t| {
            is_origin_tag(t)
                || is_well(t)
                || is_tag(t, "rep")
                || is_tag(t, "wdh")
                || (is_tag(t, "v") && t.len() > 1)
                || t == "tb"
        })
}

#[cfg(test)]
mod tests {
    use super::Ab1Gene::*;
    use super::*;

    const NTM: Option<Ab1Gene> = Some(RpoB(RpoBRegion::Ntm));

    #[track_caller]
    fn check(name: &str, id: &str, gene: Option<Ab1Gene>) {
        let (got_id, got_gene) = parse_ab1_filename(name);
        assert_eq!(got_id, id, "sample id of {name:?}");
        assert_eq!(got_gene, gene, "gene of {name:?}");
    }

    #[test]
    fn origins() {
        use Ab1Origin::*;
        let cases = [
            ("2026900092 LC1_Mbak14.ab1", Culture, false),
            ("2026900087 TB LC2_Mbak14.ab1", Culture, false),
            ("2026900090 Tb LC12_Mbak14.ab1", Culture, false),
            ("2026900092 MTB_Mbak14.ab1", Direct, false),
            ("2026900093 MTB_Mbak14_rep1.ab1", Direct, true),
            ("2026900093 MTB2_Mbak14.ab1", Direct, false),
            ("2026900093 Mtb E12_Mbak14.ab1", Direct, false),
            ("2026900093 LC3_Mbak14 wdh.ab1", Culture, true),
            ("2026900093 A10_Mbak14.ab1", Untagged, false),
            // Label-only 16S reads of 2022-2023 (no primer in the name).
            ("2023900029_LC1_2023-03-01_15-06-44_B06.ab1", Culture, false),
            ("2023900038 MTB A5.ab1", Direct, false),
            ("2023900038 MTB-A5.ab1", Direct, false),
            ("2024900060 v5 MTB.ab1", Direct, false),
            ("2026900100 rpoB_rpoB-2573f.ab1", Untagged, false),
            ("2026900100 erm fw_erm41f2.ab1", Untagged, false),
            // "Mtb" in a non-16S name is a region, not direct detection.
            ("2026900100 rpoB Mtb_TR8.ab1", Untagged, false),
            // A lab number with "lc"-like letters elsewhere is not a culture.
            ("2026900100 clr_mclr_21r.ab1", Untagged, false),
        ];
        for (name, origin, repeat) in cases {
            assert_eq!(ab1_origin(name), (origin, repeat), "{name}");
        }
    }

    #[test]
    fn mtbc_dst_drugs() {
        let cases = [
            ("2023900051 INH LC12_Mbak14.ab1", Some("INH")),
            ("2023900051 RMP LC13_Mbak14.ab1", Some("RMP")),
            ("2023900052 INH LC14_Mbak14.ab1", Some("INH")),
            ("2023900052 RMP LC15_Mbak14.ab1", Some("RMP")),
            ("2026900086 INH LC1_Mbak14.ab1", Some("INH")),
            // A drug not before the culture tag, a species abbreviation, plain reads.
            ("2023900043 katG ab INH 0.1_katG_core_for.ab1", None),
            ("2023900027 recA Sm_2.1a.ab1", None),
            ("2023900052 LC3_Mbak14.ab1", None),
            ("2023900052 pncA-forward_pncA-forward.ab1", None),
        ];
        for (name, drug) in cases {
            assert_eq!(mtbc_dst_drug(name), drug, "{name}");
            if drug.is_some() {
                assert_eq!(ab1_origin(name), (Ab1Origin::Culture, false), "{name}");
            }
        }
    }

    #[test]
    fn gene_set() {
        let mut set = Ab1GeneSet::default();
        assert!(Ab1Gene::ALL.iter().all(|&gene| set.contains(gene)));

        // Each gene has its own bit.
        for gene in Ab1Gene::ALL {
            let mut set = Ab1GeneSet::ALL;
            set.toggle(gene);
            for other in Ab1Gene::ALL {
                assert_eq!(set.contains(other), other != gene, "{gene:?} / {other:?}");
            }
        }

        set.toggle(PncA);
        let json = serde_json::to_string(&set).unwrap();
        assert_eq!(serde_json::from_str::<Ab1GeneSet>(&json).unwrap(), set);
        set.toggle(PncA);
        assert_eq!(set, Ab1GeneSet::ALL);
    }

    #[test]
    fn lab_numbers_as_written() {
        let pair = |id: &str, written: &str| Some((id.to_string(), written.to_string()));
        assert_eq!(
            lab_number("2023900052 LC1_Mbak14.ab1"),
            pair("2023900052", "2023900052")
        );
        assert_eq!(
            lab_number("2010_900008_rpoB.ab1"),
            pair("2010900008", "2010_900008")
        );
        assert_eq!(
            lab_number("900002-08rpob_2008-08-11_42_B06.ab1"),
            pair("2008900002", "900002")
        );
        assert_eq!(lab_number("QC_rpoB.ab1"), None);
    }

    #[test]
    fn lab_numbers() {
        check(
            "2014900010_clr_mclr_21r_2014-08-04_12-04-17_H05.ab1",
            "2014900010",
            Some(Rrl),
        );
        check("2010_900008_rpoB.ab1", "2010900008", NTM);
        check("900002-08rpob_2008-08-11_42_B06.ab1", "2008900002", NTM);
        check(
            "M.chel_900009-05_rpoB_2573f_2011-12-20_10-27-18_G10.ab1",
            "2011900009",
            NTM,
        );
        // What follows the dash is not a year; it stays in the marker.
        check(
            "900003-65kDa_2008-08-22_43_E07.ab1",
            "2008900003",
            Some(Hsp65),
        );
        check(
            "900006-65kDa-11_2009-05-14_15_G06.ab1",
            "2009900006",
            Some(Hsp65),
        );
        check(
            "900006-16S-1098s_2009-05-14_15_A07.ab1",
            "2009900006",
            Some(Rrs3End),
        );
        // Newer runs carry the 10-digit form; six digits there are no lab number.
        check(
            "900006-16S-1098s_2017-03-01_10-00-00_A07.ab1",
            "900006-16S-1098s_2017-03-01_10-00-00_A07",
            Some(Rrs3End),
        );
        check("900001-10_2006-11-03_55_A12.ab1", "2006900001", None);
        // Six digits without a dash.
        check("900004rpob_2008-08-11_42_F06.ab1", "2008900004", NTM);
        check("900005k_2008-08-11_42_H04.ab1", "2008900005", None);
        // Without a run suffix there is no year.
        check("900002-08_rpoB.ab1", "900002-08_rpoB", NTM);
        check("12345.ab1", "12345", None);
        // Not inside a longer digit run.
        check("120250012345 x.ab1", "120250012345 x", None);
    }

    #[test]
    fn genes_from_docs() {
        check("2025900072 LC1_Mbak14.ab1", "2025900072", Some(Rrs16S));
        check(
            "2026900084 rrl R 2.4.26_MCLR 21R.ab1",
            "2026900084",
            Some(Rrl),
        );
        check(
            "2016900013_rpoB_2573f_2016-09-22_14-50-52_D07.ab1",
            "2016900013",
            NTM,
        );
        check("2025900075 rpoB_rpoB-2573f.ab1", "2025900075", NTM);
    }

    #[test]
    fn rpob_regions() {
        // `81` inside the lab number must not be read as the RRDR marker.
        check("2026908109 rpoB_rpoB-2573f.ab1", "2026908109", NTM);
        check("2025900070 rpoBs.ab1", "2025900070", NTM);
        check("2025900070 rpoB_F.ab1", "2025900070", NTM);
        check("2025900070 rpoB_R.ab1", "2025900070", NTM);
        check("2025900070 rpoB_MycoR2.ab1", "2025900070", NTM);
        for (name, gene) in [
            (
                "2025900069 rpoB 81 r_TR2b.ab1",
                Some(RpoB(RpoBRegion::MtbRrdr)),
            ),
            ("2023900025_TR1_x.ab1", Some(RpoB(RpoBRegion::MtbRrdr))),
            (
                "2025900070 rpoB_R_TR2b.ab1",
                Some(RpoB(RpoBRegion::MtbRrdr)),
            ),
            ("2025900070 rpoBc.ab1", Some(RpoB(RpoBRegion::MtbRrdr))),
            ("2025900070 Tb176-r.ab1", Some(RpoB(RpoBRegion::Mtb5Prime))),
            ("2025900070 rpoB-F2.ab1", Some(RpoB(RpoBRegion::MtbXpert))),
            (
                "2025900070 rpoB_GeneXpert.ab1",
                Some(RpoB(RpoBRegion::MtbXpert)),
            ),
            ("2025900070 rpoB_MAB_F.ab1", None),
            ("2025900070 M.marinum_RPO_F.ab1", None),
            ("2025900070 rpoB-univ-FW.ab1", None),
        ] {
            assert_eq!(parse_ab1_filename(name).1, gene, "gene of {name:?}");
        }
        assert_eq!(RpoB(RpoBRegion::Ntm).label(), "rpoB");
        assert_eq!(RpoB(RpoBRegion::MtbRrdr).label(), "rpoB RRDR");
    }

    #[test]
    fn other_genes() {
        let id = "2025900070";
        for (marker, gene) in [
            ("erm41f2", Some(Erm41)),
            ("erm(41)", Some(Erm41)),
            ("erm 41", Some(Erm41)),
            ("ermpromfor", Some(Erm41)),
            ("erm39_CME-1Y", None),
            ("TB-12w", Some(Hsp65)),
            ("TB-11", Some(Hsp65)),
            ("65kDa", Some(Hsp65)),
            ("hsp65", Some(Hsp65)),
            ("Mbak259r", Some(Rrs16S)),
            ("Mbak-14", Some(Rrs16S)),
            ("Bact-1098s", Some(Rrs3End)),
            ("rrs_#289", Some(RrsMtb)),
            ("#261", Some(RrsMtb)),
            ("rrs_261", Some(RrsMtb)),
            ("rrs289", Some(RrsMtb)),
            ("rrs", Some(Rrs3End)),
            ("289", None),
            ("SP2 R mod", Some(RrlMtb)),
            ("SP1 F", Some(RrlMtb)),
            ("23S", None),
            ("MCRL 21R", Some(Rrl)),
            ("16-23S-ITS-1f", None),
            ("pncA-Ber-fw", Some(PncA)),
            ("LC3", Some(Rrs16S)),
            ("LC3 wdh", Some(Rrs16S)),
            ("MTB A5", Some(Rrs16S)),
            ("K", None),
            ("A5", None),
            ("LC3_16S-23S-ITS-1f", None),
        ] {
            check(&format!("{id} {marker}.ab1"), id, gene);
        }
    }

    #[test]
    fn primers() {
        use PrimerDirection::{Forward as F, Reverse as R};
        for (name, primer, direction) in [
            (
                "2025900075 rpoB_rpoB-2573f.ab1",
                Some("rpoB-2573f"),
                Some(F),
            ),
            ("2023900028_rpoBS_3337r.ab1", Some("rpoB-3337r"), Some(R)),
            (
                "2026900084 rrl R 2.4.26_MCLR 21R.ab1",
                Some("MCLR 21R"),
                Some(R),
            ),
            (
                "2014900010_clr_mclr_21r_2014-08-04_12-04-17_H05.ab1",
                Some("MCLR 21R"),
                Some(R),
            ),
            ("2014900010 clr f_mclr19f.ab1", Some("MCLR 19F"), Some(F)),
            (
                "2024900062 rpoB 81bp 10ul_TR2b r.ab1",
                Some("TR2b"),
                Some(R),
            ),
            (
                "2024900062 rpoB-81 coreregion f_TR1.ab1",
                Some("TR1"),
                Some(F),
            ),
            ("2024900063 rpoB-5 f_Tb176-f.ab1", Some("Tb176-f"), Some(F)),
            ("2025900070 rpoB-F2.ab1", Some("rpoB-F2"), Some(F)),
            // No direction in the name: from the primer table.
            ("2025900072 LC1_Mbak14.ab1", Some("Mbak14"), Some(F)),
            ("2024900063 rrl-r_SP2 R mod.ab1", Some("SP2 R mod"), Some(R)),
            ("2025900070 SP1 F.ab1", Some("SP1 F"), Some(F)),
            (
                "2024900061 16S rRNA 3'End_Bact-1098s.ab1",
                Some("Bact-1098s"),
                Some(F),
            ),
            ("2025900070 TB-12w.ab1", Some("TB-12w"), Some(R)),
            ("202390026 65kDa_Tb11.ab1", Some("TB-11"), Some(F)),
            (
                "ATCC_19977_erm41_f2_2023-01-27_11-50-48_E04.ab1",
                Some("erm41f2"),
                Some(F),
            ),
            ("2025900070 rrs_#289.ab1", Some("#289"), Some(F)),
            ("2025900070 erm_ermpromfor.ab1", Some("ermpromfor"), Some(F)),
            (
                "2025900070 erm prom_ermpromrev.ab1",
                Some("ermpromrev"),
                Some(R),
            ),
            ("2025900070 pncA-Ber-fw.ab1", Some("pncA-Ber-fw"), Some(F)),
            (
                "2015900011 embB-1_embB-1f_mod2.ab1",
                Some("embB-1f_mod2"),
                Some(F),
            ),
            ("2015900011 embB_embB-1r.ab1", Some("embB-1r"), Some(R)),
            ("2015900011 embB-2_embB-2f.ab1", Some("embB-2f"), Some(F)),
            (
                "2023900011_embB_2r_2023-03-01_15-06-44_B06.ab1",
                Some("embB-2r"),
                Some(R),
            ),
            (
                "2023900011_gyrA_174-f1_2023-01-24_10-44-06_G10.ab1",
                Some("gyrA 174-f1"),
                Some(F),
            ),
            (
                "2023900011_gyrA_72-r2_2023-01-24_10-44-06_H10.ab1",
                Some("gyrA 72-r2"),
                Some(R),
            ),
            ("2015900011tlyA_tlyAF3.ab1", Some("tlyAF3"), Some(F)),
            ("2015900011tlyA_tlyAR3.ab1", Some("tlyAR3"), Some(R)),
            ("2015900011 tlyA F_tlyA F3.ab1", Some("tlyAF3"), Some(F)),
            // The `-mod` spellings must win over the shorter pair they extend.
            (
                "2015900011 tlyA_Mtb_tlyA-1f-mod.ab1",
                Some("Mtb_tlyA-1f-mod"),
                Some(F),
            ),
            (
                "2015900011 tlyA_Mtb_tlyA-2r-mod.ab1",
                Some("Mtb_tlyA-2r-mod"),
                Some(R),
            ),
            (
                "2015900011 tlyA_Mtb_tlyA-1r.ab1",
                Some("Mtb_tlyA-1r"),
                Some(R),
            ),
            ("2015900011 rpsL_S13.ab1", Some("S13"), Some(F)),
            ("2015900011 rpsL_S16.ab1", Some("S16"), Some(R)),
            // S13 and S16 are matched as a whole token only, so they cannot take a primer from
            // another assay's read: `rrs16S` holds `s16` as a substring, and the laboratory
            // writes other short `S<nn>` tokens of its own.
            ("2026900085 rrs16S_Bak11w.ab1", Some("Bak11w"), None),
            ("2026900085 16S_Mbak14.ab1", Some("Mbak14"), Some(F)),
            (
                "2026900085 S18_FungiQuant F.ab1",
                Some("FungiQuant F"),
                Some(F),
            ),
            // Not a known primer: as written.
            ("2026900097 inhA_inhA-rev.ab1", Some("inhA-rev"), Some(R)),
            ("2022900022_rpoB_10uL_r.ab1", Some("r"), Some(R)),
            ("2026900085 K_Bak11w.ab1", Some("Bak11w"), None),
            ("2026900085 K_Bak11w_Peaktraced.ab1", Some("Bak11w"), None),
            ("2025900070 rpoBs.ab1", None, None),
            ("2010_900008.ab1", None, None),
        ] {
            let got = primer_from_filename(name);
            assert_eq!(
                got.as_ref().map(|p| p.name.as_str()),
                primer,
                "primer of {name:?}"
            );
            assert_eq!(
                got.and_then(|p| p.direction),
                direction,
                "direction of {name:?}"
            );
        }
        let p = primer_from_filename("2025900070 TB-12w.ab1").unwrap();
        assert_eq!(p.to_string(), "TB-12w (reverse)");
    }

    /// Every primer the file names are matched to has a sequence in the primer table.
    #[test]
    fn known_primers_have_sequences() {
        let mut names: Vec<&str> = KNOWN_PRIMERS.iter().map(|&(_, name, _)| name).collect();
        names.extend(TOKEN_ONLY_PRIMERS.iter().map(|&(_, name, _)| name));
        // A file-name tag, not a primer.
        names.retain(|&n| n != "ermprom");
        for name in names {
            let primer = Primer {
                name: name.to_string(),
                direction: None,
            };
            let seq = primer
                .sequence()
                .unwrap_or_else(|| panic!("{name} not in primers.tsv"));
            assert!(
                seq.len() >= 12 && seq.iter().all(|b| b"ACGTRYSWKMBDHVN".contains(b)),
                "{name}: {}",
                String::from_utf8_lossy(seq)
            );
        }
        assert_eq!(
            primer_from_filename("2025900070 65kDa_Tb11.ab1")
                .unwrap()
                .sequence(),
            Some(b"ACCAACGATGGTGTGTCCAT".as_slice())
        );
    }

    #[test]
    fn primer_table_names_are_unique_when_compacted() {
        let rows = PRIMERS_TSV.lines().skip(1).filter(|l| !l.trim().is_empty());
        assert_eq!(rows.count(), PRIMER_TABLE.len());
    }

    /// Real file names from the routine Sanger archive ("Sequenzen MOL Routine", 2006–2026).
    #[test]
    fn routine_corpus() {
        const RRDR: Option<Ab1Gene> = Some(RpoB(RpoBRegion::MtbRrdr));
        for (name, id, gene) in [
            // Non-mycobacterial 23S reads must not get the rrl analysis.
            ("2026900082 Hp Mak_Hpy_23S_fw.ab1", "2026900082", None),
            ("2024900056 HP 23S 10ul_Hpy_23S_rev.ab1", "2024900056", None),
            ("2026900083 Hp Mak_Hpy-23S-rev.ab1", "2026900083", None),
            ("2023900024 23S ExoSAP_MN23SVDFn.ab1", "2023900024", None),
            // Mycobacterial rrl.
            ("rrl_mcrl21f.ab1", "rrl_mcrl21f", Some(Rrl)),
            ("2014900010 clr f_mclr19f.ab1", "2014900010", Some(Rrl)),
            ("2024900063 rrl-r_SP2 R mod.ab1", "2024900063", Some(RrlMtb)),
            // rpoB regions.
            ("2023900036rpoB_rpoB-2573f.ab1", "2023900036", NTM),
            ("2023900028_rpoBS_3337r.ab1", "2023900028", NTM),
            ("2022900022_rpoB_10uL_r.ab1", "2022900022", NTM),
            (
                "2024900062 rpoB-81 coreregion f_TR1.ab1",
                "2024900062",
                RRDR,
            ),
            ("2024900062 rpoB 81bp 10ul_TR2b r.ab1", "2024900062", RRDR),
            (
                "2024900063 rpoB-5 f_Tb176-f.ab1",
                "2024900063",
                Some(RpoB(RpoBRegion::Mtb5Prime)),
            ),
            ("2019900017 Strep rpoB_rpoB-univ-FW.ab1", "2019900017", None),
            // Other mycobacterial genes.
            (
                "2023900030_16S_Bact_1098s_2023-02-23_14-57-15_H10.ab1",
                "2023900030",
                Some(Rrs3End),
            ),
            (
                "2024900061 16S rRNA 3'End_Bact-1098s.ab1",
                "2024900061",
                Some(Rrs3End),
            ),
            ("2023 900031 MTB A9_Mbak14.ab1", "2023900031", Some(Rrs16S)),
            // The primer joined to the culture tag by a hyphen.
            (
                "2023900042_LC2-Mbak259r_2023-02-09_14-28-00_C06.ab1",
                "2023900042",
                Some(Rrs16S),
            ),
            // Label only (2022-2023 Mbak14 reads).
            (
                "2023900029_LC1_2023-03-01_15-06-44_B06.ab1",
                "2023900029",
                Some(Rrs16S),
            ),
            ("2023900037 LC5.ab1", "2023900037", Some(Rrs16S)),
            ("2023900039 MTB E3.ab1", "2023900039", Some(Rrs16S)),
            (
                "900007_12w_hsp65_2010-03-19_16-38-37_E06.ab1",
                "2010900007",
                Some(Hsp65),
            ),
            (
                "202390026 65kDa_Tb11.ab1",
                "202390026 65kDa_Tb11",
                Some(Hsp65),
            ),
            (
                "ATCC_19977_erm41_f2_2023-01-27_11-50-48_E04.ab1",
                "ATCC_19977_erm41_f2_2023-01-27_11-50-48_E04",
                Some(Erm41),
            ),
            (
                "QCCH_2023_1_900105_PZA100_pncA_F_2023-01-26_16-40-03_F03.ab1",
                "QCCH_2023_1_900105_PZA100_pncA_F_2023-01-26_16-40-03_F03",
                Some(PncA),
            ),
            ("2026900097 inhA_inhA-rev.ab1", "2026900097", Some(InhA)),
            (
                "2026900098 inhA prom_inhAprom-for.ab1",
                "2026900098",
                Some(InhA),
            ),
            (
                "2024900066 katG r_katG_core_rev.ab1",
                "2024900066",
                Some(KatG),
            ),
            (
                "2024900067 kat G_katG core rev.ab1",
                "2024900067",
                Some(KatG),
            ),
            // An INH resistance-testing culture is a 16S read, not inhA.
            ("2024900068 INH LC1_Mbak14.ab1", "2024900068", Some(Rrs16S)),
            // Rv0678 and atpE, as the routine names spell them.
            (
                "2023900041 Rv0678_Rv0678-F4.ab1",
                "2023900041",
                Some(Rv0678),
            ),
            (
                "2023900035 Rv0678_Rv0678 R1.ab1",
                "2023900035",
                Some(Rv0678),
            ),
            (
                "2024900057 Rv - F4_Rv0678-F4.ab1",
                "2024900057",
                Some(Rv0678),
            ),
            // A lab number holding 0678 is not this gene.
            (
                "2023920678_eub_2023-01-30_12-17-33_C09.ab1",
                "2023920678",
                None,
            ),
            ("2024910678 LC2_Mbak14.ab1", "2024910678", Some(Rrs16S)),
            (
                "2023900040 atpE Forward_atpE Forward.ab1",
                "2023900040",
                Some(AtpE),
            ),
            ("2024900057 atpE f_atpE for.ab1", "2024900057", Some(AtpE)),
            // ethA and ddn, as the routine names spell them.
            (
                "2023900044 ethA for_ethAf1mod.ab1",
                "2023900044",
                Some(EthA),
            ),
            (
                "2023900026 ethAf2_mod Wdh._ethAf2_mod.ab1",
                "2023900026",
                Some(EthA),
            ),
            ("2023900035ethA_ethAf1-mod.ab1", "2023900035", Some(EthA)),
            (
                "2023900035ethA10ul_ethAr1-mod.ab1",
                "2023900035",
                Some(EthA),
            ),
            // The old underscore names number the two amplicons instead of the primers.
            (
                "2022900021_ethA1_WDH_f_2023-01-03_14-59-23_A09.ab1",
                "2022900021",
                Some(EthA),
            ),
            (
                "2015900012 Rv3547_Rv3547_F.ab1",
                "2015900012",
                Some(Ab1Gene::Ddn),
            ),
            (
                "2023900034 RV3547-F_RV3547-F.ab1",
                "2023900034",
                Some(Ab1Gene::Ddn),
            ),
            (
                "2023900035Rv3547_Rv3547-R.ab1",
                "2023900035",
                Some(Ab1Gene::Ddn),
            ),
            // A non-ASCII character in the marker: `compact` keeps only letters and digits.
            (
                "2026900096 10µl Rv3547_Rv3547F.ab1",
                "2026900096",
                Some(Ab1Gene::Ddn),
            ),
            // embB, in the spellings of the routine names: gene and primer, the amplicon number
            // alone, and the Microsynth underscore names.
            ("2015900011 embB_embB-1r.ab1", "2015900011", Some(EmbB)),
            (
                "2015900011 embB-1_embB-1f_mod2.ab1",
                "2015900011",
                Some(EmbB),
            ),
            (
                "2015900011 embB n.Extr._embB-1f-mod2.ab1",
                "2015900011",
                Some(EmbB),
            ),
            ("2015900011 embB-2_embB-2f.ab1", "2015900011", Some(EmbB)),
            (
                "2023900011_embB_2r_2023-03-01_15-06-44_B06.ab1",
                "2023900011",
                Some(EmbB),
            ),
            // Assays without an analysis. The research pair emb 151 / emb 131 (NZM 28) reads
            // other genera too, and the drug name is not the gene.
            ("2015900011 emb 151.ab1", "2015900011", None),
            ("2015900011 Ethambutol_F.ab1", "2015900011", None),
            ("2015900011 embA_F.ab1", "2015900011", None),
            // gyrA of the complex: only with one of the two primers of protocol 32.43611.
            (
                "2023900011_gyrA_174-f1_2023-01-24_10-44-06_G10.ab1",
                "2023900011",
                Some(GyrA),
            ),
            (
                "2023900011_gyrA_72-r2_2023-01-24_10-44-06_H10.ab1",
                "2023900011",
                Some(GyrA),
            ),
            (
                "2015900011 gyrA 174-f1_gyrA 174-f1.ab1",
                "2015900011",
                Some(GyrA),
            ),
            ("2015900011 gyrA174f1.ab1", "2015900011", Some(GyrA)),
            // Other organisms' gyrA assays, which the laboratory runs far more often. The gene
            // name alone decides nothing: Helicobacter pylori and Mycoplasma genitalium reads
            // carry it in the same places, and both are written with the bare name as well.
            ("2015900011 Hp Chinolon_Hp1_gyrA_fw.ab1", "2015900011", None),
            ("2015900011 HpgyrA_HpgyrA-f.ab1", "2015900011", None),
            ("2015900011 Hp1gyrA fw_Hp1_gyrA_fw.ab1", "2015900011", None),
            ("2015900011 MG gyrA_MG-gyrA-F.ab1", "2015900011", None),
            ("2015900011 gyrA_MG-gyrA-R.ab1", "2015900011", None),
            ("2015900011 gyrA_gyrA-F.ab1", "2015900011", None),
            ("2015900011 gyrA 10µl_gyrA-R.ab1", "2015900011", None),
            ("2015900011 gyrA for_gyrA F.ab1", "2015900011", None),
            (
                "2023900011_gyrA_F_2023-01-24_10-44-06_A05.ab1",
                "2023900011",
                None,
            ),
            // tlyA, the four shapes the routine pair is written in. Like embB and rpsL the gene
            // name alone decides: no other organism's tlyA is sequenced here.
            ("2015900011 tlyA F_tlyA F3.ab1", "2015900011", Some(TlyA)),
            ("2015900011 tlyA R_tlyA R3.ab1", "2015900011", Some(TlyA)),
            ("2015900011tlyA_tlyAF3.ab1", "2015900011", Some(TlyA)),
            ("2015900011tlyA_tlyAR3.ab1", "2015900011", Some(TlyA)),
            (
                "2023900011_tlyA_Mtb_tlyA-2f-mod_2023-01-24_10-44-06_C03.ab1",
                "2023900011",
                Some(TlyA),
            ),
            // rpsL, both reads of the routine pair, written gene name first.
            ("2015900011 rpsL_S13.ab1", "2015900011", Some(RpsL)),
            ("2015900011 rpsL_S16.ab1", "2015900011", Some(RpsL)),
            (
                "2023900011_rpsL_S13_2023-01-24_10-44-06_B02.ab1",
                "2023900011",
                Some(RpsL),
            ),
            ("2015900011 rpsl.ab1", "2015900011", Some(RpsL)),
            // The primer names on their own decide nothing: `S13` and `S16` are two characters
            // and a number, and the laboratory writes other short `S<nn>` tokens in the same
            // place (`S18_FungiQuant F`, a fungal 18S assay). Only the gene name dispatches.
            ("2015900011 S13.ab1", "2015900011", None),
            ("2015900011 S16_S16.ab1", "2015900011", None),
            ("2026900085 S18_FungiQuant F.ab1", "2026900085", None),
            ("2026900085 S18_FungiQuant-F.ab1", "2026900085", None),
            // ethR is an assay of its own, not ethA.
            ("2023900045 ethR_F02.ab1", "2023900045", None),
            ("2026900085 K_Bak11w.ab1", "2026900085", None),
            ("2023 900023 Eub_DPO-F.ab1", "2023900023", None),
            ("2026900081 Hp -gyrA_gyrA-fw.ab1", "2026900081", None),
        ] {
            check(name, id, gene);
        }
    }
}
