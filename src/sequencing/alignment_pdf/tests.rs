use super::*;

#[test]
fn year_subfolder_unless_the_folder_is_a_year() {
    let base = Path::new("results").join("alignments");
    assert_eq!(year_folder(base.to_str().unwrap(), 2026), base.join("2026"));
    let year = base.join("2025");
    assert_eq!(year_folder(year.to_str().unwrap(), 2026), year);
}

#[test]
fn heading_names_the_primer() {
    let analysis = |file_name: &str| ReadAnalysis {
        sample_id: "2025500100".to_string(),
        file_name: file_name.to_string(),
        poor_read: None,
        hits: Vec::new(),
        species: None,
        species_gtdb: None,
        is_susceptible: None,
        calls: crate::sequencing::SusceptibilityCalls::default(),
    };
    let lines = heading(
        Ab1Gene::Hsp65,
        &analysis("2025500100 hsp65_TB-12w.ab1"),
        None,
    )
    .lines;
    assert!(
        lines.contains(&"Primer: TB-12w (reverse)".to_string()),
        "{lines:?}"
    );
    let lines = heading(
        Ab1Gene::RpoB(RpoBRegion::Ntm),
        &analysis("2025500100 rpoBs.ab1"),
        None,
    )
    .lines;
    assert!(
        lines.contains(&"Primer: not named in the file name".to_string()),
        "{lines:?}"
    );
}

#[test]
fn existing_files_are_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("2026");
    let [alignment, comparison] = write_pair(&folder, "1 hsp65", [b"a1", b"c1"]).unwrap();
    assert_eq!(alignment, folder.join("1 hsp65 alignment.pdf"));
    assert_eq!(comparison, folder.join("1 hsp65 alignment comparison.pdf"));
    assert_eq!(std::fs::read(&alignment).unwrap(), b"a1");
    assert_eq!(std::fs::read(&comparison).unwrap(), b"c1");

    // Either file taken moves both on, so a pair stays recognisable.
    std::fs::remove_file(&alignment).unwrap();
    let [alignment, comparison] = write_pair(&folder, "1 hsp65", [b"a2", b"c2"]).unwrap();
    assert_eq!(alignment, folder.join("1 hsp65 alignment (2).pdf"));
    assert_eq!(
        comparison,
        folder.join("1 hsp65 alignment comparison (2).pdf")
    );
    assert_eq!(
        std::fs::read(folder.join("1 hsp65 alignment comparison.pdf")).unwrap(),
        b"c1"
    );
    assert_eq!(std::fs::read(&alignment).unwrap(), b"a2");
}

/// Concurrent exports of one read each get their own pair; none replaces another's files.
#[test]
fn concurrent_exports_get_separate_pairs() {
    let dir = tempfile::tempdir().unwrap();
    let pairs: Vec<[PathBuf; 2]> = (0..8u8)
        .into_par_iter()
        .map(|i| write_pair(dir.path(), "1 rrl", [&[i], &[i]]).unwrap())
        .collect();
    let mut paths: Vec<&PathBuf> = pairs.iter().flatten().collect();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), 16);
    for (i, [alignment, comparison]) in pairs.iter().enumerate() {
        assert_eq!(std::fs::read(alignment).unwrap(), [i as u8]);
        assert_eq!(std::fs::read(comparison).unwrap(), [i as u8]);
    }
}

#[test]
fn resistance_and_identification_reads_have_their_own_folder() {
    let dirs = AlignmentDirs {
        resistance: "r".to_string(),
        identification: "i".to_string(),
    };
    for gene in Ab1Gene::ALL {
        let identification = matches!(
            gene,
            Ab1Gene::Hsp65 | Ab1Gene::RpoB(RpoBRegion::Ntm) | Ab1Gene::Rrs16S | Ab1Gene::Rrs3End
        );
        assert_eq!(
            dirs.for_gene(gene),
            if identification { "i" } else { "r" },
            "{gene:?}"
        );
    }
}

#[test]
fn nothing_is_written_without_a_folder_in_the_automatic_export() {
    let summary = export(
        &[PathBuf::from("2026000001 hsp65_Tb-11.ab1")],
        &[],
        &Caches::default(),
        &AlignmentDirs::default(),
        Fallback::None,
        Existing::Skip,
    );
    assert_eq!(summary.results[0].1, Outcome::NoFolder);
    assert_eq!(summary.written(), 0);
}

#[test]
fn exported_stem_takes_every_copy_of_either_pdf() {
    assert_eq!(exported_stem("1 hsp65 alignment.pdf"), Some("1 hsp65"));
    assert_eq!(
        exported_stem("1 hsp65 alignment comparison.pdf"),
        Some("1 hsp65")
    );
    assert_eq!(exported_stem("1 hsp65 alignment (3).pdf"), Some("1 hsp65"));
    assert_eq!(
        exported_stem("1 hsp65 alignment comparison (12).PDF"),
        Some("1 hsp65")
    );
    assert_eq!(exported_stem("1 hsp65-2 alignment.pdf"), Some("1 hsp65-2"));
    assert_eq!(exported_stem("1 hsp65 alignment ().pdf"), None);
    assert_eq!(exported_stem("1 hsp65.pdf"), None);
    assert_eq!(exported_stem("1 hsp65 alignment.txt"), None);
    assert_eq!(exported_stem(" alignment.pdf"), None);
}

#[test]
fn exported_stems_reads_the_year_subfolders() {
    let dir = tempfile::tempdir().unwrap();
    for (folder, file) in [
        ("2025", "a alignment.pdf"),
        ("2026", "b alignment comparison (2).pdf"),
        ("old", "c alignment.pdf"),
        ("", "d alignment.pdf"),
    ] {
        let folder = dir.path().join(folder);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(file), b"").unwrap();
    }
    let stems = exported_stems(dir.path().to_str().unwrap());
    let mut stems: Vec<&str> = stems.iter().map(String::as_str).collect();
    stems.sort_unstable();
    assert_eq!(stems, ["a", "b", "d"]);

    // A year's folder is read alone.
    let year = dir.path().join("2025");
    assert_eq!(
        exported_stems(year.to_str().unwrap()),
        HashSet::from(["a".to_string()])
    );
    assert!(exported_stems("").is_empty());
}

/// The automatic export leaves a read with PDFs from last year alone, before reading the file.
#[test]
fn the_automatic_export_skips_a_read_with_pdfs() {
    let dir = tempfile::tempdir().unwrap();
    let last_year = dir.path().join("2000");
    std::fs::create_dir_all(&last_year).unwrap();
    std::fs::write(last_year.join("2026000001 hsp65_Tb-11 alignment.pdf"), b"").unwrap();
    let dirs = AlignmentDirs {
        resistance: String::new(),
        identification: dir.path().to_str().unwrap().to_string(),
    };
    let files = [
        PathBuf::from("2026000001 hsp65_Tb-11.ab1"),
        PathBuf::from("2026000002 hsp65_Tb-11.ab1"),
    ];
    let outcome = |existing| {
        export(
            &files,
            &[],
            &Caches::default(),
            &dirs,
            Fallback::None,
            existing,
        )
        .results
    };
    let skip = outcome(Existing::Skip);
    assert_eq!(skip[0].1, Outcome::Exists);
    // Not on disk, so it fails, but only after the check.
    assert!(matches!(skip[1].1, Outcome::Failed(_)), "{:?}", skip[1].1);
    assert!(matches!(
        outcome(Existing::NewCopy)[0].1,
        Outcome::Failed(_)
    ));
}

/// Exports every `.ab1` file of `ALIGNMENT_AB1_DIR` whose name contains one of the
/// comma-separated `ALIGNMENT_AB1_FILTER` parts into `ALIGNMENT_OUT_DIR`, for looking at.
#[test]
#[ignore = "needs real AB1 files"]
fn export_real_files() {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let filter = var("ALIGNMENT_AB1_FILTER");
    let mut files: Vec<PathBuf> = std::fs::read_dir(var("ALIGNMENT_AB1_DIR"))
        .unwrap()
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            name.ends_with(".ab1") && filter.split(',').any(|f| name.contains(f))
        })
        .collect();
    files.sort();
    let out = var("ALIGNMENT_OUT_DIR");
    let dirs = AlignmentDirs {
        resistance: format!("{out}/resistance"),
        identification: format!("{out}/identification"),
    };
    let cache_dir = tempfile::tempdir().unwrap();
    let caches = Caches {
        preview: cache_dir.path().join("preview.sqlite"),
        scans: Vec::new(),
    };
    let summary = export(
        &files,
        &[],
        &caches,
        &dirs,
        Fallback::None,
        Existing::NewCopy,
    );
    for line in summary.lines() {
        println!("{line}");
    }
    assert!(summary.failures().is_empty());
}

/// Every `alnpdf-*` text has a German entry, and the German file parses: `fl!` checks the
/// English file only. A loader of its own, so the other tests keep the English texts.
#[test]
fn every_alignment_pdf_text_has_a_german_translation() {
    use i18n_embed::LanguageLoader as _;
    use i18n_embed::unic_langid::LanguageIdentifier;

    let de: LanguageIdentifier = "de".parse().unwrap();
    let loader =
        i18n_embed::fluent::FluentLanguageLoader::new("cosmic_files", "en".parse().unwrap());
    loader
        .load_languages(&crate::localize::Localizations, std::slice::from_ref(&de))
        .unwrap();
    let ids: Vec<&str> = include_str!("../../../i18n/en/cosmic_files.ftl")
        .lines()
        .filter_map(|line| line.split_once(" = ").map(|(id, _)| id.trim()))
        .filter(|id| id.starts_with("alnpdf-"))
        .collect();
    assert!(ids.len() > 50, "{ids:?}");
    let missing = std::sync::Mutex::new(None);
    loader.with_bundles_mut(|bundle| {
        if bundle.locales.first() == Some(&de) {
            let ids: Vec<String> = ids
                .iter()
                .filter(|id| !bundle.has_message(id))
                .map(|id| (*id).to_string())
                .collect();
            *missing.lock().unwrap() = Some(ids);
        }
    });
    assert_eq!(missing.into_inner().unwrap(), Some(Vec::new()));
}
