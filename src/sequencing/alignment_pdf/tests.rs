use super::*;

#[test]
fn year_subfolder_unless_the_folder_is_a_year() {
    let base = Path::new("results").join("alignments");
    assert_eq!(year_folder(base.to_str().unwrap(), 2026), base.join("2026"));
    let year = base.join("2025");
    assert_eq!(year_folder(year.to_str().unwrap(), 2026), year);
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
    );
    assert_eq!(summary.results[0].1, Outcome::NoFolder);
    assert_eq!(summary.written(), 0);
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
    let summary = export(&files, &[], &caches, &dirs, Fallback::None);
    for line in summary.lines() {
        println!("{line}");
    }
    assert!(summary.failures().is_empty());
}
