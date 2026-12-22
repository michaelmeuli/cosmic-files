use std::collections::BTreeMap;
use std::path::Path;

use crate::item::{
    Ab1Sample, Ab1SampleRole, DirSize, Item, ItemMetadata, ItemState, ItemThumbnail,
};
use crate::location::Location;
use crate::sequencing::SusceptibilityCalls;
use crate::sequencing::ab1_filename::{lab_number, parse_ab1_filename};
use crate::sequencing::batch::Ab1Gene;

/// Group the AB1 reads of `items` by sample: every read with a lab number (TNR) and a known
/// gene is marked [`Ab1SampleRole::Read`], and each lab number gets one virtual item
/// ([`Ab1SampleRole::Sample`], named after it) that the tab shows instead of its reads while
/// "Show as samples" is on, like the TB-Profiler samples of [`super::group_tbprofiler_samples`].
/// Hidden files are left alone.
pub fn group_ab1_samples(tab_path: &Path, items: &mut Vec<Item>) {
    struct Reads {
        /// The lab number as the first read writes it.
        written: String,
        indices: Vec<usize>,
        genes: Vec<Ab1Gene>,
    }
    let mut samples: BTreeMap<String, Reads> = BTreeMap::new();
    for (index, item) in items.iter_mut().enumerate() {
        if item.hidden || !item.metadata.is_ab1() || item.path_opt().is_none() {
            continue;
        }
        let Some((sample_id, written)) = lab_number(&item.name) else {
            continue;
        };
        let Some(gene) = parse_ab1_filename(&item.name).1 else {
            continue;
        };
        if let ItemMetadata::Path { ab1_sample, .. } = &mut item.metadata {
            *ab1_sample = Ab1SampleRole::Read;
            let reads = samples.entry(sample_id).or_insert_with(|| Reads {
                written,
                indices: Vec::new(),
                genes: Vec::new(),
            });
            reads.indices.push(index);
            if !reads.genes.contains(&gene) {
                reads.genes.push(gene);
            }
        }
    }

    for (
        sample_id,
        Reads {
            written: search_text,
            indices,
            genes,
        },
    ) in samples
    {
        // The newest read stands for the sample's date, icon and type.
        let Some(&newest) = indices
            .iter()
            .max_by_key(|&&i| items[i].metadata.modified())
        else {
            continue;
        };
        let representative = &items[newest];
        let ItemMetadata::Path { metadata, .. } = &representative.metadata else {
            continue;
        };
        let mut reads: Vec<_> = indices
            .iter()
            .filter_map(|&i| items[i].path_opt().cloned())
            .collect();
        reads.sort();
        let metadata = ItemMetadata::Path {
            metadata: metadata.clone(),
            children_opt: None,
            tbprofilerjson_opt: None,
            is_ab1: false,
            sequence_opt: None,
            is_tbprofiler_result_as_sample: false,
            is_tbprofiler_groupable_raw_result_file: false,
            sample_json_path_opt: None,
            sample_csv_path_opt: None,
            sample_docx_path_opt: None,
            is_susceptible: None,
            susceptibility_calls: SusceptibilityCalls::default(),
            ab1_sample: Ab1SampleRole::Sample(Box::new(Ab1Sample {
                sample_id: sample_id.clone(),
                search_text,
                reads,
                genes,
                records: None,
                summary: None,
                scan_dir: None,
            })),
        };
        let item = Item {
            name: sample_id.clone(),
            display_name: sample_id.clone(),
            metadata,
            hidden: false,
            location_opt: Some(Location::Path(tab_path.join(&sample_id))),
            image_dimensions: None,
            mime: representative.mime.clone(),
            icon_handle_grid: representative.icon_handle_grid.clone(),
            icon_handle_list: representative.icon_handle_list.clone(),
            icon_handle_list_condensed: representative.icon_handle_list_condensed.clone(),
            thumbnail_opt: Some(ItemThumbnail::NotImage),
            dir_size: DirSize::NotDirectory,
            is_mount_point: false,
            is_client_point: false,
            state: ItemState::default(),
        };
        items.push(item);
    }
}

#[cfg(test)]
mod tests {
    use crate::config::IconSizes;
    use crate::scan::scan_path;

    #[test]
    fn reads_are_grouped_by_lab_number() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "2025500258 LC1_Mbak14.ab1",
            "2025500258 rpoB_rpoB-2573f.ab1",
            "2025500100 rpoB_F.ab1",
            // No lab number, and a lab number without a known gene: not grouped.
            "QC_rpoB.ab1",
            "2025500300 unknown.ab1",
            "notes.txt",
        ] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        let items = scan_path(&dir.path().to_path_buf(), IconSizes::default());

        let mut samples: Vec<_> = items
            .iter()
            .filter_map(|item| item.metadata.ab1_sample().map(|s| (&item.name, s)))
            .collect();
        samples.sort_by_key(|(name, _)| name.as_str());
        let summary: Vec<_> = samples
            .iter()
            .map(|(name, s)| (name.as_str(), s.search_text.as_str(), s.reads.len()))
            .collect();
        assert_eq!(
            summary,
            [
                ("2025500100", "2025500100", 1),
                ("2025500258", "2025500258", 2),
            ]
        );
        for (_, sample) in &samples {
            assert!(sample.records.is_none());
        }

        let grouped: Vec<_> = items
            .iter()
            .filter(|item| item.metadata.is_grouped_into_sample())
            .map(|item| item.name.as_str())
            .collect();
        assert_eq!(grouped.len(), 3, "{grouped:?}");
        for name in ["QC_rpoB.ab1", "2025500300 unknown.ab1", "notes.txt"] {
            let item = items.iter().find(|item| item.name == name).unwrap();
            assert!(!item.metadata.is_grouped_into_sample(), "{name}");
            assert!(!item.metadata.is_sample_item(), "{name}");
        }
    }
}
