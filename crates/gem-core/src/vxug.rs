//! Local VX-Underground directory layout classification and provenance labels.
//!
//! Classification is purely a deterministic function of local relative paths.
//! Nothing in this module fetches network resources. Folder, collection, and
//! PDF labels are preserved as unverified external labels and are never framed
//! as attribution.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Corpus source identifier recorded for VX-Underground local archives.
pub const VXUG_SOURCE: &str = "vx-underground";
/// Static source URL retained in provenance without ever being fetched.
pub const VXUG_SOURCE_URL: &str = "https://vx-underground.org/";
/// Origin marker for locally supplied VX-Underground corpus trees.
pub const VXUG_ORIGIN: &str = "vx-underground-local-corpus";
/// Verification marker for directory/collection/PDF labels.
pub const VXUG_VERIFICATION_STATUS: &str = "unverified_external_label";

/// One archive container layer in the chain from the corpus root to a sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveChainEntry {
    pub archive_sha256: String,
    pub archive_name: String,
    pub member_path: String,
}

/// A companion document hashed without parsing or execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionReport {
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Provenance attached to a sample ingested from a local VX-Underground tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusProvenance {
    pub source: String,
    pub source_url: String,
    pub origin: String,
    pub collection: String,
    pub folder_label: String,
    pub archive_chain: Vec<ArchiveChainEntry>,
    pub companion_reports: Vec<CompanionReport>,
    pub verification_status: String,
}

impl CorpusProvenance {
    /// Construct provenance with mandatory non-attribution labels.
    pub fn vxug(
        collection: impl Into<String>,
        folder_label: impl Into<String>,
        archive_chain: Vec<ArchiveChainEntry>,
        companion_reports: Vec<CompanionReport>,
    ) -> Self {
        Self {
            source: VXUG_SOURCE.to_string(),
            source_url: VXUG_SOURCE_URL.to_string(),
            origin: VXUG_ORIGIN.to_string(),
            collection: collection.into(),
            folder_label: folder_label.into(),
            archive_chain,
            companion_reports,
            verification_status: VXUG_VERIFICATION_STATUS.to_string(),
        }
    }
}

/// Layout classification derived solely from a relative corpus path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VxugLocation {
    pub collection: String,
    pub folder_label: String,
    /// Relative directory prefix whose companion documents belong to this item.
    pub companion_scope: String,
}

/// Classify a relative corpus path into APT, collection, or generic fallback.
pub fn classify_vxug_path(relative_path: &Path) -> VxugLocation {
    let normalized = normalize_relative_path(relative_path);
    classify_vxug_relative(&normalized)
}

/// Classify a slash-separated relative path.
pub fn classify_vxug_relative(relative_path: &str) -> VxugLocation {
    let components: Vec<&str> = relative_path
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();

    if let Some(apt_index) = find_component(&components, "apts")
        && let (Some(year), Some(campaign), Some(samples)) = (
            components.get(apt_index + 1),
            components.get(apt_index + 2),
            components.get(apt_index + 3),
        )
        && samples.eq_ignore_ascii_case("samples")
        && components.len() > apt_index + 4
        && !year.is_empty()
    {
        let scope_end = apt_index + 3;
        let campaign_scope = components.get(..scope_end).unwrap_or(&components).join("/");
        return VxugLocation {
            collection: "APTs".to_string(),
            folder_label: (*campaign).to_string(),
            companion_scope: format!("{campaign_scope}/Papers"),
        };
    }

    if let Some(samples_index) = find_component(&components, "samples")
        && components.len() > samples_index + 2
        && let Some(collection_component) = components.get(samples_index + 1)
    {
        if collection_component.eq_ignore_ascii_case("families")
            && components.len() > samples_index + 3
            && let Some(family) = components.get(samples_index + 2)
        {
            let scope_end = samples_index + 3;
            let scope = components.get(..scope_end).unwrap_or(&components).join("/");
            return VxugLocation {
                collection: format!("Families/{family}"),
                folder_label: (*family).to_string(),
                companion_scope: scope,
            };
        }
        let scope_end = samples_index + 2;
        let scope = components.get(..scope_end).unwrap_or(&components).join("/");
        return VxugLocation {
            collection: (*collection_component).to_string(),
            folder_label: (*collection_component).to_string(),
            companion_scope: scope,
        };
    }

    let parent = relative_path
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    VxugLocation {
        collection: "unclassified".to_string(),
        folder_label: if parent.is_empty() {
            ".".to_string()
        } else {
            parent.to_string()
        },
        companion_scope: parent.to_string(),
    }
}

/// Select companion reports whose relative path is inside the location scope.
pub fn select_companion_reports(
    location: &VxugLocation,
    companion_documents: &[(String, CompanionReport)],
) -> Vec<CompanionReport> {
    let scope = location.companion_scope.trim_matches('/');
    let prefix = if scope.is_empty() {
        String::new()
    } else {
        format!("{scope}/")
    };
    let mut selected: Vec<(String, CompanionReport)> = companion_documents
        .iter()
        .filter(|(relative_path, _)| {
            if prefix.is_empty() {
                !relative_path.contains('/')
            } else {
                relative_path.starts_with(&prefix)
            }
        })
        .cloned()
        .collect();
    selected.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.sha256.cmp(&right.1.sha256))
    });
    let mut reports = Vec::new();
    for (_, report) in selected {
        if !reports.iter().any(|existing: &CompanionReport| {
            existing.sha256 == report.sha256 && existing.filename == report.filename
        }) {
            reports.push(report);
        }
    }
    reports
}

fn find_component(components: &[&str], wanted: &str) -> Option<usize> {
    components
        .iter()
        .position(|component| component.eq_ignore_ascii_case(wanted))
}

fn normalize_relative_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            std::path::Component::Normal(value) => Some(value.to_string_lossy().replace('\\', "/")),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_apt_layout() {
        let location =
            classify_vxug_relative("vx/APTs/2024/2024.05.01 MockCampaignA/Samples/sample_a.zip");
        assert_eq!(location.collection, "APTs");
        assert_eq!(location.folder_label, "2024.05.01 MockCampaignA");
        assert_eq!(
            location.companion_scope,
            "vx/APTs/2024/2024.05.01 MockCampaignA/Papers"
        );
    }

    #[test]
    fn classifies_collection_layouts() {
        let location = classify_vxug_relative("Samples/OpenSourceMalware/2024/thing.exe");
        assert_eq!(location.collection, "OpenSourceMalware");
        assert_eq!(location.folder_label, "OpenSourceMalware");

        let families = classify_vxug_relative("Samples/Families/AgentTesla/a.exe");
        assert_eq!(families.collection, "Families/AgentTesla");
        assert_eq!(families.folder_label, "AgentTesla");
    }

    #[test]
    fn selects_only_companions_in_scope() {
        let docs = vec![
            (
                "APTs/2024/campaign/Papers/report.pdf".to_string(),
                CompanionReport {
                    filename: "report.pdf".to_string(),
                    sha256: "a".repeat(64),
                    size_bytes: 10,
                },
            ),
            (
                "APTs/2024/other/Papers/other.pdf".to_string(),
                CompanionReport {
                    filename: "other.pdf".to_string(),
                    sha256: "b".repeat(64),
                    size_bytes: 20,
                },
            ),
        ];
        let location = classify_vxug_relative("APTs/2024/campaign/Samples/a.exe");
        let selected = select_companion_reports(&location, &docs);
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected.first().map(|report| report.filename.as_str()),
            Some("report.pdf")
        );
    }

    #[test]
    fn provenance_labels_are_always_unverified() {
        let provenance = CorpusProvenance::vxug("APTs", "campaign", Vec::new(), Vec::new());
        assert_eq!(provenance.origin, VXUG_ORIGIN);
        assert_eq!(provenance.verification_status, VXUG_VERIFICATION_STATUS);
        assert_eq!(provenance.source_url, VXUG_SOURCE_URL);
    }
}
