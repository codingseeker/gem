use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::GemError;
use crate::evidence::{ObservationEntity, ObservationType, SourceLocation};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureKind {
    FormatMetadata,
    Section,
    Segment,
    EntryPoint,
    Library,
    Import,
    Export,
    Symbol,
    String,
    Capability,
    RuleMatch,
}

impl FeatureKind {
    pub const ALL: [Self; 11] = [
        Self::FormatMetadata,
        Self::Section,
        Self::Segment,
        Self::EntryPoint,
        Self::Library,
        Self::Import,
        Self::Export,
        Self::Symbol,
        Self::String,
        Self::Capability,
        Self::RuleMatch,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FormatMetadata => "format_metadata",
            Self::Section => "section",
            Self::Segment => "segment",
            Self::EntryPoint => "entry_point",
            Self::Library => "library",
            Self::Import => "import",
            Self::Export => "export",
            Self::Symbol => "symbol",
            Self::String => "string",
            Self::Capability => "capability",
            Self::RuleMatch => "rule_match",
        }
    }

    pub fn from_observation_type(observation_type: ObservationType) -> Option<Self> {
        match observation_type {
            ObservationType::FormatMetadata => Some(Self::FormatMetadata),
            ObservationType::Section => Some(Self::Section),
            ObservationType::Segment => Some(Self::Segment),
            ObservationType::EntryPoint => Some(Self::EntryPoint),
            ObservationType::Library => Some(Self::Library),
            ObservationType::Import => Some(Self::Import),
            ObservationType::Export => Some(Self::Export),
            ObservationType::Symbol => Some(Self::Symbol),
            ObservationType::String => Some(Self::String),
            ObservationType::Capability => Some(Self::Capability),
            ObservationType::RuleMatch => Some(Self::RuleMatch),
            ObservationType::Function
            | ObservationType::Diagnostic
            | ObservationType::RuntimeEvent
            | ObservationType::AnalystNote
            | ObservationType::Custom => None,
        }
    }

    pub fn to_observation_type(self) -> ObservationType {
        match self {
            Self::FormatMetadata => ObservationType::FormatMetadata,
            Self::Section => ObservationType::Section,
            Self::Segment => ObservationType::Segment,
            Self::EntryPoint => ObservationType::EntryPoint,
            Self::Library => ObservationType::Library,
            Self::Import => ObservationType::Import,
            Self::Export => ObservationType::Export,
            Self::Symbol => ObservationType::Symbol,
            Self::String => ObservationType::String,
            Self::Capability => ObservationType::Capability,
            Self::RuleMatch => ObservationType::RuleMatch,
        }
    }
}

impl fmt::Display for FeatureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FeatureKind {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "format_metadata" => Ok(Self::FormatMetadata),
            "section" => Ok(Self::Section),
            "segment" => Ok(Self::Segment),
            "entry_point" => Ok(Self::EntryPoint),
            "library" => Ok(Self::Library),
            "import" => Ok(Self::Import),
            "export" => Ok(Self::Export),
            "symbol" => Ok(Self::Symbol),
            "string" => Ok(Self::String),
            "capability" => Ok(Self::Capability),
            "rule_match" => Ok(Self::RuleMatch),
            _ => Err(GemError::InvalidComparison(format!(
                "unknown feature kind {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedFeature {
    pub kind: FeatureKind,
    pub raw_value: String,
    pub exact_key: String,
    pub normalized_value: String,
    pub normalization_rule: String,
    pub structural_attributes: BTreeMap<String, String>,
}

pub fn normalize_observation(observation: &ObservationEntity) -> Option<NormalizedFeature> {
    let kind = FeatureKind::from_observation_type(observation.observation_type)?;
    Some(normalize_parts(
        kind,
        &observation.value,
        observation.raw_value.as_deref(),
        &observation.attributes,
        &observation.locations,
    ))
}

pub fn normalize_query_value(kind: FeatureKind, raw_query: &str) -> NormalizedFeature {
    normalize_parts(kind, raw_query, None, &BTreeMap::new(), &[])
}

pub fn normalize_parts(
    kind: FeatureKind,
    value: &str,
    raw_value_override: Option<&str>,
    attributes: &BTreeMap<String, Value>,
    locations: &[SourceLocation],
) -> NormalizedFeature {
    let raw_value = match raw_value_override {
        Some(raw) if kind == FeatureKind::Import && value.contains('!') && !raw.contains('!') => {
            value.to_string()
        }
        Some(raw) if !raw.is_empty() && kind == FeatureKind::Export => value.to_string(),
        _ => value.to_string(),
    };

    match kind {
        FeatureKind::Import => normalize_import(&raw_value, attributes),
        FeatureKind::Library => normalize_library(&raw_value),
        FeatureKind::String => normalize_string(&raw_value, attributes),
        FeatureKind::Symbol => normalize_symbol(FeatureKind::Symbol, &raw_value, attributes),
        FeatureKind::Export => normalize_symbol(FeatureKind::Export, &raw_value, attributes),
        FeatureKind::FormatMetadata => normalize_format_metadata(&raw_value, attributes),
        FeatureKind::Section => normalize_section(&raw_value, attributes),
        FeatureKind::Segment => normalize_segment(&raw_value, attributes),
        FeatureKind::EntryPoint => normalize_entry_point(&raw_value, attributes, locations),
        FeatureKind::Capability => normalize_label(FeatureKind::Capability, &raw_value),
        FeatureKind::RuleMatch => normalize_label(FeatureKind::RuleMatch, &raw_value),
    }
}

pub fn normalize_import(
    raw_value: &str,
    attributes: &BTreeMap<String, Value>,
) -> NormalizedFeature {
    let trimmed = raw_value.trim();
    let mut structural_attributes = BTreeMap::new();

    let library_from_attr = attributes
        .get("library")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some((lib, sym)) = trimmed.split_once('!') {
        let lib_norm = normalize_pe_library_name(lib);
        let sym_norm = normalize_pe_import_symbol(sym);
        structural_attributes.insert("library".to_string(), lib_norm.clone());
        structural_attributes.insert("symbol".to_string(), sym_norm.clone());
        if let Some(by_ord) = attributes.get("by_ordinal").and_then(Value::as_bool) {
            structural_attributes.insert("by_ordinal".to_string(), by_ord.to_string());
        }
        return NormalizedFeature {
            kind: FeatureKind::Import,
            raw_value: raw_value.to_string(),
            exact_key: trimmed.to_string(),
            normalized_value: format!("{lib_norm}!{sym_norm}"),
            normalization_rule: "pe_import_canonical".to_string(),
            structural_attributes,
        };
    }

    if let Some(lib) = library_from_attr {
        let exact_key = format!("{lib}!{trimmed}");
        let lib_norm = normalize_pe_library_name(lib);
        let sym_norm = normalize_pe_import_symbol(trimmed);
        structural_attributes.insert("library".to_string(), lib_norm.clone());
        structural_attributes.insert("symbol".to_string(), sym_norm.clone());
        if let Some(by_ord) = attributes.get("by_ordinal").and_then(Value::as_bool) {
            structural_attributes.insert("by_ordinal".to_string(), by_ord.to_string());
        }
        return NormalizedFeature {
            kind: FeatureKind::Import,
            raw_value: raw_value.to_string(),
            exact_key,
            normalized_value: format!("{lib_norm}!{sym_norm}"),
            normalization_rule: "pe_import_canonical".to_string(),
            structural_attributes,
        };
    }

    let unversioned = strip_elf_symbol_version(trimmed);
    let sym_norm = unversioned.to_ascii_lowercase();
    structural_attributes.insert("symbol".to_string(), sym_norm.clone());
    NormalizedFeature {
        kind: FeatureKind::Import,
        raw_value: raw_value.to_string(),
        exact_key: trimmed.to_string(),
        normalized_value: sym_norm,
        normalization_rule: "import_unversioned_lowercase".to_string(),
        structural_attributes,
    }
}

pub fn normalize_library(raw_value: &str) -> NormalizedFeature {
    let trimmed = raw_value.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (normalized_value, rule) = if lower.ends_with(".dll") && lower.len() > 4 {
        (
            lower[..lower.len() - 4].to_string(),
            "library_lowercase_no_dll_ext",
        )
    } else {
        (lower, "library_lowercase")
    };
    NormalizedFeature {
        kind: FeatureKind::Library,
        raw_value: raw_value.to_string(),
        exact_key: trimmed.to_string(),
        normalized_value,
        normalization_rule: rule.to_string(),
        structural_attributes: BTreeMap::new(),
    }
}

pub fn normalize_string(
    raw_value: &str,
    attributes: &BTreeMap<String, Value>,
) -> NormalizedFeature {
    let collapsed = collapse_whitespace(raw_value);
    let normalized_value = if collapsed.is_empty() {
        raw_value.to_ascii_lowercase()
    } else {
        collapsed.to_ascii_lowercase()
    };
    let mut structural_attributes = BTreeMap::new();
    if let Some(encoding) = attributes.get("encoding").and_then(Value::as_str) {
        structural_attributes.insert("encoding".to_string(), encoding.to_ascii_lowercase());
    }
    NormalizedFeature {
        kind: FeatureKind::String,
        raw_value: raw_value.to_string(),
        exact_key: raw_value.to_string(),
        normalized_value,
        normalization_rule: "string_ws_collapsed_lowercase".to_string(),
        structural_attributes,
    }
}

pub fn normalize_symbol(
    kind: FeatureKind,
    raw_value: &str,
    attributes: &BTreeMap<String, Value>,
) -> NormalizedFeature {
    let trimmed = raw_value.trim();
    let unversioned = strip_elf_symbol_version(trimmed);
    let normalized_value = unversioned.to_ascii_lowercase();
    let mut structural_attributes = BTreeMap::new();
    for key in ["symbol_type", "binding", "table", "forwarder"] {
        if let Some(val) = attributes.get(key).and_then(Value::as_str) {
            structural_attributes.insert(key.to_string(), val.to_ascii_lowercase());
        }
    }
    NormalizedFeature {
        kind,
        raw_value: raw_value.to_string(),
        exact_key: trimmed.to_string(),
        normalized_value,
        normalization_rule: "symbol_unversioned_lowercase".to_string(),
        structural_attributes,
    }
}

fn normalize_format_metadata(
    raw_value: &str,
    attributes: &BTreeMap<String, Value>,
) -> NormalizedFeature {
    let raw_fmt = raw_value.trim();
    let fmt_norm = raw_fmt.to_ascii_lowercase();
    let arch_raw = attributes
        .get("architecture")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let arch_norm = arch_raw.to_ascii_lowercase();
    let bits = attributes
        .get("bits")
        .and_then(Value::as_u64)
        .map_or_else(|| "unknown".to_string(), |b| b.to_string());
    let endian_raw = attributes
        .get("endianness")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let endian_norm = endian_raw.to_ascii_lowercase();

    let exact_key = format!("format={raw_fmt};arch={arch_raw};bits={bits};endian={endian_raw}");
    let normalized_value =
        format!("format={fmt_norm};arch={arch_norm};bits={bits};endian={endian_norm}");

    let mut structural_attributes = BTreeMap::new();
    structural_attributes.insert("format".to_string(), fmt_norm);
    structural_attributes.insert("architecture".to_string(), arch_norm);
    structural_attributes.insert("bits".to_string(), bits);
    structural_attributes.insert("endianness".to_string(), endian_norm);

    NormalizedFeature {
        kind: FeatureKind::FormatMetadata,
        raw_value: raw_value.to_string(),
        exact_key,
        normalized_value,
        normalization_rule: "format_metadata_canonical".to_string(),
        structural_attributes,
    }
}

fn normalize_section(raw_value: &str, attributes: &BTreeMap<String, Value>) -> NormalizedFeature {
    let trimmed = raw_value.trim();
    let mut structural_attributes = BTreeMap::new();
    if let Some(flags) = sorted_string_array(attributes.get("flags"))
        && !flags.is_empty()
    {
        structural_attributes.insert("flags".to_string(), flags.join(","));
    }
    if let Some(section_type) = attributes.get("section_type").and_then(Value::as_str) {
        structural_attributes.insert(
            "section_type".to_string(),
            section_type.to_ascii_lowercase(),
        );
    }
    NormalizedFeature {
        kind: FeatureKind::Section,
        raw_value: raw_value.to_string(),
        exact_key: trimmed.to_string(),
        normalized_value: trimmed.to_ascii_lowercase(),
        normalization_rule: "section_name_lowercase".to_string(),
        structural_attributes,
    }
}

fn normalize_segment(raw_value: &str, attributes: &BTreeMap<String, Value>) -> NormalizedFeature {
    let trimmed = raw_value.trim();
    let flags = sorted_string_array(attributes.get("flags")).unwrap_or_default();
    let mut structural_attributes = BTreeMap::new();
    let (exact_key, normalized_value) = if flags.is_empty() {
        (trimmed.to_string(), trimmed.to_ascii_lowercase())
    } else {
        let joined = flags.join(",");
        structural_attributes.insert("flags".to_string(), joined.clone());
        (
            format!("{trimmed}[{joined}]"),
            format!("{}[{joined}]", trimmed.to_ascii_lowercase()),
        )
    };
    NormalizedFeature {
        kind: FeatureKind::Segment,
        raw_value: raw_value.to_string(),
        exact_key,
        normalized_value,
        normalization_rule: "segment_type_with_flags".to_string(),
        structural_attributes,
    }
}

fn normalize_entry_point(
    raw_value: &str,
    attributes: &BTreeMap<String, Value>,
    locations: &[SourceLocation],
) -> NormalizedFeature {
    let trimmed = raw_value.trim();
    let mut structural_attributes = BTreeMap::new();
    if let Some(section) = locations
        .first()
        .and_then(|loc| loc.section.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        structural_attributes.insert("section".to_string(), section.to_ascii_lowercase());
    }
    if let Some(is_64) = attributes.get("is_64_bit").and_then(Value::as_bool) {
        structural_attributes.insert("is_64_bit".to_string(), is_64.to_string());
    }
    if let Some(object_type) = attributes.get("object_type").and_then(Value::as_str) {
        structural_attributes.insert("object_type".to_string(), object_type.to_ascii_lowercase());
    }
    NormalizedFeature {
        kind: FeatureKind::EntryPoint,
        raw_value: raw_value.to_string(),
        exact_key: trimmed.to_string(),
        normalized_value: trimmed.to_ascii_lowercase(),
        normalization_rule: "entry_point_lowercase".to_string(),
        structural_attributes,
    }
}

fn normalize_label(kind: FeatureKind, raw_value: &str) -> NormalizedFeature {
    let collapsed = collapse_whitespace(raw_value);
    let normalized_value = if collapsed.is_empty() {
        raw_value.to_ascii_lowercase()
    } else {
        collapsed.to_ascii_lowercase()
    };
    NormalizedFeature {
        kind,
        raw_value: raw_value.to_string(),
        exact_key: raw_value.trim().to_string(),
        normalized_value,
        normalization_rule: "label_ws_collapsed_lowercase".to_string(),
        structural_attributes: BTreeMap::new(),
    }
}

fn normalize_pe_library_name(library: &str) -> String {
    let lower = library.trim().to_ascii_lowercase();
    if lower.ends_with(".dll") && lower.len() > 4 {
        lower[..lower.len() - 4].to_string()
    } else {
        lower
    }
}

fn normalize_pe_import_symbol(symbol: &str) -> String {
    let trimmed = symbol.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("ordinal ") {
        let ord = rest.trim();
        if !ord.is_empty() && ord.bytes().all(|b| b.is_ascii_digit()) {
            return format!("ordinal:{ord}");
        }
    }
    if let Some((base, suffix)) = lower.rsplit_once('@')
        && !base.is_empty()
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return base.to_string();
    }
    lower
}

fn strip_elf_symbol_version(symbol: &str) -> &str {
    if let Some((base, _)) = symbol.split_once("@@")
        && !base.is_empty()
    {
        return base;
    }
    if let Some((base, _)) = symbol.split_once('@')
        && !base.is_empty()
    {
        return base;
    }
    symbol
}

fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sorted_string_array(value: Option<&Value>) -> Option<Vec<String>> {
    let arr = value?.as_array()?;
    let mut out: Vec<String> = arr
        .iter()
        .filter_map(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_pe_and_elf_imports_while_preserving_raw() {
        let pe = normalize_import("KERNEL32.dll!Sleep", &BTreeMap::new());
        assert_eq!(pe.raw_value, "KERNEL32.dll!Sleep");
        assert_eq!(pe.exact_key, "KERNEL32.dll!Sleep");
        assert_eq!(pe.normalized_value, "kernel32!sleep");
        assert_eq!(pe.normalization_rule, "pe_import_canonical");

        let pe_variant = normalize_import("kernel32!Sleep@4", &BTreeMap::new());
        assert_eq!(pe_variant.normalized_value, "kernel32!sleep");

        let pe_ord = normalize_import("WS2_32.DLL!ORDINAL 115", &BTreeMap::new());
        assert_eq!(pe_ord.normalized_value, "ws2_32!ordinal:115");

        let elf_ver = normalize_import("puts@GLIBC_2.2.5", &BTreeMap::new());
        assert_eq!(elf_ver.raw_value, "puts@GLIBC_2.2.5");
        assert_eq!(elf_ver.normalized_value, "puts");
    }

    #[test]
    fn normalizes_strings_and_symbols_preserving_raw() {
        let s = normalize_string("  Hello   GEM \t World  ", &BTreeMap::new());
        assert_eq!(s.raw_value, "  Hello   GEM \t World  ");
        assert_eq!(s.exact_key, "  Hello   GEM \t World  ");
        assert_eq!(s.normalized_value, "hello gem world");

        let sym = normalize_symbol(
            FeatureKind::Symbol,
            "__libc_start_main@GLIBC_2.34",
            &BTreeMap::new(),
        );
        assert_eq!(sym.raw_value, "__libc_start_main@GLIBC_2.34");
        assert_eq!(sym.normalized_value, "__libc_start_main");
    }

    #[test]
    fn normalizes_structural_metadata() {
        let mut attrs = BTreeMap::new();
        attrs.insert("architecture".to_string(), json!("x86_64"));
        attrs.insert("bits".to_string(), json!(64));
        attrs.insert("endianness".to_string(), json!("little"));
        attrs.insert("size_bytes".to_string(), json!(2070));
        let feat = normalize_parts(FeatureKind::FormatMetadata, "pe", None, &attrs, &[]);
        assert_eq!(
            feat.normalized_value,
            "format=pe;arch=x86_64;bits=64;endian=little"
        );
        assert_eq!(
            feat.structural_attributes
                .get("architecture")
                .map(String::as_str),
            Some("x86_64")
        );
    }
}
