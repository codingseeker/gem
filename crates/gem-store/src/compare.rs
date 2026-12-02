use std::collections::{BTreeMap, BTreeSet};

use gem_core::{
    AnalysisEntity, ComparableObservation, ComparisonOptions, ComparisonReport, FeatureKind,
    FileFormat, FunctionComparisonOptions, FunctionComparisonReport, GemError, MatchPrecision,
    RuntimeCorrelationReport, SampleEntity, SampleEvidenceInput, SupportingEvidenceLink,
    compare_functions as core_compare_functions, compare_samples as core_compare_samples,
    correlate_runtime_evidence as core_correlate_runtime, normalize_observation,
    normalize_query_value,
};

use crate::error::StoreError;
use crate::model::{
    FeatureMatchMode, FeatureSampleMatch, FeatureSearchQuery, FeatureSearchReport,
    ObservationFilter, ObservationSearchHit, ObservationSearchQuery, SampleRecord,
    SharedSamplePeer, SharedWithSampleReport, ValueMatchMode,
};
use crate::registry::Registry;

impl Registry {
    pub fn correlate_runtime_analyses(
        &self,
        sample_sha256: &str,
        static_analysis_id: &str,
        runtime_analysis_id: &str,
    ) -> Result<RuntimeCorrelationReport, StoreError> {
        let sample = self.require_sample(sample_sha256)?;
        let input = self.build_sample_evidence_input(&sample)?;
        let has_static = input
            .analyses
            .iter()
            .any(|item| item.analysis_id == static_analysis_id);
        let runtime_analysis = input
            .analyses
            .iter()
            .find(|item| item.analysis_id == runtime_analysis_id);
        if !has_static || runtime_analysis.is_none() {
            return Err(StoreError::Inspection(GemError::InvalidComparison(
                "both selected analyses must belong to the registered sample".to_string(),
            )));
        }
        if runtime_analysis.is_some_and(|analysis| analysis.source.name != "gdb") {
            return Err(StoreError::Inspection(GemError::InvalidComparison(
                "runtime correlation requires a GDB analysis as the runtime evidence source"
                    .to_string(),
            )));
        }
        Ok(core_correlate_runtime(
            sample_sha256,
            static_analysis_id,
            runtime_analysis_id,
            &input.observations,
            &input.observations,
        )?)
    }

    pub fn compare_function_samples(
        &self,
        sample_sha256s: &[&str],
        options: &FunctionComparisonOptions,
    ) -> Result<FunctionComparisonReport, StoreError> {
        let mut inputs = Vec::with_capacity(sample_sha256s.len());
        let mut cached: BTreeMap<String, SampleEvidenceInput> = BTreeMap::new();
        for &sha in sample_sha256s {
            if let Some(existing) = cached.get(sha) {
                inputs.push(existing.clone());
                continue;
            }
            let sample = self.require_sample(sha)?;
            let input = self.build_sample_evidence_input(&sample)?;
            cached.insert(sha.to_string(), input.clone());
            inputs.push(input);
        }
        Ok(core_compare_functions(&inputs, options)?)
    }

    pub fn compare_samples(
        &self,
        sample_sha256s: &[&str],
        options: &ComparisonOptions,
    ) -> Result<ComparisonReport, StoreError> {
        let mut inputs = Vec::with_capacity(sample_sha256s.len());
        let mut cached: BTreeMap<String, SampleEvidenceInput> = BTreeMap::new();

        for &sha in sample_sha256s {
            if let Some(existing) = cached.get(sha) {
                inputs.push(existing.clone());
                continue;
            }
            let sample_record = self.require_sample(sha)?;
            let input = self.build_sample_evidence_input(&sample_record)?;
            cached.insert(sha.to_string(), input.clone());
            inputs.push(input);
        }

        Ok(core_compare_samples(&inputs, options)?)
    }

    pub fn compare_all_samples(
        &self,
        options: &ComparisonOptions,
    ) -> Result<ComparisonReport, StoreError> {
        let samples = self.list()?;
        let mut inputs = Vec::with_capacity(samples.len());
        for sample_record in &samples {
            inputs.push(self.build_sample_evidence_input(sample_record)?);
        }
        Ok(core_compare_samples(&inputs, options)?)
    }

    pub fn search_observations(
        &self,
        query: &ObservationSearchQuery,
    ) -> Result<Vec<ObservationSearchHit>, StoreError> {
        if let Some(sha) = query.sample_sha256.as_deref() {
            self.require_sample(sha)?;
        }
        if let Some(id) = query.analysis_id.as_deref() {
            self.require_analysis(id)?;
        }
        if let Some(limit) = query.limit
            && limit == 0
        {
            return Err(StoreError::Inspection(GemError::InvalidComparison(
                "limit must be at least 1".to_string(),
            )));
        }

        let filter = ObservationFilter {
            observation_type: query.observation_type,
            verification_status: query.verification_status,
            confidence: query.confidence,
        };
        let mut observations = self.query_observations(
            query.sample_sha256.as_deref(),
            query.analysis_id.as_deref(),
            &filter,
        )?;

        observations.sort_by(|a, b| {
            a.sample_sha256
                .cmp(&b.sample_sha256)
                .then_with(|| a.analysis_id.cmp(&b.analysis_id))
                .then_with(|| {
                    a.observation
                        .observation_id
                        .cmp(&b.observation.observation_id)
                })
        });

        let query_norm = query.value_query.as_deref().map(|val| {
            let trimmed = val.trim();
            let normalized = query
                .observation_type
                .and_then(FeatureKind::from_observation_type)
                .map_or_else(
                    || trimmed.to_ascii_lowercase(),
                    |kind| normalize_query_value(kind, trimmed).normalized_value,
                );
            (trimmed.to_string(), normalized)
        });

        let mut hits = Vec::new();
        for stored in observations {
            let normalized = normalize_observation(&stored.observation);
            let match_precision = if let Some((ref exact_q, ref norm_q)) = query_norm {
                let raw_val = stored.observation.value.as_str();
                let obs_norm = normalized
                    .as_ref()
                    .map(|n| n.normalized_value.as_str())
                    .or(stored.observation.normalized_value.as_deref());
                let is_exact = raw_val == exact_q
                    || stored.observation.raw_value.as_deref() == Some(exact_q.as_str());
                let is_norm = obs_norm == Some(norm_q.as_str());
                let is_contains = raw_val
                    .to_ascii_lowercase()
                    .contains(&exact_q.to_ascii_lowercase())
                    || obs_norm.is_some_and(|n| n.contains(norm_q.as_str()));

                match query.match_mode {
                    ValueMatchMode::Exact => {
                        if !is_exact {
                            continue;
                        }
                        Some(MatchPrecision::Exact)
                    }
                    ValueMatchMode::Normalized => {
                        if !is_exact && !is_norm {
                            continue;
                        }
                        if is_exact {
                            Some(MatchPrecision::Exact)
                        } else {
                            Some(MatchPrecision::Normalized)
                        }
                    }
                    ValueMatchMode::Contains => {
                        if !is_contains {
                            continue;
                        }
                        if is_exact {
                            Some(MatchPrecision::Exact)
                        } else if is_norm {
                            Some(MatchPrecision::Normalized)
                        } else {
                            Some(MatchPrecision::Approximate)
                        }
                    }
                }
            } else {
                None
            };

            hits.push(ObservationSearchHit {
                stored,
                normalized,
                match_precision,
            });

            if let Some(limit) = query.limit
                && hits.len() >= limit
            {
                break;
            }
        }

        Ok(hits)
    }

    pub fn find_samples_by_feature(
        &self,
        query: &FeatureSearchQuery,
    ) -> Result<FeatureSearchReport, StoreError> {
        if query.value.trim().is_empty() {
            return Err(StoreError::Inspection(GemError::InvalidComparison(
                "feature search value must not be empty".to_string(),
            )));
        }
        let norm_query = normalize_query_value(query.feature_kind, &query.value);
        let filter = ObservationFilter {
            observation_type: Some(query.feature_kind.to_observation_type()),
            ..ObservationFilter::default()
        };
        let observations = self.query_observations(None, None, &filter)?;

        let mut by_sample: BTreeMap<String, (bool, BTreeSet<String>, Vec<SupportingEvidenceLink>)> =
            BTreeMap::new();

        for stored in observations {
            let Some(norm_obs) = normalize_observation(&stored.observation) else {
                continue;
            };
            let is_exact = norm_obs.exact_key == norm_query.exact_key;
            let is_norm = norm_obs.normalized_value == norm_query.normalized_value;

            let matched = match query.match_mode {
                FeatureMatchMode::Exact => is_exact,
                FeatureMatchMode::Normalized => is_norm && !is_exact,
                FeatureMatchMode::Both => is_exact || is_norm,
            };
            if !matched {
                continue;
            }

            let entry = by_sample.entry(stored.sample_sha256.clone()).or_default();
            if is_exact {
                entry.0 = true;
            }
            entry.1.insert(norm_obs.raw_value.clone());
            entry.2.push(SupportingEvidenceLink {
                sample_sha256: stored.sample_sha256,
                analysis_id: stored.analysis_id,
                observation_id: stored.observation.observation_id,
                observation_type: stored.observation.observation_type,
                raw_value: norm_obs.raw_value,
                normalized_value: norm_obs.normalized_value,
                confidence: stored.observation.confidence,
                verification_status: stored.observation.verification_status,
                source_kind: stored.source.kind,
                source_name: stored.source.name,
                locations: stored.observation.locations,
            });
        }

        let samples_map: BTreeMap<String, SampleRecord> = self
            .list()?
            .into_iter()
            .map(|s| (s.sha256.clone(), s))
            .collect();

        let mut matching_samples = Vec::new();
        for (sha, (has_exact, raw_set, mut supporting_observations)) in by_sample {
            let sample = match samples_map.get(&sha) {
                Some(record) => record.clone(),
                None => self.require_sample(&sha)?,
            };
            supporting_observations.sort_by(|a, b| {
                a.analysis_id
                    .cmp(&b.analysis_id)
                    .then_with(|| a.observation_id.cmp(&b.observation_id))
            });
            matching_samples.push(FeatureSampleMatch {
                sample,
                match_precision: if has_exact {
                    MatchPrecision::Exact
                } else {
                    MatchPrecision::Normalized
                },
                raw_values: raw_set.into_iter().collect(),
                supporting_observations,
            });
        }

        Ok(FeatureSearchReport {
            feature_kind: query.feature_kind,
            raw_query: norm_query.raw_value,
            normalized_query: norm_query.normalized_value,
            normalization_rule: norm_query.normalization_rule,
            match_mode: query.match_mode,
            matching_samples,
            non_conclusions: vec![
                "Sharing a single feature across samples is an investigative lead only and does not prove common authorship, shared source code, or family membership.".to_string(),
            ],
        })
    }

    pub fn find_samples_sharing_with(
        &self,
        sample_sha256: &str,
        options: &ComparisonOptions,
    ) -> Result<SharedWithSampleReport, StoreError> {
        options.validate()?;
        let target_sample = self.require_sample(sample_sha256)?;
        let target_input = self.build_sample_evidence_input(&target_sample)?;
        let all_samples = self.list()?;
        let other_samples: Vec<SampleRecord> = all_samples
            .into_iter()
            .filter(|s| s.sha256 != target_sample.sha256)
            .collect();

        let mut peers = Vec::new();
        let mut target_missing_evidence = Vec::new();
        let mut target_missing_captured = false;

        for peer_sample in &other_samples {
            let peer_input = self.build_sample_evidence_input(peer_sample)?;
            let pair_report = core_compare_samples(&[target_input.clone(), peer_input], options)?;

            if !target_missing_captured {
                target_missing_evidence = pair_report
                    .missing_evidence
                    .iter()
                    .filter(|item| item.sample_sha256.as_deref() == Some(&target_sample.sha256))
                    .cloned()
                    .collect();
                target_missing_captured = true;
            }

            if pair_report.shared_features.is_empty() {
                continue;
            }

            let peer_missing: Vec<_> = pair_report
                .missing_evidence
                .into_iter()
                .filter(|item| item.sample_sha256.as_deref() == Some(&peer_sample.sha256))
                .collect();

            peers.push(SharedSamplePeer {
                sample: peer_sample.clone(),
                shared_feature_count: pair_report.shared_features.len(),
                exact_match_count: pair_report.summary.exact_match_count,
                normalized_match_count: pair_report.summary.normalized_match_count,
                shared_features: pair_report.shared_features,
                missing_evidence: peer_missing,
            });
        }

        if !target_missing_captured {
            let dummy_options = options.clone();
            let self_report =
                core_compare_samples(&[target_input.clone(), target_input], &dummy_options)?;
            target_missing_evidence = self_report.missing_evidence;
        }

        peers.sort_by(|a, b| {
            b.shared_feature_count
                .cmp(&a.shared_feature_count)
                .then_with(|| a.sample.sha256.cmp(&b.sample.sha256))
        });

        Ok(SharedWithSampleReport {
            target_sample,
            compared_sample_count: other_samples.len(),
            peers,
            target_missing_evidence,
            non_conclusions: vec![
                "Shared features identify candidate investigative leads only; inspect supporting observations, missing evidence, and raw locations before drawing conclusions.".to_string(),
            ],
        })
    }

    fn build_sample_evidence_input(
        &self,
        sample_record: &SampleRecord,
    ) -> Result<SampleEvidenceInput, StoreError> {
        let stored_analyses = self.list_analyses(Some(&sample_record.sha256))?;
        let analyses: Vec<AnalysisEntity> = stored_analyses
            .into_iter()
            .map(|a| AnalysisEntity {
                analysis_id: a.analysis_id,
                sample_sha256: a.sample_sha256,
                source: a.source,
                created_at_unix: a.created_at_unix,
                notes: a.notes,
            })
            .collect();

        let stored_observations =
            self.observations_by_sample(&sample_record.sha256, &ObservationFilter::default())?;
        let observations: Vec<ComparableObservation> = stored_observations
            .into_iter()
            .map(|obs| ComparableObservation {
                analysis_id: obs.analysis_id,
                source: obs.source,
                observation: obs.observation,
            })
            .collect();

        let format = match sample_record.format.as_str() {
            "pe" => Some(FileFormat::Pe),
            "elf" => Some(FileFormat::Elf),
            _ => Some(FileFormat::Unknown),
        };

        Ok(SampleEvidenceInput {
            sample: SampleEntity {
                sha256: sample_record.sha256.clone(),
                size_bytes: Some(sample_record.size_bytes),
                format,
                architecture: sample_record.architecture.clone(),
            },
            input_labels: sample_record.original_path.clone().into_iter().collect(),
            analyses,
            observations,
        })
    }
}
