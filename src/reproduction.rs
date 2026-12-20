//! Validate the consistency of a redacted offline operator transcript.
//! References are labels. No referenced paths, URLs or instructions are opened.
use crate::model::hash;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Impact {
    Confidentiality,
    Integrity,
    Availability,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    reference: String,
    outcome: String,
    excerpt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Transcript {
    project: i64,
    run: i64,
    artifact_sha256: String,
    impact_area: Impact,
    preconditions: String,
    steps: Vec<String>,
    control: Trial,
    initial: Trial,
    repeat: Trial,
}

/// Only the scope, impact category and commitments to the redacted transcripts
/// survive import. The Review separately commits to the original decision bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reproduction {
    pub project: i64,
    pub run: i64,
    pub artifact_sha256: String,
    pub(crate) impact_area: Impact,
    pub control_sha256: String,
    pub initial_sha256: String,
    pub repeat_sha256: String,
}

pub(crate) fn normalized(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Evidence must have visible text. Reject directional controls, hidden
/// formatting and control characters before comparing any supplied records.
pub(crate) fn visible(value: &str) -> bool {
    use std::sync::LazyLock;
    static HIDDEN: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"[\p{Cf}\p{Default_Ignorable_Code_Point}]")
            .expect("Unicode character classes")
    });
    static PRINTED: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"[\pL\pN\pP\pS]").expect("Unicode character classes"));
    !value
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        && !HIDDEN.is_match(value)
        && PRINTED.is_match(value)
}

impl Transcript {
    pub(crate) fn check(
        &self,
        reference: &str,
        expected: &str,
        observed: &str,
    ) -> Result<Reproduction> {
        ensure!(
            visible(&self.preconditions)
                && (1..=32).contains(&self.steps.len())
                && self.steps.iter().all(|s| visible(s)),
            "Provide preconditions and 1–32 nonempty reproduction steps"
        );
        let mut references = BTreeSet::new();
        let mut excerpts = BTreeSet::new();
        for trial in [&self.control, &self.initial, &self.repeat] {
            ensure!(
                visible(&trial.reference)
                    && visible(&trial.outcome)
                    && references.insert(normalized(&trial.reference).to_lowercase())
                    && visible(&trial.excerpt)
                    && excerpts.insert(normalized(&trial.excerpt)),
                "Provide three distinct record references and independent redacted excerpts"
            );
        }
        ensure!(
            normalized(reference) == normalized(&self.initial.reference)
                && normalized(expected) == normalized(&self.control.outcome)
                && normalized(observed) == normalized(&self.initial.outcome)
                && normalized(observed) == normalized(&self.repeat.outcome),
            "The control must match the expectation and both observations must match the reported outcome"
        );
        Ok(Reproduction {
            project: self.project,
            run: self.run,
            artifact_sha256: self.artifact_sha256.to_ascii_lowercase(),
            impact_area: self.impact_area,
            control_sha256: hash(self.control.excerpt.as_bytes()),
            initial_sha256: hash(self.initial.excerpt.as_bytes()),
            repeat_sha256: hash(self.repeat.excerpt.as_bytes()),
        })
    }
}
