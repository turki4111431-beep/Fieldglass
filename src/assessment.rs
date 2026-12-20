//! Presentation and review policy for existing observations. This module does
//! not parse target artifacts, execute tools or make network requests.
use crate::{
    analyzers::{ToolEvidence, ToolSource},
    evidence::{self, Verification},
    model::{Asset, Issue, Snapshot},
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Verified,
    Strong,
    Potential,
    Configuration,
    Information,
}

impl Class {
    pub const ALL: [Self; 5] = [
        Self::Verified,
        Self::Strong,
        Self::Potential,
        Self::Configuration,
        Self::Information,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "Verified vulnerability",
            Self::Strong => "Strong evidence requiring confirmation",
            Self::Potential => "Potential vulnerability",
            Self::Configuration => "Security misconfiguration",
            Self::Information => "Informational observation",
        }
    }
    pub fn short(self) -> &'static str {
        match self {
            Self::Verified => "Operator verified",
            Self::Strong => "Needs confirmation",
            Self::Potential => "Potential",
            Self::Configuration => "Configuration",
            Self::Information => "Informational",
        }
    }
    pub fn in_focus(self) -> bool {
        matches!(self, Self::Verified | Self::Strong | Self::Potential)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Assessment {
    pub state: Verification,
    /// Closed dispositions stay in the audit trail outside all five classes.
    pub class: Option<Class>,
    pub reason: &'static str,
}
impl Assessment {
    pub fn label(self) -> &'static str {
        self.class.map_or_else(|| self.state.label(), Class::label)
    }
    pub fn short(self) -> &'static str {
        self.class.map_or_else(|| self.state.label(), Class::short)
    }
    pub fn in_focus(self) -> bool {
        self.class.is_some_and(Class::in_focus)
    }
    pub fn checklist(self, rule: &str) -> Vec<&'static str> {
        if self.class.is_none() || self.class == Some(Class::Verified) {
            return Vec::new();
        }
        let context = match rule {
            "ACL-001" | "API-001" | "CFG-001" | "CACHE-001" | "CORS-002" => {
                "Check the owner's policy and approved records for the role, authentication state, intended audience and sensitivity of the returned data. Public content and status codes alone establish no disclosure."
            }
            "DOM-001" | "DOM-002" => {
                "Ask the maintainer to document reachability and any encoding or sanitization in the deployed build. A modeled path alone leaves runtime behavior unknown."
            }
            "AUTH-001" | "SESSION-001" | "HDR-004" | "HDR-005" | "HDR-006" => {
                "Confirm the recorded component's purpose, deployed settings and compensating controls with the identity owner. Omit tokens and cookie values."
            }
            "FORM-001" | "MIX-001" => {
                "Review existing browser records for the effective transport and any enforced upgrades or blocking. Keep submitted values out of the record."
            }
            r if r == "SEC-001" || r.starts_with("GITLEAKS-") => {
                "Ask the owner to classify the reference as a public identifier, example, inactive value or confidential material using their inventory. Do not copy or use the value."
            }
            r if r.starts_with("GHSA-") => {
                "Confirm the shipped version, local fixes and component usage against the owner's build records and the cited advisory."
            }
            r if r.starts_with("ZAP-") => {
                "Check the recorded entry references and any ambiguity with the owner. Agreement between passive tools cannot establish impact."
            }
            _ => {
                "Check the applicable policy and whether the supplied artifact is complete, representative and in use."
            }
        };
        vec![
            "Identify the approved run, supporting artifact digest and applicable policy. Record any missing evidence.",
            context,
            "Compare a documented control with two independent observations under the same preconditions. Retain redacted transcripts and describe the actual impact.",
            "If evidence is incomplete, keep the item unverified. Record intentional behavior or duplicates separately.",
        ]
    }
}

pub struct Row<'a> {
    pub(crate) group: crate::model::Group<'a>,
    /// Position in Snapshot::findings, used by the desktop detail and advice actions.
    pub index: usize,
    pub asset: &'a Asset,
    pub issue: &'a Issue,
    pub assessment: Assessment,
}

impl Snapshot {
    pub fn assess(&self, a: &Asset, i: &Issue) -> Assessment {
        use Class::*;
        let review = (!self.reviews.is_empty())
            .then(|| self.reviews.get(&evidence::id(a, i)))
            .flatten();
        let state = review
            .map(|r| r.effective_state())
            .unwrap_or_else(|| evidence::guide(&i.rule).state);
        let (class, reason) = match state {
            Verification::Verified => (
                Some(Verified),
                "An operator supplied a matching control and two consistent records of impact. Fieldglass checked the record structure and binding. It did not replay the behavior.",
            ),
            Verification::Strong => (
                Some(Strong),
                "An operator recorded a discrepancy and impact. Confirmation still requires a control and a consistent repeat.",
            ),
            Verification::Duplicate => (
                None,
                "The operator linked this record to a primary finding.",
            ),
            Verification::FalsePositive => (
                None,
                "The operator dismissed this observation with a separate evidence record.",
            ),
            Verification::Informational if review.is_some() => (
                Some(Information),
                "The operator marked this observation as informational.",
            ),
            Verification::Suspected if review.is_some() => (
                Some(Potential),
                "The operator flagged this observation for review. Impact is unconfirmed.",
            ),
            _ => match i.rule.as_str() {
                "HDR-003" | "HDR-004" | "HDR-005" | "HDR-006" | "HDR-007" | "CSP-001"
                | "CORS-001" | "CFG-001" | "MIX-001" => (
                    Some(Configuration),
                    "The artifact records a configuration concern. Policy exceptions, usage and impact remain unresolved.",
                ),
                "DOM-001" | "DOM-002" | "AUTH-001" | "FORM-001" | "SEC-001" | "ACL-001" => (
                    Some(Potential),
                    "The recorded indicator needs context and independent evidence of impact.",
                ),
                r if r.starts_with("GITLEAKS-") || r.starts_with("GHSA-") => (
                    Some(Potential),
                    "A pattern or version match alone cannot establish active exposure or deployment impact.",
                ),
                "CACHE-001" | "CORS-002" | "SESSION-001" => (
                    Some(Information),
                    "The intended audience, sensitivity or authentication role is unknown. Review the owner's policy before treating this observation as a defect.",
                ),
                "API-001" => (
                    Some(Information),
                    "The declaration may be intentional. No runtime access decision is established.",
                ),
                _ => (
                    Some(Information),
                    "A passive observation alone does not establish a policy violation or impact.",
                ),
            },
        };
        Assessment {
            state,
            class,
            reason,
        }
    }

    pub fn review_rows(&self) -> Vec<Row<'_>> {
        let mut rows = self
            .groups()
            .into_iter()
            .enumerate()
            .map(|(index, group)| Row {
                index,
                asset: group.asset,
                issue: group.issue,
                assessment: self.assess(group.asset, group.issue),
                group,
            })
            .collect::<Vec<_>>();
        rows.sort_by_key(|r| {
            (
                r.assessment.class.is_none(),
                r.assessment.class,
                &r.asset.path,
                r.issue.line,
                &r.issue.rule,
            )
        });
        rows
    }
}

pub(crate) fn sources(i: &Issue, tools: &BTreeSet<&ToolEvidence>) -> BTreeSet<&'static str> {
    let mut names = BTreeSet::new();
    names.insert(match i.rule.as_str() {
        r if r.starts_with("ZAP-") => "OWASP ZAP",
        r if r.starts_with("GITLEAKS-") => "Gitleaks",
        r if r.starts_with("GHSA-") => "Bundled dependency advisory",
        r if r.starts_with("EXT-") => "Extension policy",
        _ => "Fieldglass",
    });
    names.extend(tools.iter().map(|p| match p.tool {
        ToolSource::Zap => "OWASP ZAP",
        ToolSource::Gitleaks => "Gitleaks",
    }));
    names
}
