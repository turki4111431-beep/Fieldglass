use crate::model::Analysis;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    pub rules: Vec<Rule>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub file: String,
    pub pointer: String,
    pub equals: Value,
    pub title: String,
    pub fix: String,
    pub severity: String,
}
impl Pack {
    pub fn read(path: &std::path::Path) -> Result<Self> {
        Self::parse(&crate::scope::control_file(path, 131072)?)
    }
    pub fn parse(data: &[u8]) -> Result<Self> {
        ensure!(data.len() <= 131072, "rule pack exceeds 128 KiB");
        let p: Self = serde_json::from_slice(data).map_err(|e| {
            anyhow::anyhow!(
                "Invalid rule pack at line {}, column {}",
                e.line(),
                e.column()
            )
        })?;
        ensure!(p.rules.len() <= 128, "too many rules");
        let mut ids = std::collections::HashSet::new();
        for r in &p.rules {
            ensure!(
                r.id.starts_with("EXT-")
                    && r.id.len() < 64
                    && r.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && ids.insert(&r.id),
                "invalid or duplicate rule ID"
            );
            ensure!(
                r.file.ends_with(".json")
                    && !r.file.contains(['\\', '/'])
                    && r.pointer.starts_with('/')
                    && r.pointer.len() < 256,
                "invalid selector"
            );
            ensure!(
                matches!(r.severity.as_str(), "High" | "Medium" | "Low")
                    && !r.title.is_empty()
                    && !r.fix.is_empty()
                    && r.title.len() < 161
                    && r.fix.len() < 1000,
                "invalid rule metadata"
            );
            ensure!(
                r.equals.is_boolean() || r.equals.is_number() || r.equals.is_string(),
                "expected scalar comparison"
            );
        }
        Ok(p)
    }
    pub fn evaluate(&self, name: &str, v: &Value, a: &mut Analysis) {
        for r in &self.rules {
            if r.file == name {
                a.executed(&[&r.id]);
            }
            if r.file == name && v.pointer(&r.pointer) == Some(&r.equals) {
                a.issue(
                    &r.id,
                    &r.severity,
                    &crate::privacy::label(&r.title),
                    format!(
                        "Configured predicate matched {}.",
                        crate::privacy::label(&r.pointer)
                    ),
                    &crate::privacy::label(&r.fix),
                    0,
                );
            }
        }
    }
}
