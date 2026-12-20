use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    #[default]
    Standard,
    MaximumQuality,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanOptions {
    pub profile: Profile,
    pub body_mib: u64,
    pub workspace_mib: u64,
    pub observations: usize,
    /// Optional exact HTTP origins inside the authorized offline capture.
    pub origins: Vec<String>,
}
impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            profile: Profile::Standard,
            body_mib: 4,
            workspace_mib: 1024,
            observations: 250_000,
            origins: Vec::new(),
        }
    }
}
impl ScanOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=128).contains(&self.body_mib),
            "Body budget must be 1–128 MiB"
        );
        ensure!(
            (1..=65536).contains(&self.workspace_mib),
            "Workspace budget must be 1–65536 MiB"
        );
        ensure!(
            (32..=1_000_000).contains(&self.observations),
            "Observation budget must be 32–1000000"
        );
        for origin in &self.origins {
            let u = url::Url::parse(origin)?;
            ensure!(
                matches!(u.scheme(), "http" | "https")
                    && u.origin().ascii_serialization() == *origin,
                "Capture scope must contain canonical HTTP origins without paths or credentials"
            );
        }
        Ok(())
    }
    pub fn label(&self) -> &'static str {
        match self.profile {
            Profile::Standard => "Standard",
            Profile::MaximumQuality => "Maximum Quality",
        }
    }
    pub fn includes(&self, address: &str) -> bool {
        self.origins.is_empty()
            || url::Url::parse(address)
                .is_ok_and(|u| self.origins.contains(&u.origin().ascii_serialization()))
    }
}
pub fn checkpoint(stop: &AtomicBool) -> Result<()> {
    ensure!(
        !stop.load(Ordering::Relaxed),
        "Analysis cancelled before saving a run"
    );
    Ok(())
}
