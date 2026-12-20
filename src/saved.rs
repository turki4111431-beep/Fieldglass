//! Protection and contextual checks for persisted runs. All readers share this codec.
use crate::{
    evidence::{self, Review},
    model::Snapshot,
    vault::{open, transform},
};
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

// Both representations are protected by DPAPI, including the format marker
// and the expansion length. Uncompressed version-one payloads start with '['.
const ZSTD_TAG: &[u8; 8] = b"FGZSTD01";
const PACK_RANGE: std::ops::RangeInclusive<usize> = (64 * 1024)..=(64 * 1024 * 1024);

fn pack(raw: Vec<u8>) -> Result<Vec<u8>> {
    if !PACK_RANGE.contains(&raw.len()) {
        return Ok(raw);
    }
    let mut prefix = ZSTD_TAG.to_vec();
    prefix.extend_from_slice(&u32::try_from(raw.len())?.to_le_bytes());
    let mut writer = zstd::stream::write::Encoder::new(prefix, 1)?;
    writer.write_all(&raw)?;
    let compressed = writer.finish()?;
    Ok(if compressed.len() < raw.len() {
        compressed
    } else {
        raw
    })
}

fn unpack(data: Vec<u8>) -> Result<Vec<u8>> {
    let Some(payload) = data.strip_prefix(ZSTD_TAG) else {
        return Ok(data);
    };
    let Some((size, frame)) = payload.split_first_chunk::<4>() else {
        bail!("Truncated saved run");
    };
    let len = u32::from_le_bytes(*size) as usize;
    ensure!(
        PACK_RANGE.contains(&len) && data.len() < len,
        "Invalid saved run length"
    );
    let raw = zstd::bulk::decompress(frame, len)?;
    ensure!(raw.len() == len, "Incomplete saved run");
    Ok(raw)
}

pub(crate) fn encode(project: i64, run: i64, snapshot: &Snapshot) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(&("fieldglass/run/1", project, run, snapshot))?;
    transform(&pack(raw)?, true)
}

pub(crate) fn decode(project: i64, run: i64, envelope: i64, bytes: Vec<u8>) -> Result<Snapshot> {
    let snapshot = match envelope {
        1 => {
            let raw = unpack(transform(&bytes, false)?)?;
            let (tag, owner, number, snapshot): (String, i64, i64, Snapshot) =
                serde_json::from_slice(&raw)?;
            ensure!(
                tag == "fieldglass/run/1" && owner == project && number == run,
                "Saved run does not match this project and run"
            );
            snapshot
        }
        0 => {
            let mut old: Snapshot = open(bytes)?;
            ensure!(old.audit_version <= 2, "Missing protected run binding");
            if !old.correlations.is_empty() {
                // Refresh the map from saved evidence because shared IDs
                // changed. Never consult current files for a historical run.
                old.correlate();
            }
            old.diagnostics.push("Legacy snapshot predates protected project and run IDs. Review the original scope before relying on this run.".into());
            old
        }
        _ => bail!("Unsupported saved run format"),
    };
    ensure!(
        snapshot.reviews.is_empty(),
        "Saved runs cannot contain embedded decisions"
    );
    Ok(snapshot)
}

/// Resolve old project-wide identifiers only when the evidence uniquely
/// establishes an origin. An ambiguous historical dismissal must not hide data.
pub(crate) fn attach(snapshot: &mut Snapshot, reviews: Vec<Review>, legacy: bool) -> Result<()> {
    if reviews.is_empty() {
        return Ok(());
    }
    let mut digests = BTreeMap::new();
    let mut old_ids = BTreeMap::<String, BTreeSet<String>>::new();
    for (a, i) in snapshot.occurrences() {
        let key = evidence::id(a, i);
        if legacy && i.shared() {
            old_ids
                .entry(evidence::legacy_id(a, i))
                .or_default()
                .insert(key.clone());
        }
        digests.insert(key, a.sha256.clone());
    }
    let resolve = |key: &str, digest: Option<&str>| -> Option<String> {
        if digests.contains_key(key) {
            return Some(key.to_owned());
        }
        let mut candidates = old_ids
            .get(key)?
            .iter()
            .filter(|id| digest.is_none_or(|d| digests[*id].as_deref() == Some(d)));
        let one = candidates.next()?;
        candidates.next().is_none().then(|| one.clone())
    };
    // Prefer a new explicit review over an older alias, regardless of SQLite order.
    let mut reviews = reviews;
    reviews.sort_by_key(|r| old_ids.contains_key(&r.finding));
    for mut decision in reviews {
        let digest = decision
            .reproduction
            .as_ref()
            .map(|r| r.artifact_sha256.as_str());
        let Some(key) = resolve(&decision.finding, digest) else {
            if legacy && digest.is_none() {
                snapshot.diagnostics.push("An earlier decision could not be assigned to one artifact and was left unapplied.".into());
                continue;
            }
            bail!("Review does not match the saved evidence")
        };
        if let Some(digest) = digest {
            ensure!(
                digests[&key].as_deref() == Some(digest),
                "Saved review has a different supporting artifact"
            );
        }
        if let Some(target) = &decision.duplicate_of {
            let Some(primary) = resolve(target, None) else {
                if legacy {
                    snapshot.diagnostics.push(
                        "An earlier duplicate link is ambiguous and was left unapplied.".into(),
                    );
                    continue;
                }
                bail!("Saved duplicate target does not exist")
            };
            decision.duplicate_of = Some(primary);
        }
        decision.finding = key.clone();
        snapshot.reviews.entry(key).or_insert(decision);
    }
    // Resolve links only after alias selection, independently of row order.
    // Historical clients allowed chains and cycles. Reopen every decision
    // that points to another duplicate instead of choosing a primary for it.
    let invalid: Vec<_> = snapshot
        .reviews
        .iter()
        .filter_map(|(key, review)| {
            use evidence::Verification::Duplicate;
            let invalid = match (&review.state, review.duplicate_of.as_ref()) {
                (Duplicate, Some(target)) => snapshot
                    .reviews
                    .get(target)
                    .is_some_and(|r| r.state == Duplicate),
                (Duplicate, None) | (_, Some(_)) => true,
                _ => false,
            };
            invalid.then(|| key.clone())
        })
        .collect();
    if !invalid.is_empty() {
        ensure!(legacy, "Saved duplicate relationships are inconsistent");
        snapshot.diagnostics.push(format!(
            "{} earlier duplicate decisions had inconsistent links and were left unapplied.",
            invalid.len()
        ));
        for key in invalid {
            snapshot.reviews.remove(&key);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Verification;
    use crate::model::{Analysis, Asset, hash};

    #[test]
    fn protected_snapshots_preserve_context_across_representations() -> Result<()> {
        for length in [14, 128 * 1024] {
            let snapshot = Snapshot {
                diagnostics: vec!["a".repeat(length)],
                audit_version: 3,
                ..Default::default()
            };
            let bytes = encode(3, 7, &snapshot)?;
            assert_eq!(
                transform(&bytes, false)?.starts_with(ZSTD_TAG),
                length > 1000
            );
            assert_eq!(
                decode(3, 7, 1, bytes.clone())?.diagnostics,
                snapshot.diagnostics
            );
            assert!(decode(4, 7, 1, bytes.clone()).is_err());
            assert!(decode(3, 8, 1, bytes.clone()).is_err());
            assert!(decode(3, 7, 0, bytes.clone()).is_err());
            assert!(decode(3, 7, 2, bytes).is_err());
            let prior = crate::vault::seal(&("fieldglass/run/1", 3, 7, &snapshot))?;
            assert_eq!(decode(3, 7, 1, prior)?.diagnostics, snapshot.diagnostics);
        }
        Ok(())
    }

    #[test]
    fn protected_runs_reject_invalid_frames_and_unbounded_lengths() -> Result<()> {
        assert!(unpack(ZSTD_TAG.to_vec()).is_err());
        let mut packed = pack(vec![42; 128 * 1024])?;
        assert!(packed.starts_with(ZSTD_TAG));
        for len in [0_u32, 65536, 131073, u32::MAX] {
            let mut wrong = packed.clone();
            wrong[8..12].copy_from_slice(&len.to_le_bytes());
            assert!(unpack(wrong).is_err(), "declared length {len}");
        }
        packed.pop();
        assert!(unpack(packed).is_err());
        Ok(())
    }

    fn example(path: &str, text: &str) -> Asset {
        let mut result = Analysis::default();
        result.issue("HDR-001", "Info", "Record", text, "Review", 0);
        Asset {
            path: path.to_owned(),
            sha256: Some(hash(path.as_bytes())),
            bytes: 0,
            kind: "HAR".into(),
            result,
        }
    }

    #[test]
    fn artifact_click_uses_its_own_digest_for_the_review_form() {
        let snap = Snapshot {
            assets: vec![
                example("a.har", "same"),
                example("b.har", "same"),
                example("c.har", "other"),
            ],
            ..Default::default()
        };
        assert_eq!(snap.findings().len(), 2);
        assert_eq!(snap.selection(0, None).unwrap().0.path, "a.har");
        let (a, i) = snap.selection(0, Some(1)).unwrap();
        let form = crate::report::review_template(1, 2, &snap, &evidence::id(a, i)).unwrap();
        let form: serde_json::Value = serde_json::from_str(&form).unwrap();
        assert_eq!(
            form["record"]["reproduction"]["artifact_sha256"],
            hash(b"b.har")
        );
        assert!(snap.selection(0, Some(2)).is_none());
        assert!(snap.selection(0, Some(3)).is_none());
    }

    fn duplicate(key: &str, primary: &str) -> Review {
        Review {
            finding: key.into(),
            state: Verification::Duplicate,
            duplicate_of: Some(primary.into()),
            evidence_sha256: None,
            reproduction: None,
            cvss: None,
        }
    }

    #[test]
    fn legacy_cycles_reopen_and_valid_links_resolve_independently_of_order() {
        let original = Snapshot {
            assets: vec![
                example("a", "one"),
                example("b", "two"),
                example("c", "three"),
            ],
            ..Default::default()
        };
        let keys: Vec<_> = original
            .occurrences()
            .map(|(a, i)| evidence::legacy_id(a, i))
            .collect();
        let forward = duplicate(&keys[0], &keys[1]);
        let backward = duplicate(&keys[1], &keys[0]);
        let mut cycle = original.clone();
        attach(&mut cycle, vec![forward.clone(), backward], true).unwrap();
        assert!(cycle.reviews.is_empty());
        assert!(cycle.diagnostics[0].contains("inconsistent links"));
        for reverse in [true, false] {
            let mut chain = original.clone();
            let mut links = vec![forward.clone(), duplicate(&keys[1], &keys[2])];
            if reverse {
                links.reverse();
            }
            attach(&mut chain, links, true).unwrap();
            let (a, i) = chain.selection(1, None).unwrap();
            assert_eq!(chain.reviews.len(), 1);
            assert_eq!(
                chain.reviews[&evidence::id(a, i)].state,
                Verification::Duplicate
            );
        }
        let mut current = original;
        let (a, i) = current.selection(0, None).unwrap();
        let key = evidence::id(a, i);
        assert!(attach(&mut current, vec![duplicate(&key, &key)], false).is_err());
    }
}
