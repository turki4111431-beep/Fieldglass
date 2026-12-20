use crate::{
    content, imports,
    model::Analysis,
    privacy,
    profile::{ScanOptions, checkpoint},
    rules::Pack,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::Value;
use std::sync::atomic::AtomicBool;

pub fn kind(name: &str) -> Option<&'static str> {
    match name {
        "package-lock.json" | "npm-shrinkwrap.json" => return Some("NPM"),
        "package.json" => return Some("NPM manifest"),
        "Cargo.lock" => return Some("Cargo lock"),
        ".env" | ".env.example" => return Some("TEXT"),
        _ => (),
    }
    Some(
        match name.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
            "js" | "jsx" | "cjs" | "mjs" => "JS",
            "ts" | "mts" | "cts" => "TS",
            "tsx" => "TSX",
            "har" => "HAR",
            "xml" => "XML",
            "html" | "htm" => "HTML",
            "xhtml" => "XHTML",
            "css" => "CSS",
            "json" => "JSON",
            "jsonl" | "ndjson" => "JSON Lines",
            "yaml" | "yml" => "YAML",
            "toml" => "TOML",
            "map" => "MAP",
            "pem" | "key" | "env" => "TEXT",
            _ => return None,
        },
    )
}

pub fn artifact(name: &str, kind: &str, s: &str, pack: &Pack) -> Analysis {
    with_options(
        name,
        kind,
        s,
        pack,
        &Default::default(),
        &AtomicBool::new(false),
    )
}

pub fn with_options(
    name: &str,
    kind: &str,
    s: &str,
    pack: &Pack,
    opts: &ScanOptions,
    stop: &AtomicBool,
) -> Analysis {
    if kind == "HAR" {
        return crate::har::read_with(std::io::Cursor::new(s.as_bytes()), opts, stop);
    }
    let mut a = Analysis::default();
    if let Err(e) = review(name, kind, s, pack, opts, stop, &mut a) {
        a.incomplete = true;
        a.notes.insert(e.to_string());
    } else if a.coverage.is_none() {
        a.documents.insert(content::Document {
            resource: privacy::label(name),
            kind: kind.into(),
            sha256: crate::model::hash(s.as_bytes()),
            bytes: s.len(),
            entry: 0,
            encoding: "UTF-8".into(),
        });
    }
    a
}

fn review(
    name: &str,
    kind: &str,
    s: &str,
    pack: &Pack,
    opts: &ScanOptions,
    stop: &AtomicBool,
    a: &mut Analysis,
) -> Result<()> {
    checkpoint(stop)?;
    match kind {
        "XML" => {
            let burp_doctype = s.contains("<!DOCTYPE items") && !s.contains("<!ENTITY");
            let doc = content::xml(s, burp_doctype)?;
            let root = doc.root_element();
            if root.has_tag_name("items")
                && (root.attribute("burpVersion").is_some()
                    || root
                        .children()
                        .filter(|n| n.has_tag_name("item"))
                        .any(|item| {
                            item.children()
                                .any(|n| n.has_tag_name("url") || n.has_tag_name("response"))
                        }))
            {
                imports::burp_document(&doc, a, opts, stop)?;
            } else if root.has_tag_name(("http://www.w3.org/1999/xhtml", "html")) {
                content::structured("XHTML", s, "", a)?;
            } else {
                a.fact("Document", "XML applicability", "Generic XML document");
                privacy::secrets(s, a);
            }
        }
        "JSON" => {
            let v = content::json(s)?;
            if v.get("log").is_some_and(|log| log.get("entries").is_some()) {
                *a = crate::har::read_with(std::io::Cursor::new(s.as_bytes()), opts, stop);
                return Ok(());
            }
            content::inspect_value(&v, "Document", kind, a)?;
            privacy::secrets_json(&v, a);
            pack.evaluate(name, &v, a);
        }
        "MAP" => imports::source_map(&content::json(s)?, a)?,
        "NPM" => {
            imports::lockfile(&content::json(s)?, a)?;
            privacy::secrets(s, a);
        }
        "NPM manifest" => {
            let v = content::json(s)?;
            ensure!(v.is_object(), "Expected an npm manifest object.");
            for section in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ] {
                if let Some(entries) = v.get(section) {
                    let entries = entries
                        .as_object()
                        .ok_or_else(|| anyhow!("Expected an npm dependency map."))?;
                    for (package, requirement) in entries {
                        if !package_name(package) || !requirement.is_string() {
                            a.incomplete = true;
                            a.notes
                                .insert("Invalid npm dependency declaration withheld.".into());
                            continue;
                        }
                        a.fact("npm manifest", section, &privacy::label(package));
                    }
                }
            }
            a.notes.insert("Manifest dependencies are declarations. Install evidence requires an npm lockfile.".into());
            privacy::secrets(s, a);
        }
        "TOML" | "Cargo lock" => {
            let v: toml::Table =
                toml::from_str(s).map_err(|_| anyhow!("TOML syntax or nesting error."))?;
            if kind == "Cargo lock" {
                let packages = v
                    .get("package")
                    .and_then(toml::Value::as_array)
                    .ok_or_else(|| anyhow!("Expected a Cargo lockfile package array."))?;
                for pkg in packages {
                    let name = pkg.get("name").and_then(toml::Value::as_str);
                    let version = pkg
                        .get("version")
                        .and_then(toml::Value::as_str)
                        .and_then(|v| semver::Version::parse(v).ok());
                    if let Some((name, version)) =
                        name.filter(|name| package_name(name)).zip(version)
                    {
                        a.fact(
                            "Cargo lock",
                            "Resolved package",
                            &format!(
                                "{} @ {}",
                                privacy::label(name),
                                privacy::display_version(&version)
                            ),
                        );
                    } else {
                        a.incomplete = true;
                        a.notes.insert(
                            "Cargo package with malformed name or unresolved version withheld."
                                .into(),
                        );
                    }
                }
                a.notes.insert(
                    "Cargo packages are inventoried. Bundled version advisories cover npm.".into(),
                );
            } else {
                a.fact("Document", "TOML root type", "table");
            }
            privacy::secrets(s, a);
        }
        "JSON Lines" => logs(s, a, stop)?,
        "TEXT" => privacy::secrets(s, a),
        _ => content::structured(kind, s, "", a)?,
    }
    checkpoint(stop)
}

fn package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 214
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'@' | b'/' | b'.' | b'_' | b'-'))
}

fn logs(s: &str, a: &mut Analysis, stop: &AtomicBool) -> Result<()> {
    let mut invalid = 0usize;
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for line in s.lines().filter(|line| !line.trim().is_empty()) {
        checkpoint(stop)?;
        let Ok(Value::Object(fields)) = content::json(line) else {
            invalid += 1;
            continue;
        };
        let level = match fields
            .get("level")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("trace") => "trace",
            Some("debug") => "debug",
            Some("info") => "info",
            Some("warn" | "warning") => "warning",
            Some("error") => "error",
            Some("fatal") => "fatal",
            _ => "other",
        };
        *counts.entry(level).or_default() += 1;
    }
    a.fact(
        "Structured logs",
        "Valid records",
        &counts.values().sum::<usize>().to_string(),
    );
    for (level, n) in counts {
        a.fact("Structured logs", level, &n.to_string());
    }
    if invalid > 0 {
        a.incomplete = true;
        a.notes.insert(format!(
            "{invalid} malformed or non-object log records. Log field values are omitted."
        ));
    }
    Ok(())
}
