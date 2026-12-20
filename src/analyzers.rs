//! Optional offline analyzers. Only fixed commands or plans run in AppContainers.
use crate::{
    model::{Analysis, Asset, EvidenceEntries, Issue, hash},
    offline::Sandbox,
    privacy,
    profile::{ScanOptions, checkpoint},
    scope,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};

mod gitleaks;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tool {
    Zap,
    Gitleaks,
}
impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Self::Zap => "ZAP passive",
            Self::Gitleaks => "Gitleaks directory",
        }
    }
    pub fn version(self) -> &'static str {
        match self {
            Self::Zap => "2.17.1",
            Self::Gitleaks => "8.30.1",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolRun {
    pub tool: Tool,
    pub version: String,
    pub eligible_inputs: u64,
    pub skipped_inputs: u64,
    pub normalized_observations: u64,
    #[serde(default)]
    pub incomplete: bool,
    pub incompleteness: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ZapExecution>,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ToolEvidence {
    pub tool: ToolSource,
    pub version: String,
    pub rule: String,
    pub artifact_sha256: String,
    pub location: String,
    pub confidence_basis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zap: Option<ZapAlert>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZapExecution {
    FreshPassiveRunCompleted,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ZapAlert {
    pub name: String,
    pub plugin_id: String,
    pub description: String,
    pub risk: String,
    pub confidence: String,
    pub method: String,
    pub har_entries: Vec<u64>,
    pub evidence: String,
    #[serde(default)]
    pub instance: usize,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum ToolSource {
    Zap,
    Gitleaks,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    files: BTreeMap<String, String>,
}

fn install_root() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("FIELDGLASS_OFFLINE_TOOLS") {
        return scope::authorize(&PathBuf::from(path))
            .context("FIELDGLASS_OFFLINE_TOOLS must point to a verified local installation");
    }
    let home =
        std::env::var_os("LOCALAPPDATA").context("Local application directory unavailable")?;
    scope::authorize(&PathBuf::from(home).join("Fieldglass").join("OfflineTools"))
        .context("Install the optional tools with tools/setup-offline-tools.ps1")
}

fn stage_package(id: &str, from: &Path, sandbox: &Sandbox, stop: &AtomicBool) -> Result<PathBuf> {
    let packages: Vec<Package> = serde_json::from_str(include_str!("../data/offline-tools.json"))?;
    let package = packages
        .into_iter()
        .find(|p| p.id == id)
        .context("Tool package pin unavailable")?;
    let dest = sandbox.path().join(id);
    let mut buf = [0u8; 64 * 1024];
    for (name, expected) in package.files {
        checkpoint(stop)?;
        let origin = from.join(id).join(&name);
        let mut input =
            scope::open_bounded(from, &origin, 256 * 1024 * 1024).with_context(|| {
                format!("{id} pinned tool file is unavailable. Verify the optional installation.")
            })?;
        let path = dest.join(name);
        fs::create_dir_all(path.parent().unwrap())?;
        let mut out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)?;
        let mut sha = Sha256::new();
        loop {
            checkpoint(stop)?;
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sha.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        ensure!(
            format!("{:x}", sha.finalize()) == expected,
            "{id} pinned tool failed its integrity check."
        );
    }
    Ok(dest)
}

fn read_json(root: &Path, file: &str, limit: u64) -> Result<Value> {
    let root = scope::authorize(root)?;
    let path = root.join(file);
    let mut bytes = Vec::new();
    let f = scope::open_bounded(&root, &path, limit)
        .context("The analyzer did not produce an accepted local report")?;
    f.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "Analyzer report exceeded the local limit."
    );
    serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("Analyzer report contained invalid JSON."))
}

pub(crate) fn run(
    tool: Tool,
    root: &Path,
    single: bool,
    options: &ScanOptions,
    assets: &mut Vec<Asset>,
    stop: &AtomicBool,
) -> Result<ToolRun> {
    match tool {
        Tool::Zap => {
            let capture = assets
                .iter_mut()
                .find(|a| a.kind == "HAR")
                .context("The authorized HAR was not available in this run")?;
            zap(root, options, capture, stop)
        }
        Tool::Gitleaks => gitleaks::scan(root, single, assets, stop),
    }
}

type RequestIndex = BTreeMap<(String, String), Vec<u64>>;

struct Capture {
    file: Value,
    entries: RequestIndex,
    count: u64,
    skipped: u64,
    missing_request: u64,
    request_params_only: u64,
    missing_response: u64,
    transport: u64,
    malformed: u64,
    outside_scope: u64,
    normalized_versions: u64,
    revalidation: u64,
    response_inapplicable: u64,
}
fn key(uri: &str, method: &str) -> Option<(String, String)> {
    let mut url = url::Url::parse(uri).ok()?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !crate::imports::valid_header(method, "")
        || method.starts_with(':')
    {
        return None;
    }
    url.set_fragment(None);
    Some((url.into(), method.to_owned()))
}
fn positive_length(request: &Value) -> bool {
    request["bodySize"].as_i64().is_some_and(|s| s > 0)
        || request["headers"].as_array().is_some_and(|hs| {
            hs.iter().any(|h| {
                h["name"]
                    .as_str()
                    .is_some_and(|k| k.eq_ignore_ascii_case("content-length"))
                    && h["value"]
                        .as_str()
                        .and_then(|n| n.parse::<u64>().ok())
                        .is_some_and(|n| n > 0)
            })
        })
}
fn usable_headers(message: &Value) -> bool {
    message["headers"].as_array().is_some_and(|headers| {
        headers.iter().all(|header| {
            header["name"]
                .as_str()
                .zip(header["value"].as_str())
                .is_some_and(|(name, value)| crate::imports::valid_header(name, value))
        })
    })
}
fn prepare_har(mut file: Value, opts: &ScanOptions, stop: &AtomicBool) -> Result<Capture> {
    let entries = file
        .pointer_mut("/log/entries")
        .and_then(Value::as_array_mut)
        .context("HAR entries unavailable")?;
    let old = std::mem::take(entries);
    let mut index = RequestIndex::new();
    let (mut count, mut missing_request, mut request_params_only, mut missing_response) =
        (0, 0, 0, 0);
    let (
        mut transport,
        mut malformed,
        mut outside_scope,
        mut revalidation,
        mut response_inapplicable,
    ) = (0, 0, 0, 0, 0);
    let mut normalized_versions = 0;
    for (i, mut e) in old.into_iter().enumerate() {
        checkpoint(stop)?;
        let request = &e["request"];
        let response = &e["response"];
        let method = request["method"].as_str().unwrap_or("");
        let Some(identity) = request["url"].as_str().and_then(|uri| key(uri, method)) else {
            malformed += 1;
            continue;
        };
        if !opts.includes(&identity.0) {
            outside_scope += 1;
            continue;
        }
        let status = response["status"].as_u64();
        if status == Some(0) {
            transport += 1;
            continue;
        }
        let Some(status @ 100..=599) = status else {
            malformed += 1;
            continue;
        };
        if !usable_headers(request) || !usable_headers(response) {
            malformed += 1;
            continue;
        }
        if (positive_length(request)
            || (matches!(method, "POST" | "PUT" | "PATCH")
                && request["bodySize"].as_i64() != Some(0)))
            && request
                .pointer("/postData/text")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        {
            if request
                .pointer("/postData/params")
                .and_then(Value::as_array)
                .is_some_and(|params| !params.is_empty())
            {
                request_params_only += 1;
            } else {
                missing_request += 1;
            }
        }
        if status == 304 {
            revalidation += 1;
        } else if method == "HEAD" || matches!(status, 100..=199 | 204 | 205) {
            response_inapplicable += 1;
        } else if response
            .pointer("/content/text")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
            && (positive_length(response) || response["content"]["size"].as_i64() != Some(0))
        {
            missing_response += 1;
        }
        // Chrome records the HTTP/3 ALPN token. ZAP's automation importer
        // builds an HTTP start line directly and expects HTTP/<version>.
        for side in ["request", "response"] {
            if e[side]["httpVersion"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case("h3"))
            {
                e[side]["httpVersion"] = json!("HTTP/3");
                normalized_versions += 1;
            }
        }
        index.entry(identity).or_default().push(i as u64 + 1);
        count += 1;
        entries.push(e);
    }
    ensure!(
        count > 0,
        "No eligible HTTP records were available for ZAP passive analysis."
    );
    let file = json!({"log": std::mem::take(&mut file["log"])});
    Ok(Capture {
        file,
        entries: index,
        count,
        skipped: transport + malformed + outside_scope,
        missing_request,
        request_params_only,
        missing_response,
        transport,
        malformed,
        outside_scope,
        normalized_versions,
        revalidation,
        response_inapplicable,
    })
}
fn plan(directory: &Path, origins: &BTreeSet<String>, count: u64) -> Value {
    json!({
        "env":{"parameters":{"failOnError":true,"failOnWarning":true},
            "contexts":[{"name":"Recorded messages","urls":origins}]},
        "jobs":[
            {"type":"passiveScan-config","parameters":{"scanOnlyInScope":false}},
            {"type":"import","parameters":{"type":"har","fileName":directory.join("recorded.har"),"sendRequests":false},
              "tests":[{"name":"All submitted records imported","type":"stats","statistic":"stats.exim.import.automation.message",
                "operator":"==","value":count,"onFail":"error"}]},
            {"type":"passiveScan-wait","tests":[{"name":"Passive queue received imported records","type":"stats",
                "statistic":"stats.pscan.recordsToScan","operator":">","value":0,"onFail":"error"}]},
            {"type":"report","parameters":{"template":"traditional-json","reportDir":directory,"reportFile":"zap-report.json","reportTitle":"Fieldglass passive observations","displayReport":false}}
        ]
    })
}
fn loopback_port() -> Result<OsString> {
    // ZAP's network add-on ignores a zero override and starts its main listener
    // even in command mode. Reserve an available number without using its API.
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port().to_string().into())
}
// Capture only bounded, transient console output. ZAP errors can contain entire
// request lines, so only fixed stage descriptions may cross this boundary.
fn run_zap_plan(
    sandbox: &Sandbox,
    java: &Path,
    args: &[OsString],
    stop: &AtomicBool,
) -> Result<()> {
    let (mut reader, writer) = std::io::pipe()?;
    let drain = std::thread::Builder::new().spawn(move || -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reader.by_ref().take(512 * 1024).read_to_end(&mut bytes)?;
        std::io::copy(&mut reader, &mut std::io::sink())?;
        Ok(bytes)
    })?;
    let result = sandbox.run_with_output(java, args, Duration::from_secs(180), stop, &writer);
    drop(writer);
    let bytes = drain
        .join()
        .map_err(|_| anyhow::anyhow!("ZAP diagnostic reader failed"))??;
    check_zap_completion(result?, &String::from_utf8_lossy(&bytes))
}

fn check_zap_completion(status: u32, console: &str) -> Result<()> {
    if status != 0 {
        let reason = if console.contains("Failed to find pattern") {
            "ZAP rejected an HTTP start line. Check the recorded method and HTTP version."
        } else if console.contains("Failed to read from file") {
            "ZAP could not parse the staged HAR. Check the recorded HTTP fields."
        } else if console.contains("test of type stats failed: All submitted records imported") {
            "The ZAP import count differed from the eligible HAR record count."
        } else if console.contains("Job report started") {
            "ZAP report generation failed."
        } else if console.contains("Job passiveScan-wait started") {
            "ZAP could not verify passive queue completion."
        } else if console.contains("Job import started") {
            "ZAP stopped during HAR import."
        } else {
            "ZAP failed during startup or plan initialization."
        };
        anyhow::bail!("{reason} (exit {status})");
    }
    // Pin the automation console language and verify the job order independently
    // of the report file. An empty or truncated console cannot attest completion.
    let mut lines = console.lines();
    for marker in [
        "Job import test of type stats passed: All submitted records imported",
        "Job passiveScan-wait test of type stats passed: Passive queue received imported records",
        "Job passiveScan-wait finished,",
        "Job report started",
        "Job report finished,",
        "Automation plan succeeded!",
    ] {
        ensure!(
            lines.any(|line| line.starts_with(marker)),
            "ZAP did not confirm all import, passive queue and report completion steps."
        );
    }
    Ok(())
}

fn zap(root: &Path, opts: &ScanOptions, asset: &mut Asset, stop: &AtomicBool) -> Result<ToolRun> {
    let capture = asset
        .result
        .coverage
        .as_ref()
        .context("Capture completeness evidence is unavailable")?;
    ensure!(
        capture.enumerated,
        "ZAP requires a structurally enumerated HAR. Review Fieldglass’s verified prefix and re-export the capture."
    );
    let unavailable_cache = capture
        .bodies
        .get("Cached representation unavailable")
        .copied()
        .unwrap_or(0);
    let input = scope::open_bounded(root, root, 48 * 1024 * 1024)
        .context("ZAP integration accepts HAR files up to 48 MiB")?;
    let mut bytes = Vec::new();
    input.take(48 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    let sha = hash(&bytes);
    ensure!(
        asset.sha256.as_deref() == Some(&sha),
        "The authorized capture changed after preflight. Reopen it."
    );
    let har = serde_json::from_slice(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes))
        .map_err(|_| anyhow::anyhow!("ZAP import requires a valid HAR JSON document."))?;
    drop(bytes);
    let capture = prepare_har(har, opts, stop)?;
    let sandbox = Sandbox::new()?;
    let tools = install_root()?;
    let zap = stage_package("zap", &tools, &sandbox, stop)?;
    let java = stage_package("java", &tools, &sandbox, stop)?;
    let base = sandbox.path();
    let input = fs::File::create(base.join("recorded.har"))?;
    serde_json::to_writer(input, &capture.file)?;
    let origins = capture
        .entries
        .keys()
        .filter_map(|(url, _)| url::Url::parse(url).ok())
        .map(|url| url.origin().ascii_serialization())
        .collect();
    fs::write(
        base.join("passive.yaml"),
        serde_json::to_vec(&plan(base, &origins, capture.count))?,
    )?;
    let quiet_log = base.join("quiet-log.xml");
    fs::write(
        &quiet_log,
        r#"<Configuration><Loggers><Root level="off"/></Loggers></Configuration>"#,
    )?;
    let mut args: Vec<OsString> = [
        "-Xmx768m",
        "-XX:-CreateCoredumpOnCrash",
        "-Duser.language=en",
        "-Duser.country=US",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    for (prefix, dir) in [
        ("-Djava.io.tmpdir=", base),
        ("-Duser.home=", base),
        ("-Dlog4j2.configurationFile=", quiet_log.as_path()),
    ] {
        let mut p = OsString::from(prefix);
        p.push(dir);
        args.push(p);
    }
    args.extend([
        "-jar".into(),
        zap.join("zap-2.17.1.jar").into_os_string(),
        "-cmd".into(),
        "-silent".into(),
        "-host".into(),
        "127.0.0.1".into(),
        "-port".into(),
        loopback_port()?,
        "-config".into(),
        "api.enabled=false".into(),
        "-dir".into(),
        base.join("zap-home").into_os_string(),
        "-autorun".into(),
        base.join("passive.yaml").into_os_string(),
    ]);
    run_zap_plan(&sandbox, &java.join("bin").join("java.exe"), &args, stop)?;
    checkpoint(stop)?;
    let report = read_json(base, "zap-report.json", 32 * 1024 * 1024)?;
    // A malformed instance late in a report must not leak earlier alerts into
    // the native-only snapshot saved on failure.
    let mut merged = Analysis {
        issues: asset.result.issues.clone(),
        evidence_entries: asset.result.evidence_entries.clone(),
        ..Analysis::default()
    };
    let (count, unlinked) = zap_alerts(&report, &capture.entries, &sha, &mut merged)?;
    asset.result.issues = merged.issues;
    asset.result.evidence_entries = merged.evidence_entries;
    asset.result.tool_evidence = merged.tool_evidence;
    let mut notes = Vec::new();
    if capture.normalized_versions > 0 {
        notes.push(format!(
            "{} h3 version fields were written as HTTP/3 in the temporary ZAP import.",
            capture.normalized_versions
        ));
    }
    if unlinked > 0 {
        notes.push(format!(
            "{unlinked} ZAP alert instances had no matching recorded request and were excluded."
        ));
    }
    if capture.missing_request > 0 {
        notes.push(format!(
            "{} recorded requests lack an expected request body.",
            capture.missing_request
        ));
    }
    if capture.request_params_only > 0 {
        notes.push(format!(
            "{} requests have recorded form parameters but lack a raw request body.",
            capture.request_params_only
        ));
    }
    if unavailable_cache > 0 {
        notes.push(format!("{unavailable_cache} cached representations were unavailable in Fieldglass preflight analysis."));
    }
    if capture.missing_response > 0 {
        notes.push(format!(
            "{} recorded responses lack an expected response body.",
            capture.missing_response
        ));
    }
    for (count, explanation) in [
        (
            capture.transport,
            "transport failures had no HTTP response and were excluded.",
        ),
        (
            capture.malformed,
            "malformed or incomplete HTTP entries were excluded.",
        ),
        (
            capture.outside_scope,
            "entries were outside the authorized origins and were excluded.",
        ),
        (
            capture.revalidation,
            "HTTP 304 entries were submitted as recorded. Refer to Fieldglass coverage for availability of validated cached representations.",
        ),
        (
            capture.response_inapplicable,
            "entries had HTTP semantics that preclude a response body.",
        ),
    ] {
        if count > 0 {
            notes.push(format!("{count} {explanation}"));
        }
    }
    if capture.missing_request > 0
        || capture.request_params_only > 0
        || capture.missing_response > 0
        || unavailable_cache > 0
    {
        notes.push("For authorized captures, export request payloads and response content, and record the original representation alongside HTTP 304 responses.".into());
    }
    notes.push("Fresh offline ZAP run completed. Fieldglass verified the import count and passive wait before reading the new report. Native Fieldglass cache hits are counted separately.".into());
    Ok(ToolRun {
        tool: Tool::Zap,
        version: Tool::Zap.version().into(),
        eligible_inputs: capture.count,
        skipped_inputs: capture.skipped,
        normalized_observations: count,
        incomplete: capture.skipped > 0
            || capture.missing_request > 0
            || capture.request_params_only > 0
            || capture.missing_response > 0
            || unavailable_cache > 0
            || unlinked > 0,
        incompleteness: notes,
        execution: Some(ZapExecution::FreshPassiveRunCompleted),
    })
}

// ZAP's pinned passive rules supply names and descriptions. Convert report
// markup to text and redact identifiers. Response-derived excerpts use a
// separate allowlist and never inherit the metadata treatment.
fn zap_text(text: &str, limit: usize) -> String {
    let fragment = scraper::Html::parse_fragment(text);
    let plain = fragment.root_element().text().collect::<Vec<_>>().join(" ");
    privacy::bounded_label(
        &plain.split_whitespace().collect::<Vec<_>>().join(" "),
        limit,
    )
}

fn zap_evidence(value: &Value) -> String {
    match value.as_str().unwrap_or("").trim() {
        "" => "No excerpt supplied".into(),
        text @ ("Content-Security-Policy"
        | "X-Content-Type-Options"
        | "X-Frame-Options"
        | "Strict-Transport-Security"
        | "Cache-Control"
        | "nosniff") => text.into(),
        _ => "[redacted]".into(),
    }
}

fn zap_alerts(
    report: &Value,
    index: &RequestIndex,
    sha: &str,
    out: &mut Analysis,
) -> Result<(u64, u64)> {
    ensure!(
        report["@version"].as_str() == Some(Tool::Zap.version()),
        "ZAP report version does not match its pin."
    );
    let sites = report["site"]
        .as_array()
        .context("Invalid ZAP site report")?;
    let mut normalized = BTreeSet::new();
    let mut zap_issues = BTreeMap::new();
    let mut seen_instances = BTreeSet::new();
    let mut unlinked = 0;
    for site in sites {
        for alert in site["alerts"]
            .as_array()
            .context("Invalid ZAP alert collection")?
        {
            let id = alert["alertRef"]
                .as_str()
                .or_else(|| alert["pluginid"].as_str())
                .filter(|v| {
                    (3..=18).contains(&v.len())
                        && v.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                })
                .context("Unrecognized ZAP rule identity")?;
            let plugin_id = alert["pluginid"]
                .as_str()
                .filter(|id| {
                    !id.is_empty() && id.len() <= 12 && id.bytes().all(|b| b.is_ascii_digit())
                })
                .unwrap_or_else(|| id.split('-').next().unwrap_or(id));
            let name = alert["name"]
                .as_str()
                .or_else(|| alert["alert"].as_str())
                .map(|text| zap_text(text, 280))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("ZAP rule {id}"));
            let raw_description = alert["desc"].as_str().unwrap_or("");
            let description = if raw_description.contains("A hash of a username") {
                "ZAP found a username-derived hash in the response. Review whether it is appropriate to expose that identifier.".into()
            } else {
                zap_text(raw_description, 2048)
            };
            let risk = match alert["riskcode"].as_str() {
                Some("0") => "Informational",
                Some("1") => "Low",
                Some("2") => "Medium",
                Some("3") => "High",
                _ => "Unspecified",
            };
            let confidence = match alert["confidence"].as_str() {
                Some("0") => "False Positive",
                Some("1") => "Low",
                Some("2") => "Medium",
                Some("3") => "High",
                Some("4") => "Confirmed",
                _ => "Unspecified",
            };
            let native = match id {
                "10038-1" => Some("HDR-001"),
                "10021" | "10021-1" => Some("HDR-002"),
                _ => None,
            };
            for instance in alert["instances"]
                .as_array()
                .context("Invalid ZAP alert instances")?
            {
                let uri = instance["uri"].as_str().unwrap_or("");
                let method = instance["method"].as_str().unwrap_or("");
                let Some(identity) = key(uri, method) else {
                    unlinked += 1;
                    continue;
                };
                let (_, method) = &identity;
                let Some(entries) = index.get(&identity) else {
                    unlinked += 1;
                    continue;
                };
                let Some(display) = privacy::route(&identity.0) else {
                    unlinked += 1;
                    continue;
                };
                // Deduplicate the report's exact instances before redacting fields
                // that could otherwise make distinct evidence look identical.
                let reported = ["param", "evidence", "otherinfo"]
                    .map(|field| instance[field].as_str().unwrap_or(""));
                if !seen_instances.insert((
                    id,
                    uri,
                    method.as_str().to_owned(),
                    risk,
                    confidence,
                    reported,
                )) {
                    continue;
                }
                let ordinal = seen_instances.len();
                let group = (id.to_owned(), display.clone(), method.clone());
                normalized.insert(group.clone());
                let matching_native = native.and_then(|rule| {
                    out.issues
                        .iter()
                        .find(|issue| {
                            issue.rule == rule
                                && issue.url.as_deref() == Some(&display)
                                && out
                                    .evidence_entries
                                    .get(&issue.reference_key())
                                    .is_some_and(|refs| {
                                        entries.iter().all(|entry| {
                                            refs.ranges
                                                .iter()
                                                .any(|(a, b)| a <= entry && entry <= b)
                                        })
                                    })
                        })
                        .cloned()
                });
                let issue = matching_native.unwrap_or_else(|| zap_issues.entry(group).or_insert_with(|| Issue {
                    rule: format!("ZAP-{id}"),
                    severity: risk.into(),
                    title: name.clone(),
                    evidence: format!("{method} {display}"),
                    fix: "Review the recorded request and response in the context of this ZAP alert.".into(),
                    url: Some(display.clone()),
                    line: 0,
                }).clone());
                let location = if entries.len() == 1 {
                    format!("HAR entry {}", entries[0])
                } else {
                    format!(
                        "{} candidate HAR entries for this method and URL; ZAP did not identify a unique record",
                        entries.len()
                    )
                };
                out.tool_evidence
                    .entry(issue.reference_key())
                    .or_default()
                    .insert(ToolEvidence {
                        tool: ToolSource::Zap,
                        version: Tool::Zap.version().into(),
                        rule: id.into(),
                        artifact_sha256: sha.into(),
                        location,
                        confidence_basis: format!(
                            "ZAP confidence {confidence}; passive evidence requires context"
                        ),
                        zap: Some(ZapAlert {
                            name: name.clone(),
                            plugin_id: plugin_id.into(),
                            description: description.clone(),
                            risk: risk.into(),
                            confidence: confidence.into(),
                            method: method.clone(),
                            har_entries: entries.clone(),
                            evidence: zap_evidence(&instance["evidence"]),
                            instance: ordinal,
                        }),
                    });
                let mut all = BTreeSet::new();
                if let Some(old) = out.evidence_entries.get(&issue.reference_key()) {
                    for (a, b) in &old.ranges {
                        all.extend(*a..=(*b).min(a + 100000));
                    }
                }
                all.extend(entries.iter().copied());
                out.evidence_entries
                    .insert(issue.reference_key(), references(all));
                out.issues.insert(issue);
            }
        }
    }
    Ok((normalized.len() as u64, unlinked))
}

fn references(entries: BTreeSet<u64>) -> EvidenceEntries {
    let mut recorded = EvidenceEntries::default();
    for entry in entries {
        if let Some((_, end)) = recorded.ranges.last_mut()
            && *end + 1 == entry
        {
            *end = entry;
        } else if recorded.ranges.len() < 256 {
            recorded.ranges.push((entry, entry));
        } else {
            recorded.overflow += 1;
        }
    }
    recorded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_keeps_entry_ordinals_and_distinct_capture_gaps() {
        let opts = ScanOptions {
            origins: vec!["https://fixture.invalid".into()],
            ..ScanOptions::default()
        };
        let entry = |path: &str, method: &str, status: u16, length: i64| {
            json!({
                "request": {"url":path,"method":method,"headers":[],"bodySize":length},
                "response": {"status":status,"headers":[],"content":{"size":64}},
            })
        };
        let uri = "https://fixture.invalid/path";
        let capture = prepare_har(
            json!({"log":{"entries":[
                entry(uri,"POST",200,8), entry(uri,"GET",0,0), null,
                entry(uri,"GET",304,0), entry(uri,"HEAD",200,0),
                entry("https://out-of-scope.invalid/","GET",200,0),
                entry(uri,"POST",200,0),
            ]}}),
            &opts,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(
            (
                capture.count,
                capture.skipped,
                capture.missing_request,
                capture.missing_response
            ),
            (4, 3, 1, 2)
        );
        assert_eq!(
            (
                capture.transport,
                capture.malformed,
                capture.outside_scope,
                capture.revalidation,
                capture.response_inapplicable
            ),
            (1, 1, 1, 1, 1)
        );
        assert_eq!(capture.entries[&key(uri, "POST").unwrap()], [1, 7]);
        assert!(
            prepare_har(
                json!({"log":{"entries":[null]}}),
                &opts,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert!(prepare_har(json!({"log":{"entries":[]}}), &opts, &AtomicBool::new(true)).is_err());
    }

    #[test]
    fn normalizes_only_linked_alerts_and_preserves_independent_references() {
        let uri = "https://fixture.invalid/home";
        let index = RequestIndex::from([(key(uri, "GET").unwrap(), vec![1, 4])]);
        let mut out = Analysis::default();
        let existing = Issue {
            url: Some(uri.into()),
            rule: "HDR-001".into(),
            severity: "Low".into(),
            title: "Native CSP check".into(),
            evidence: "No enforcing header".into(),
            fix: "Review CSP".into(),
            line: 0,
        };
        out.issues.insert(existing.clone());
        out.evidence_entries.insert(
            existing.reference_key(),
            references(BTreeSet::from([1, 2, 4])),
        );
        let instance = json!({"uri":uri,"method":"GET","evidence":"fixture-secret-untrusted"});
        let distinct = json!({"uri":uri,"method":"GET","evidence":"another-private-excerpt"});
        let report = json!({"@version":"2.17.1","site":[{"alerts":[
            {"alertRef":"10038-1","pluginid":"10038","name":"Content Security Policy (CSP) Header Not Set","desc":"<p>The response is missing a CSP header.</p>","riskcode":"2","confidence":"2","instances":[instance,instance,distinct,{"uri":"https://elsewhere.invalid/","method":"GET"}]}
        ]}]});
        assert_eq!(
            zap_alerts(&report, &index, "fixture-digest", &mut out).unwrap(),
            (1, 1)
        );
        assert_eq!(out.issues.len(), 1);
        assert_eq!(
            out.evidence_entries[&existing.reference_key()].ranges,
            [(1, 2), (4, 4)]
        );
        let refs = &out.tool_evidence[&existing.reference_key()];
        assert_eq!(refs.len(), 2);
        assert_eq!(
            refs.iter()
                .filter_map(|e| e.zap.as_ref())
                .map(|z| z.instance)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([1, 2])
        );
        let zap = refs.first().unwrap().zap.as_ref().unwrap();
        assert_eq!(zap.name, "Content Security Policy (CSP) Header Not Set");
        assert_eq!(zap.plugin_id, "10038");
        assert_eq!(zap.description, "The response is missing a CSP header.");
        assert_eq!(zap.risk, "Medium");
        assert_eq!(zap.confidence, "Medium");
        assert_eq!(zap.har_entries, [1, 4]);
        assert_eq!(zap.evidence, "[redacted]");
        assert!(
            refs.first()
                .unwrap()
                .location
                .contains("candidate HAR entries")
        );
        assert!(
            !serde_json::to_string(&out)
                .unwrap()
                .contains("fixture-secret-untrusted")
        );
    }

    #[test]
    fn unavailable_pinned_tool_and_unfinished_report_are_explicit() {
        let root = tempfile::tempdir().unwrap();
        let canonical = scope::authorize(root.path()).unwrap();
        let sandbox = Sandbox::new().unwrap();
        assert!(
            stage_package("gitleaks", &canonical, &sandbox, &AtomicBool::new(false))
                .unwrap_err()
                .to_string()
                .contains("pinned tool file is unavailable")
        );
        assert!(
            read_json(sandbox.path(), "zap-report.json", 64)
                .unwrap_err()
                .to_string()
                .contains("did not produce")
        );
        fs::write(sandbox.path().join("zap-report.json"), b"{").unwrap();
        assert!(
            read_json(sandbox.path(), "zap-report.json", 64)
                .unwrap_err()
                .to_string()
                .contains("invalid JSON")
        );
    }

    #[test]
    fn incomplete_queue_or_out_of_order_report_cannot_pass() {
        let early_report = "Job import test of type stats passed: All submitted records imported [1 == 1]\n\
            Job report started\n\
            Job passiveScan-wait test of type stats passed: Passive queue received imported records [1 > 0]\n\
            Job passiveScan-wait finished, time taken: 00:00:01\n\
            Job report finished, time taken: 00:00:01\n\
            Automation plan succeeded!";
        assert!(check_zap_completion(0, early_report).is_err());
        assert!(check_zap_completion(0, "Job passiveScan-wait started").is_err());
        let error =
            check_zap_completion(1, "Failed to find pattern: GET /?token=private").unwrap_err();
        assert!(error.to_string().contains("HTTP start line"));
        assert!(!error.to_string().contains("private"));
    }

    #[test]
    #[ignore = "Requires setup-offline-tools.ps1 and FIELDGLASS_OFFLINE_TOOLS"]
    fn synthetic_zap_bootstrap() {
        check_zap_import(1);
        check_zap_import(2);
    }

    fn check_zap_import(expected: u64) {
        let s = Sandbox::new().unwrap();
        let install = install_root().unwrap();
        let stop = AtomicBool::new(false);
        let zap = stage_package("zap", &install, &s, &stop).unwrap();
        let java = stage_package("java", &install, &s, &stop).unwrap();
        let fixture = json!({"log":{"version":"1.2","creator":{"name":"Fieldglass fixture","version":"1"},"entries":[
            {"startedDateTime":"2026-01-01T00:00:00.000Z","time":1,"timings":{"send":0,"wait":1,"receive":0},"cache":{},
             "request":{"method":"GET","url":"http://fixture.invalid/positive","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"fixture.invalid"}],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":0},
             "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Type","value":"text/html"}],"content":{"mimeType":"text/html","text":"<html>Fixture</html>","size":20},"cookies":[],"redirectURL":"","headersSize":-1,"bodySize":20}}
        ] }});
        let mut fixture = fixture;
        let entry = &mut fixture["log"]["entries"][0];
        entry["request"]["httpVersion"] = json!("h3");
        entry["response"]["httpVersion"] = json!("h3");
        entry["request"]["headers"] = json!([{"name":":authority","value":"fixture.invalid"},{"name":":method","value":"GET"},{"name":":scheme","value":"http"},{"name":":path","value":"/positive"}]);
        let capture = prepare_har(fixture, &ScanOptions::default(), &stop).unwrap();
        assert_eq!(capture.normalized_versions, 2);
        fs::write(s.path().join("recorded.har"), capture.file.to_string()).unwrap();
        let origins = BTreeSet::from(["http://fixture.invalid".to_owned()]);
        fs::write(
            s.path().join("passive.yaml"),
            plan(s.path(), &origins, expected).to_string(),
        )
        .unwrap();
        let args: Vec<OsString> = vec![
            "-Xmx512m".into(),
            "-jar".into(),
            zap.join("zap-2.17.1.jar").into_os_string(),
            "-cmd".into(),
            "-silent".into(),
            "-host".into(),
            "127.0.0.1".into(),
            "-port".into(),
            loopback_port().unwrap(),
            "-config".into(),
            "api.enabled=false".into(),
            "-dir".into(),
            s.path().join("zap-home").into_os_string(),
            "-autorun".into(),
            s.path().join("passive.yaml").into_os_string(),
        ];
        let result = run_zap_plan(&s, &java.join("bin").join("java.exe"), &args, &stop);
        if expected != 1 {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("import count differed")
            );
            assert!(!s.path().join("zap-report.json").exists());
            return;
        }
        result.unwrap();
        let report = read_json(s.path(), "zap-report.json", 4 * 1024 * 1024).unwrap();
        let result = zap_alerts(
            &report,
            &capture.entries,
            &hash(b"fixture"),
            &mut Analysis::default(),
        )
        .unwrap();
        assert!(
            result.0 > 0,
            "Synthetic report produced no linked observations: {report}"
        );
    }
}
