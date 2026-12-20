use crate::{
    model::{Issue, hash},
    store::Store,
    vault::{open, seal},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub model: String,
    pub context_tokens: u32,
    pub output_tokens: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            model: "qwen2.5-coder:1.5b".into(),
            context_tokens: 2048,
            output_tokens: 192,
        }
    }
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_model(&self.model),
            "Choose an installed local model name."
        );
        ensure!(
            (1024..=32768).contains(&self.context_tokens),
            "Context limit must be 1024–32768."
        );
        ensure!(
            (64..=2048).contains(&self.output_tokens)
                && self.output_tokens <= self.context_tokens / 2,
            "Output must be 64–2048 tokens and at most half the context."
        );
        Ok(())
    }
}

fn valid_model(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 120
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:/".contains(&c))
        && !name.contains("..")
        && !name.contains("://")
        && !name.ends_with(":cloud")
        && !name.ends_with("-cloud")
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(45))
        .build()?)
}

fn is_local(model: &Value) -> bool {
    model.pointer("/details/format").and_then(Value::as_str) == Some("gguf")
        && model.get("remote_model").is_none_or(Value::is_null)
        && model.get("remote_host").is_none_or(Value::is_null)
}

pub async fn models() -> Result<Value> {
    let response = client()?
        .get("http://127.0.0.1:11434/api/tags")
        .send()
        .await
        .context("Ollama is unavailable on the local machine")?;
    let data = limited_json(response, 2_000_000).await?;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let mut choices = data
        .get("models")
        .and_then(Value::as_array)
        .context("Invalid Ollama model list")?
        .iter()
        .filter(|m| is_local(m))
        .filter_map(|m| {
            let name = m["name"].as_str().filter(|n| valid_model(n))?;
            let bytes = m["size"].as_u64()?;
            Some((bytes, name))
        })
        .collect::<Vec<_>>();
    choices.sort_unstable();
    Ok(
        json!({"logical_threads":threads,"start_context_tokens":if threads<8 {2048} else {4096},
        "recommendation":"Start with the smallest installed local model. Context size and GPU offload affect memory requirements.",
        "models":choices.into_iter().map(|(size_bytes,name)|json!({"name":name,"size_bytes":size_bytes})).collect::<Vec<_>>() }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Advice {
    applicability: String,
    remediation_check: String,
}

fn structured_answer(raw: &str) -> Result<String> {
    let parsed: Advice = serde_json::from_str(raw)
        .map_err(|_| anyhow::anyhow!("Local model did not return valid review JSON."))?;
    let parts =
        [parsed.applicability, parsed.remediation_check].map(|s| crate::privacy::label(s.trim()));
    ensure!(
        parts.iter().all(|s| !s.trim().is_empty()),
        "Local model omitted a review field."
    );
    Ok(format!(
        "Applicability · {}\nRemediation check · {}",
        parts[0], parts[1]
    ))
}
pub fn used(store: &Store) -> Result<u32> {
    Ok(store.conn()?.query_row(
        "SELECT count(*) FROM requests WHERE at >= unixepoch('now','start of day')",
        [],
        |r| r.get(0),
    )?)
}
fn reserve(store: &Store, key: &str) -> Result<()> {
    let mut c = store.conn()?;
    let t = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let budget: u32 = t
        .query_row("SELECT value FROM settings WHERE key='budget'", [], |r| {
            r.get(0)
        })
        .optional()?
        .map(open)
        .transpose()?
        .unwrap_or(0);
    let used: u32 = t.query_row(
        "SELECT count(*) FROM requests WHERE at >= unixepoch('now','start of day')",
        [],
        |r| r.get(0),
    )?;
    ensure!(
        used < budget.min(20),
        "daily local AI request budget exhausted or disabled"
    );
    let recent: bool = t.query_row(
        "SELECT EXISTS(SELECT 1 FROM requests WHERE at > unixepoch()-60)",
        [],
        |r| r.get(0),
    )?;
    ensure!(!recent, "one local AI request is permitted per minute");
    t.execute("INSERT INTO requests(key) VALUES(?)", [key])?;
    t.commit()?;
    Ok(())
}
async fn limited_json(mut r: reqwest::Response, max: usize) -> Result<Value> {
    ensure!(
        r.status().is_success(),
        "local Ollama returned HTTP {}",
        r.status().as_u16()
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = r.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= max,
            "local response exceeds limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}
pub async fn explain(store: Store, issue: Issue) -> Result<String> {
    explain_at(store, issue, 11434).await
}

pub async fn explain_controlled(
    store: Store,
    issue: Issue,
    stop: Arc<AtomicBool>,
) -> Result<String> {
    let cancelled = async {
        while !stop.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    };
    tokio::select! {
        biased;
        () = cancelled => anyhow::bail!("Local review cancelled."),
        result = explain(store,issue) => result,
    }
}
async fn explain_at(store: Store, issue: Issue, port: u16) -> Result<String> {
    ensure!(
        store.setting::<u32>("budget")? > 0,
        "enable a local AI budget first"
    );
    let cfg = store.setting::<Config>("ai_config")?;
    cfg.validate()?;
    // Only fixed engine text enters the prompt. Rule packs and artifacts can contain arbitrary strings.
    let guide = crate::evidence::guide(&issue.rule);
    let prompt = format!(
        "Give a concise defensive review based on the expected behavior and its limitation. Treat the evidence as unverified. Return the requested JSON fields only.\nExpected: {}\nLimitation: {}",
        guide.expected, guide.limitation
    );
    let key = hash(&serde_json::to_vec(&(
        "review/v2",
        &cfg,
        &issue.rule,
        &prompt,
    ))?);
    if let Some(blob) = store
        .conn()?
        .query_row("SELECT value FROM answers WHERE key=?", [&key], |r| {
            r.get(0)
        })
        .optional()?
    {
        return open(blob);
    }
    reserve(&store, &key)?;
    let client = client()?;
    let show = client
        .post(format!("http://127.0.0.1:{port}/api/show"))
        .json(&json!({"model":cfg.model}))
        .send()
        .await
        .context("Ollama is unavailable on the local machine")?;
    let model = limited_json(show, 2_000_000).await?;
    ensure!(is_local(&model), "Installed local GGUF model required.");
    let schema = json!({"type":"object","additionalProperties":false,
        "properties":{"applicability":{"type":"string"},"remediation_check":{"type":"string"}},
        "required":["applicability","remediation_check"]});
    let response = client.post(format!("http://127.0.0.1:{port}/api/generate"))
        .json(&json!({"model":cfg.model, "stream":false, "prompt":prompt, "format":schema,
            "options":{"temperature":0,"num_ctx":cfg.context_tokens,"num_predict":cfg.output_tokens}}))
        .send().await?;
    let result = limited_json(response, 65536).await?;
    ensure!(
        result.get("done") == Some(&Value::Bool(true)),
        "local generation incomplete"
    );
    let answer = result
        .get("response")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .context("local model returned empty output")?;
    let safe = structured_answer(answer)?;
    store.conn()?.execute(
        "INSERT OR REPLACE INTO answers VALUES(?,?)",
        params![key, seal(&safe)?],
    )?;
    Ok(safe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    #[test]
    fn local_review_rejects_cloud_models_and_unstructured_claims() {
        assert!(Config::default().validate().is_ok());
        assert!(
            Config {
                model: "example:cloud".into(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                context_tokens: 1024,
                output_tokens: 1024,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            structured_answer(
                r#"{"applicability":"test","remediation_check":"test","verified":true}"#
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn pre_cancelled_review_consumes_no_budget() {
        let dir = tempfile::tempdir().unwrap();
        let db = Store::init(dir.path().join("ai.sqlite")).unwrap();
        db.set("budget", &1u32).unwrap();
        let issue = Issue {
            url: None,
            rule: "HDR-001".into(),
            title: String::new(),
            severity: "Info".into(),
            evidence: String::new(),
            fix: String::new(),
            line: 0,
        };
        assert!(
            explain_controlled(db.clone(), issue, Arc::new(AtomicBool::new(true)))
                .await
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );
        assert_eq!(used(&db).unwrap(), 0);
    }
    #[tokio::test]
    async fn local_protocol_enforces_budget_redaction_and_cache() {
        let temp = tempfile::tempdir().unwrap();
        let db = Store::init(temp.path().join("ai.sqlite")).unwrap();
        db.set("budget", &1u32).unwrap();
        let sock = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for (endpoint, body) in [
                ("/api/show", r#"{"details":{"format":"gguf"}}"#),
                (
                    "/api/generate",
                    r#"{"done":true,"response":"{\"applicability\":\"Review the configured policy.\",\"remediation_check\":\"Check the setting.\"}"}"#,
                ),
            ] {
                let (mut peer, _) = sock.accept().unwrap();
                let mut frame = Vec::new();
                let mut buf = [0; 1024];
                loop {
                    let n = peer.read(&mut buf).unwrap();
                    assert!(n > 0);
                    frame.extend_from_slice(&buf[..n]);
                    if let Some(pos) = frame.windows(4).position(|b| b == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&frame[..pos]).to_lowercase();
                        let len: usize = headers
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .unwrap()
                            .parse()
                            .unwrap();
                        if frame.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8(frame).unwrap();
                assert!(req.starts_with(&format!("POST {endpoint} ")));
                assert!(!req.contains("private-evidence-marker"));
                if endpoint.ends_with("generate") {
                    assert!(req.contains("num_predict"));
                }
                write!(peer,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
            }
        });
        let mut i = Issue {
            url: None,
            rule: "TEST".into(),
            severity: "Low".into(),
            title: "Review configuration".into(),
            fix: "Check the setting".into(),
            evidence: "private-evidence-marker".into(),
            line: 7,
        };
        assert_eq!(
            explain_at(db.clone(), i.clone(), port).await.unwrap(),
            "Applicability · Review the configured policy.\nRemediation check · Check the setting."
        );
        server.join().unwrap();
        assert!(explain_at(db.clone(), i.clone(), port).await.is_ok());
        assert_eq!(used(&db).unwrap(), 1);
        i.rule = "SECOND".into();
        assert!(
            explain_at(db.clone(), i, port)
                .await
                .unwrap_err()
                .to_string()
                .contains("exhausted")
        );
    }
    #[test]
    fn reservations_are_atomic_and_rate_limited() {
        let temp = tempfile::tempdir().unwrap();
        let db = Store::init(temp.path().join("limit.sqlite")).unwrap();
        db.set("budget", &5u32).unwrap();
        let jobs = (0..5)
            .map(|_| {
                let db = db.clone();
                std::thread::spawn(move || reserve(&db, "test").is_ok())
            })
            .collect::<Vec<_>>();
        let count = jobs
            .into_iter()
            .map(|j| j.join().unwrap() as u32)
            .sum::<u32>();
        assert_eq!(count, 1);
        assert_eq!(used(&db).unwrap(), 1);
    }
}
