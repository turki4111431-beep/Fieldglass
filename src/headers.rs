use crate::{
    model::Analysis,
    store::Store,
    vault::{open, seal},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, time::Duration};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub origin: String,
    #[serde(default)]
    pub page: Option<String>,
    pub status: u16,
    pub analysis: Analysis,
}
pub fn loopback_origin(route: &str) -> Option<String> {
    let u = url::Url::parse(route).ok()?;
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some()
    {
        return None;
    }
    let host = u
        .host_str()?
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()?;
    if !host.is_loopback() {
        return None;
    }
    Some(u.origin().ascii_serialization())
}
pub fn recent(store: &Store, id: i64) -> Result<Vec<(i64, Check)>> {
    let c = store.conn()?;
    let mut q=c.prepare("SELECT at,value FROM header_checks WHERE project=? AND value IS NOT NULL AND EXISTS(SELECT 1 FROM projects WHERE id=header_checks.project AND approved=1) ORDER BY id DESC LIMIT 10")?;
    let rows = q.query_map([id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    rows.map(|item| {
        let (at, v) = item?;
        Ok((at, open(v)?))
    })
    .collect()
}
pub async fn approved_head(store: Store, project: i64, run: i64, origin: String) -> Result<Check> {
    ensure!(
        loopback_origin(&origin).as_ref() == Some(&origin),
        "only numeric loopback origins are supported"
    );
    let reservation = {
        let mut c = store.conn()?;
        let t = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let snap = Store::read_snapshot(&t, project, run)?;
        ensure!(
            snap.assets.iter().any(|a| a
                .result
                .edges
                .iter()
                .any(|e| loopback_origin(&e.route).as_ref() == Some(&origin))),
            "origin absent from the selected snapshot"
        );
        let recent: bool = t.query_row(
            "SELECT EXISTS(SELECT 1 FROM header_checks WHERE at>unixepoch()-60)",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            !recent,
            "a single local header check is permitted per minute"
        );
        t.execute("INSERT INTO header_checks(project) VALUES(?)", [project])?;
        let row = t.last_insert_rowid();
        t.commit()?;
        row
    };
    let url = format!("{origin}/");
    let client = reqwest::Client::builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()?;
    let response = client
        .head(&url)
        .send()
        .await
        .context("local header request failed")?;
    let status = response.status().as_u16();
    let mut fields = Vec::new();
    for key in [
        "content-type",
        "content-security-policy",
        "x-content-type-options",
        "strict-transport-security",
        "set-cookie",
    ] {
        for h in response.headers().get_all(key) {
            fields.push((
                key.to_owned(),
                h.as_bytes().iter().map(|b| char::from(*b)).collect(),
            ));
        }
    }
    let mut analysis = Analysis::default();
    crate::imports::captured("HEAD", &url, status as u64, &fields, &mut analysis);
    let check = Check {
        origin,
        page: Some(url),
        status,
        analysis,
    };
    let updated=store.conn()?.execute("UPDATE header_checks SET value=? WHERE id=? AND EXISTS(SELECT 1 FROM projects WHERE id=? AND approved=1)",params![seal(&check)?,reservation,project])?;
    ensure!(updated == 1, "Authorization was revoked during the check");
    Ok(check)
}
