use fieldglass::{
    analyze::artifact,
    model::Snapshot,
    rules::Pack,
    store::Store,
    website::{page_url, review},
};
use std::{
    io::{Read, Write},
    net::TcpListener,
};
use tempfile::tempdir;

#[tokio::test]
async fn errors_and_rejected_cookies_are_visible_without_disclosing_values() {
    let (_,_,s,_)=fixture("HTTP/1.1 503 Unavailable\r\nSet-Cookie: session=private-marker; SameSite=None\r\nSet-Cookie: __Host-session=another-private-marker; Secure; Domain=example.org; Path=/\r\nContent-Length: 0\r\n\r\n").await;
    let rules = s
        .findings()
        .into_iter()
        .map(|(_, i)| i.rule.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        rules,
        std::collections::BTreeSet::from(["HTTP-001", "HDR-004", "HDR-005"])
    );
    assert!(
        !serde_json::to_string(&s)
            .unwrap()
            .contains("private-marker")
    );
}
#[tokio::test]
async fn conforming_page_has_an_explicit_clean_result() {
    let (_,_,s,_)=fixture("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: __Host-session=hidden; Path=/; Secure; SameSite=None\r\nContent-Length: 0\r\n\r\n").await;
    assert!(s.findings().is_empty());
    assert!(
        s.assets[0]
            .result
            .notes
            .first()
            .unwrap()
            .contains("Reviewed")
    );
}

#[test]
fn url_approval_is_for_one_page_without_credentials_or_query() {
    assert_eq!(
        page_url("Example.com/settings?token=hidden#tab")
            .unwrap()
            .as_str(),
        "https://example.com/settings"
    );
    for value in [
        "",
        "file:///x",
        "ftp://test.example",
        "https://u:p@test.example/",
        "https://first.example/ https://second.example/",
    ] {
        assert!(page_url(value).is_err(), "{value}");
    }
}

async fn fixture(response: &str) -> (tempfile::TempDir, Store, Snapshot, i64) {
    let dir = tempdir().unwrap();
    let db = Store::init(dir.path().join("review.sqlite")).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let u = page_url(&format!(
        "http://{}/settings?secret=test",
        socket.local_addr().unwrap()
    ))
    .unwrap();
    let response = response.to_owned();
    let server = std::thread::spawn(move || {
        let (mut peer, _) = socket.accept().unwrap();
        let mut buf = [0; 2048];
        let n = peer.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]);
        assert!(request.starts_with("HEAD /settings HTTP/1.1"));
        assert!(!request.contains("secret="));
        assert!(!request.to_lowercase().contains("authorization:"));
        peer.write_all(response.as_bytes()).unwrap();
    });
    let id = review(db.clone(), u.clone()).await.unwrap();
    server.join().unwrap();
    let run = db.history(id).unwrap().remove(0);
    let snap = db.snapshot(id, run.id).unwrap();
    assert!(
        review(db.clone(), u)
            .await
            .unwrap_err()
            .to_string()
            .contains("minute")
    );
    (dir, db, snap, id)
}
#[tokio::test]
async fn website_results_are_saved_reopenable_and_reportable() {
    let (_d, db, snap, id) =
        fixture("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n").await;
    assert_eq!(snap.findings().len(), 2);
    for (a, i) in snap.findings() {
        assert_eq!(i.url.as_deref(), Some(a.path.as_str()));
        assert!(a.path.ends_with("/settings"));
        assert!(!i.fix.is_empty());
    }
    let project = db.projects().unwrap().remove(0);
    assert!(project.website.unwrap().ends_with("/settings"));
    let r = db.history(id).unwrap().remove(0);
    let report = fieldglass::report::html(&project.name, &r, &snap);
    assert!(
        report.contains("Website response-header review")
            && report.contains("HDR-001")
            && !report.contains("secret=")
    );
    assert!(db.scan(id).is_err()); // offline rescans never initiate a network request
}
#[tokio::test]
async fn blocked_redirect_and_non_html_are_distinguishable_from_passes() {
    for (status, extra, expected) in [
        (
            "302 Found",
            "Location: http://127.0.0.1:1/never\r\n",
            "Redirect",
        ),
        ("405 Method Not Allowed", "", "HEAD"),
        ("200 OK", "Content-Type: application/json\r\n", "skipped"),
    ] {
        let (_, _, s, _) = fixture(&format!(
            "HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\n\r\n"
        ))
        .await;
        assert!(s.findings().is_empty());
        assert!(s.assets[0].result.notes.first().unwrap().contains(expected));
    }
}
#[test]
fn captured_mime_type_and_explicit_hsts_removal_have_url_evidence() {
    let har = serde_json::json!({"log":{"entries":[{"request":{"url":"https://app.example/account?secret=test","method":"GET"},"response":{"status":200,"content":{"mimeType":"text/html"},"headers":[{"name":"Strict-Transport-Security","value":"max-age=0"},{"name":"X-Content-Type-Options","value":"nosniff"}]}}]}});
    let a = artifact("review.har", "HAR", &har.to_string(), &Pack::default());
    assert_eq!(a.issues.len(), 2);
    assert!(a.issues.iter().any(|i| i.rule == "HDR-003"));
    assert!(
        a.issues
            .iter()
            .all(|i| i.url.as_deref() == Some("https://app.example/account"))
    );
}
