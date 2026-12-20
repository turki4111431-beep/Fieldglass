use fieldglass::{analyze::artifact, model::Snapshot, privacy, report, rules::Pack, store::Store};
use serde_json::json;
use std::{fs, path::PathBuf};
use tempfile::{TempDir, tempdir};
fn project() -> (TempDir, Store, PathBuf, i64) {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("scope");
    fs::create_dir(&root).unwrap();
    let db = Store::init(tmp.path().join("store.sqlite")).unwrap();
    let id = db.permit(&root).unwrap();
    (tmp, db, root, id)
}
fn check(kind: &str, source: &str) -> fieldglass::model::Analysis {
    artifact("input", kind, source, &Pack::default())
}
#[test]
fn credential_and_url_privacy() {
    let fake = format!("ghp_{}", "Q".repeat(36));
    let s = format!("const key = '{fake}';");
    let a = check("JS", &s);
    assert_eq!(a.issues.len(), 1);
    assert!(!serde_json::to_string(&a).unwrap().contains(&fake));
    assert_eq!(
        privacy::route("https://name:secret@sample.example/reset/hidden?access=secret#hidden")
            .unwrap(),
        "https://sample.example/reset/{redacted}"
    );
    assert!(privacy::route("file:///private").is_none());
}
#[test]
fn ast_respects_types_and_sanitizer() {
    let a = check(
        "TS",
        "function render(x:HTMLElement){const v:string=location.hash;x.innerHTML=v;x.innerHTML=sanitize(v);fetch('/account',{method:'POST'});}",
    );
    assert_eq!(a.issues.len(), 1);
    assert_eq!(a.edges.first().unwrap().method, "POST");
    assert_eq!(a.symbols.first().unwrap().1, "render");
    assert!(!check("JS", "function {").notes.is_empty());
    assert!(check("JS", "/* fetch('/api') */").edges.is_empty());
}
#[test]
fn handles_tsx_and_explicit_auth_configuration() {
    let a = check(
        "TSX",
        "const el=<aside/>;jwt.verify(t,k,{ignoreExpiration:true});",
    );
    assert_eq!(a.issues.first().unwrap().rule, "AUTH-001");
    assert!(
        check("JS", "jwt.verify(t,k,{ignoreExpiration:false});")
            .issues
            .is_empty()
    );
}
#[test]
fn map_reviews_only_embedded_sources() {
    let a=check("MAP",&json!({"version":3,"sources":["../../external.js","x.ts"],"sourcesContent":[null,"const q=location.hash;box.innerHTML=q;"]}).to_string());
    assert_eq!(a.issues.len(), 1);
    assert!(
        a.issues
            .first()
            .unwrap()
            .evidence
            .starts_with("Embedded source [1]")
    );
    assert!(a.notes.first().unwrap().contains("1 embedded"));
}
fn har() -> String {
    json!({"log":{"entries":[{"request":{"method":"GET","url":"https://example.test/dashboard?secret=hide"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"},{"name":"Set-Cookie","value":"sid=hide"}],"content":{"text":"private body"}}}]}}).to_string()
}
#[test]
fn burp_and_har_correlate_and_deduplicate() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let (_t, db, p, id) = project();
    fs::write(p.join("sample.har"), har()).unwrap();
    let response = STANDARD.encode(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: hide\r\n\r\nprivate body",
    );
    fs::write(p.join("export.xml"),format!("<items><item><url>https://example.test/dashboard</url><method>GET</method><response base64='true'>{response}</response></item></items>")).unwrap();
    let s = db.scan(id).unwrap();
    assert_eq!(s.findings().len(), 2);
    let (a, i) = s.findings()[0];
    assert_eq!(s.locations(a, i).len(), 2);
    let json = serde_json::to_string(&s).unwrap();
    assert!(!json.contains("private body") && !json.contains("hide"));
    assert_eq!(s.route_count(), 1);
}
#[test]
fn privacy_rejects_external_xml_entities() {
    let a = check(
        "XML",
        "<!DOCTYPE items [<!ENTITY x SYSTEM 'file:///secret'>]><items/>",
    );
    assert!(a.notes.iter().any(|n| n.contains("entity")));
    assert!(a.edges.is_empty());
}
#[test]
fn schema_inheritance_and_explicit_public_routes() {
    let a = check(
        "JSON",
        r#"{"openapi":"3.1.0","security":[{"token":[]}],"paths":{"/private":{"get":{}},"/public":{"get":{"security":[]}}}}"#,
    );
    assert_eq!(a.issues.len(), 1);
    assert_eq!(a.edges.len(), 2);
}
#[test]
fn exact_advisory_ranges_are_enforced() {
    for (version, expected) in [
        ("0.2.3", true),
        ("0.2.4", false),
        ("0.9.0", false),
        ("1.2.5", true),
        ("1.2.6", false),
    ] {
        let a = check(
            "NPM",
            &json!({"dependencies":{"minimist":{"version":version}}}).to_string(),
        );
        assert_eq!(
            a.issues.iter().any(|i| i.rule == "GHSA-xvch-5gv4-984h"),
            expected
        );
    }
}
#[test]
fn authorization_cache_history_and_revocation() {
    let (_t, db, p, id) = project();
    assert!(db.scan(99).is_err());
    assert!(db.permit(std::path::Path::new(".")).is_err());
    fs::write(p.join("x.ts"), "const n=location.hash;el.innerHTML=n;").unwrap();
    assert_eq!(db.scan(id).unwrap().parsed, 1);
    let warm = db.scan(id).unwrap();
    assert_eq!(warm.cached, 1);
    assert!(warm.added.is_empty());
    fs::write(p.join("x.ts"), "\nconst n=location.hash;el.innerHTML=n;").unwrap();
    let moved = db.scan(id).unwrap();
    assert!(moved.added.is_empty() && moved.removed.is_empty());
    fs::remove_file(p.join("x.ts")).unwrap();
    let s = db.scan(id).unwrap();
    assert_eq!(s.removed.len(), 1);
    let reopened = Store::init(db.path.clone()).unwrap();
    let runs = reopened.history(id).unwrap();
    assert_eq!(runs.len(), 4);
    assert_eq!(
        reopened
            .snapshot(id, runs.last().unwrap().id)
            .unwrap()
            .findings()
            .len(),
        1
    );
    db.revoke(id).unwrap();
    assert!(db.scan(id).is_err());
    assert!(db.projects().unwrap().is_empty());
}
#[test]
fn secure_storage_and_skipped_files() {
    let (_t, db, p, id) = project();
    fs::write(p.join("private-marker.ts"), "fetch('/private-route')").unwrap();
    fs::write(p.join("binary.ts"), [0xff, 0xfe]).unwrap();
    let s = db.scan(id).unwrap();
    assert_eq!(s.skipped.len(), 1);
    let raw: Vec<u8> = db
        .conn()
        .unwrap()
        .query_row("SELECT snapshot FROM runs LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert!(!raw.windows(13).any(|w| w == b"private-route"));
    assert!(serde_json::from_slice::<Snapshot>(&raw).is_err());
}
#[test]
fn hardlinks_cannot_import_foreign_files() {
    let (t, db, p, id) = project();
    let src = t.path().join("outside.js");
    fs::write(&src, "fetch('/private')").unwrap();
    fs::hard_link(src, p.join("linked.js")).unwrap();
    let s = db.scan(id).unwrap();
    assert!(s.assets.is_empty());
    assert_eq!(s.skipped.len(), 1);
}
#[test]
fn extensions_invalidate_cache_and_respect_filename() {
    let (_t, db, p, id) = project();
    for name in ["service.json", "other.json"] {
        fs::write(p.join(name), r#"{"production":{"debug":true}}"#).unwrap();
    }
    assert!(db.scan(id).unwrap().findings().is_empty());
    let pack = Pack::parse(include_bytes!("../data/example-rule-pack.json")).unwrap();
    db.set("rules", &pack).unwrap();
    let s = db.scan(id).unwrap();
    assert_eq!(s.parsed, 2);
    assert_eq!(s.findings().len(), 1);
    assert_eq!(s.findings()[0].0.path, "service.json");
    assert!(Pack::parse(br#"{"rules":[],"command":"external"}"#).is_err());
}
#[test]
fn safe_self_contained_export() {
    let (t, db, p, id) = project();
    fs::write(p.join("x.har"), har()).unwrap();
    let s = db.scan(id).unwrap();
    let r = db.history(id).unwrap().remove(0);
    let html = report::html("Demo <script>", &r, &s);
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("secret=hide"));
    assert!(html.contains("HDR-001"));
    let file = t.path().join("out.html");
    report::write_new(&file, &html).unwrap();
    assert!(report::write_new(&file, "new").is_err());
}
#[tokio::test]
async fn disabled_ai_spends_nothing() {
    let (_t, db, _, _) = project();
    let issue = check("JS", "node.innerHTML=location.hash")
        .issues
        .into_iter()
        .next()
        .unwrap();
    assert!(
        fieldglass::ai::explain(db.clone(), issue)
            .await
            .unwrap_err()
            .to_string()
            .contains("budget")
    );
    assert_eq!(fieldglass::ai::used(&db).unwrap(), 0);
}
#[tokio::test]
async fn approved_local_header_check_uses_only_head_and_throttles() {
    use fieldglass::headers::{approved_head, loopback_origin, recent};
    use std::io::{Read, Write};
    for u in [
        "http://example.com",
        "http://localhost",
        "ftp://127.0.0.1",
        "http://user@127.0.0.1",
    ] {
        assert!(loopback_origin(u).is_none());
    }
    let (_t, db, p, id) = project();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    fs::write(
        p.join("local.js"),
        format!("fetch('{origin}/private?x=hidden')"),
    )
    .unwrap();
    db.scan(id).unwrap();
    let rid = db.history(id).unwrap()[0].id;
    assert!(
        approved_head(db.clone(), id, rid, "http://127.0.0.1:1".into())
            .await
            .is_err()
    );
    let server = std::thread::spawn(move || {
        let (mut stream, _) = socket.accept().unwrap();
        let mut buf = [0; 2048];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]);
        assert!(request.starts_with("HEAD / HTTP/1.1"));
        assert!(!request.contains("private"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let record = approved_head(db.clone(), id, rid, origin.clone())
        .await
        .unwrap();
    server.join().unwrap();
    assert_eq!(record.analysis.issues.len(), 2);
    assert_eq!(recent(&db, id).unwrap().len(), 1);
    assert!(
        approved_head(db.clone(), id, rid, origin)
            .await
            .unwrap_err()
            .to_string()
            .contains("minute")
    );
}
#[test]
fn single_file_import_is_persistent_and_excludes_neighbors() {
    let (_t, db, p, _) = project();
    let selected = p.join("review.har");
    fs::write(&selected, har()).unwrap();
    fs::write(p.join("other.js"), "box.innerHTML=location.search;").unwrap();
    let id = db.permit_file(&selected).unwrap();
    let result = db.scan(id).unwrap();
    assert_eq!(result.assets.len(), 1);
    assert_eq!(result.assets[0].path, "review.har");
    assert_eq!(result.findings().len(), 2);
    let reopened = Store::init(db.path.clone()).unwrap();
    assert_eq!(reopened.scan(id).unwrap().cached, 1);
    assert_eq!(
        reopened
            .projects()
            .unwrap()
            .iter()
            .find(|p| p.id == id)
            .unwrap()
            .name,
        "review.har"
    );
    assert_eq!(fieldglass::ai::used(&db).unwrap(), 0);
    assert_eq!(db.setting::<u32>("budget").unwrap(), 0);
    reopened.revoke(id).unwrap();
    assert!(db.scan(id).is_err());
}
#[test]
fn replacing_an_approved_file_with_a_directory_denies_the_scan() {
    let (_t, db, p, _) = project();
    let path = p.join("capture.har");
    fs::write(&path, har()).unwrap();
    let id = db.permit_file(&path).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("neighbor.js"), "fetch('/sibling');").unwrap();
    assert!(db.scan(id).is_err());
    assert!(db.history(id).unwrap().is_empty());
}
