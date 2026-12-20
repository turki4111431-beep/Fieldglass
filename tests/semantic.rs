use fieldglass::{
    profile::{Profile, ScanOptions},
    store::Store,
};
use std::fs;

#[test]
fn quality_links_resolved_imports_and_reports_unsupported_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let scope = tmp.path().join("modules");
    fs::create_dir(&scope).unwrap();
    let sources = [
        (
            "browser.js",
            "export function source() { return location.hash; }",
        ),
        (
            "fixed.ts",
            "export function source() { return 'static text'; }",
        ),
        (
            "a.js",
            "import { source as read } from './browser.js'; const alias = read; const value = alias(); box['innerHTML'] = value;",
        ),
        (
            "benign.js",
            "import { source } from './fixed'; box.innerHTML = source();",
        ),
        (
            "guarded.js",
            "import { source } from './browser'; if (false) { box.innerHTML = source(); }",
        ),
        (
            "unknown.js",
            "import { source } from './browser'; if (enabled) { box.innerHTML = source(); }",
        ),
        (
            "absent.js",
            "import { source } from './does-not-exist'; box.innerHTML = source();",
        ),
        (
            "sanitized.js",
            "import { source } from './browser'; box.innerHTML = DOMPurify.sanitize(source());",
        ),
        (
            "shadowed.js",
            "import { source } from './browser'; if (true) { const source = () => 'safe'; box.innerHTML = source(); }",
        ),
        (
            "dual.js",
            "export function source() { return location.hash; }",
        ),
        ("dual.ts", "export function source() { return 'safe'; }"),
        (
            "ambiguous.js",
            "import { source } from './dual'; box.innerHTML = source();",
        ),
        (
            "global-shadow.js",
            "const location = {hash:'safe'}; export function source() { return location.hash; }",
        ),
        (
            "shadow-global-user.js",
            "import { source } from './global-shadow'; box.innerHTML=source();",
        ),
    ];
    for (name, source) in sources {
        fs::write(scope.join(name), source).unwrap();
    }
    let store = Store::init(tmp.path().join("state.sqlite")).unwrap();
    let project = store.permit(&scope).unwrap();
    assert!(store.scan(project).unwrap().findings().is_empty());
    store
        .set(
            "analysis",
            &ScanOptions {
                profile: Profile::MaximumQuality,
                ..Default::default()
            },
        )
        .unwrap();
    let snap = store.scan(project).unwrap();
    let observed = snap.findings();
    assert_eq!(observed.len(), 1, "{observed:?}");
    let (asset, issue) = observed[0];
    assert_eq!((&*asset.path, &*issue.rule), ("a.js", "DOM-002"));
    assert!(issue.evidence.contains("browser.js"));
    for name in [
        "ambiguous.js",
        "absent.js",
        "unknown.js",
        "shadowed.js",
        "shadow-global-user.js",
    ] {
        let a = snap.assets.iter().find(|a| a.path == name).unwrap();
        assert!(a.result.incomplete, "{name}");
    }
    for name in ["benign.js", "guarded.js", "sanitized.js"] {
        let a = snap.assets.iter().find(|a| a.path == name).unwrap();
        assert!(!a.result.incomplete && a.result.issues.is_empty(), "{name}");
    }
    let replay = store.scan(project).unwrap();
    assert_eq!(snap.keys(), replay.keys());
    assert_eq!(replay.cached, sources.len());
}
