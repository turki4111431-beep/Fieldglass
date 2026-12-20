use sha2::{Digest, Sha256};
use std::fs;
fn main() {
    println!("cargo:rerun-if-changed=website.rc");
    embed_resource::compile_for("website.rc", ["fieldglass"], embed_resource::NONE)
        .manifest_required()
        .expect("website dialog resource");
    println!("cargo:rustc-link-arg-bin=fieldglass=/MANIFEST:EMBED");
    println!("cargo:rerun-if-changed=app.manifest");
    println!(
        "cargo:rustc-link-arg-bin=fieldglass=/MANIFESTINPUT:{}/app.manifest",
        env!("CARGO_MANIFEST_DIR")
    );
    println!("cargo:rustc-link-arg-bins=/Brepro");
    // Changes to parser rules or embedded advisories invalidate cached analysis.
    let mut h = Sha256::new();
    for file in [
        "Cargo.lock",
        "Cargo.toml",
        "src/store.rs",
        "src/saved.rs",
        "src/scope.rs",
        "src/profile.rs",
        "src/content.rs",
        "src/capture_body.rs",
        "src/representation.rs",
        "src/quality.rs",
        "src/evidence.rs",
        "src/assessment.rs",
        "src/reproduction.rs",
        "src/source.rs",
        "src/semantic.rs",
        "src/sessions.rs",
        "src/analyze.rs",
        "src/privacy.rs",
        "src/credentials.rs",
        "src/imports.rs",
        "src/har.rs",
        "src/model.rs",
        "src/rules.rs",
        "src/analyzers.rs",
        "src/analyzers/gitleaks.rs",
        "src/offline.rs",
        "data/offline-tools.json",
        "data/gitleaks-rule-ids.txt",
        "data/advisories.json",
        "data/advisory-snapshot.json",
    ] {
        println!("cargo:rerun-if-changed={file}");
        h.update(file.as_bytes());
        h.update(Sha256::digest(fs::read(file).unwrap()));
    }
    println!("cargo:rustc-env=FIELDGLASS_ENGINE_HASH={:x}", h.finalize());
}
