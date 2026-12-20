use anyhow::{Context, Result, bail};
use fieldglass::{model::utc, report, store::Store};
use std::path::{Path, PathBuf};
fn main() {
    if let Err(e) = run() {
        eprintln!("{e:#}");
        std::process::exit(1)
    }
}
fn run() -> Result<()> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        println!(
            "Fieldglass offline artifact review\n\nfieldglass-cli [--db PATH] COMMAND\n\n  authorize ABSOLUTE_FOLDER    Record explicit folder scope\n  import ABSOLUTE_FILE         Analyze only this local file\n  projects                     List approved projects\n  scan PROJECT_ID [--force]    Analyze local scoped files\n  profile standard|quality      Choose an offline analysis profile\n  configure OPTIONS.json        Set profile, body_mib, workspace_mib, observations, origins\n  advisories                    Show bundled advisory provenance\n  ai-models                     List installed local model choices\n  ai-config OPTIONS.json        Set model, context_tokens, output_tokens\n  review-template PROJECT RUN FINDING_ID NEW_JSON_FILE\n  review PROJECT RUN FILE.json  Store an operator review with supporting evidence\n  sessions PROJECT RUN PLAN.json Compare authorized captures offline\n  history PROJECT_ID           List stored runs\n  zap PROJECT_ID               Analyze an approved HAR using offline ZAP\n  gitleaks PROJECT_ID          Audit an approved source file or folder offline\n  quality ABSOLUTE_HAR         Inspect capture completeness before analysis\n  export PROJECT_ID RUN_ID NEW_HTML_FILE\n  export-json PROJECT_ID RUN_ID NEW_JSON_FILE\n  revoke PROJECT_ID            Revoke future access\n  rules FILE.json              Install a declarative rule pack"
        );
        return Ok(());
    }
    let db = if args.first().is_some_and(|s| s == "--db") {
        anyhow::ensure!(args.len() >= 3, "--db requires a path and command");
        args.remove(0);
        PathBuf::from(args.remove(0))
    } else {
        Store::default_path()?
    };
    let store = Store::init(db)?;
    let arg = |i: usize| args.get(i).map(String::as_str).context("missing argument");
    let id = || -> Result<i64> { Ok(arg(1)?.parse()?) };
    match arg(0)? {
        "authorize" => println!("Approved project {}", store.permit(Path::new(arg(1)?))?),
        "import" => {
            let id = store.permit_file(Path::new(arg(1)?))?;
            let s = store.scan(id)?;
            println!(
                "{} · Project {id} · {} artifacts · {} observations",
                s.status(),
                s.assets.len(),
                s.findings().len()
            );
            if let Some(c) = s.request_summary() {
                println!("Requests · {c}");
            }
            if s.status() == "Incomplete analysis" {
                bail!(
                    "Import saved with incomplete coverage. Inspect the saved run for diagnostics."
                );
            }
        }
        "projects" => {
            for p in store.projects()? {
                println!("{}\t{}\t{}", p.id, p.name, p.location());
            }
        }
        "advisories" => println!(
            "{}",
            serde_json::to_string_pretty(fieldglass::imports::advisory_snapshot()?)?
        ),
        "ai-models" => {
            let models = tokio::runtime::Runtime::new()?.block_on(fieldglass::ai::models())?;
            println!("{}", serde_json::to_string_pretty(&models)?);
        }
        "ai-config" => {
            let file = Path::new(arg(1)?);
            let cfg: fieldglass::ai::Config = fieldglass::scope::options(file)?;
            cfg.validate()?;
            store.set("ai_config", &cfg)?;
        }
        "configure" => {
            let p = Path::new(arg(1)?);
            let options: fieldglass::profile::ScanOptions = fieldglass::scope::options(p)?;
            options.validate()?;
            store.set("analysis", &options)?;
        }
        "profile" => {
            use fieldglass::profile::{Profile, ScanOptions};
            let mut o = store.setting::<ScanOptions>("analysis")?;
            o.profile = match arg(1)? {
                "quality" => Profile::MaximumQuality,
                "standard" => Profile::Standard,
                _ => bail!("Use standard or quality"),
            };
            store.set("analysis", &o)?;
            println!("Offline profile · {}", o.label());
        }
        "review-template" => {
            let project = id()?;
            let run = arg(2)?.parse()?;
            report::export(
                &store,
                project,
                run,
                report::Export::Form(arg(3)?.into()),
                Path::new(arg(4)?),
            )?;
        }
        "review" => {
            let p = Path::new(arg(3)?);
            store.review_finding(id()?, arg(2)?.parse()?, p)?;
            println!("Review decision saved");
        }
        "sessions" => {
            let snapshot = store.snapshot(id()?, arg(2)?.parse()?)?;
            let result = fieldglass::sessions::compare(&snapshot, Path::new(arg(3)?))?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        "zap" | "gitleaks" => {
            let tool = if arg(0)? == "zap" {
                fieldglass::analyzers::Tool::Zap
            } else {
                fieldglass::analyzers::Tool::Gitleaks
            };
            let s = store.scan_tool(id()?, tool, &std::sync::atomic::AtomicBool::new(false))?;
            println!("{}", serde_json::to_string_pretty(&s)?);
            if let Some(error) = s.zap_failure {
                bail!("{error}");
            }
        }
        "scan" => {
            anyhow::ensure!(
                args.len() == 2 || (args.len() == 3 && arg(2)? == "--force"),
                "Use scan PROJECT_ID [--force]"
            );
            let s = store.scan_controlled(
                id()?,
                args.len() == 3,
                &std::sync::atomic::AtomicBool::new(false),
            )?;
            println!("{}", serde_json::to_string_pretty(&s)?);
            if s.status() == "Incomplete analysis" {
                bail!("Scan saved with incomplete coverage.");
            }
        }
        "history" => {
            for r in store.history(id()?)? {
                println!(
                    "{}\t{}\t{} files\t{} observations\t{:.2} ms\t{}",
                    r.id,
                    utc(r.at),
                    r.files,
                    r.findings,
                    r.us as f64 / 1000.,
                    r.coverage_status
                )
            }
        }
        "quality" => {
            let (q, complete) = store.capture_quality(Path::new(arg(1)?))?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"enumerated":complete,"capture_quality":q,"guidance":q.guidance(),"rules_executed":false})
                )?
            );
            anyhow::ensure!(complete, "HAR preflight is incomplete.");
        }
        "export" | "export-json" => {
            let pid = id()?;
            let rid = arg(2)?.parse()?;
            let format = if arg(0)? == "export-json" {
                report::Export::Json
            } else {
                report::Export::Html
            };
            report::export(&store, pid, rid, format, Path::new(arg(3)?))?;
        }
        "revoke" => store.revoke(id()?)?,
        "rules" => {
            let pack = fieldglass::rules::Pack::read(Path::new(arg(1)?))?;
            store.set("rules", &pack)?;
            println!("Installed {} rules", pack.rules.len())
        }
        _ => bail!("unknown command; use --help"),
    }
    Ok(())
}
