use crate::{ai, example, model::*, report, rules::Pack, store::Store, ui::*};
use anyhow::{Context as _, Result};
use gpui::*;
use std::{path::PathBuf, sync::Arc};
use tokio::runtime::Runtime;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Overview,
    Websites,
    Projects,
    Assets,
    Source,
    Api,
    Findings,
    Evidence,
    Graph,
    History,
    Reports,
    Performance,
    Budget,
}
impl Page {
    pub const ALL: [Self; 13] = [
        Self::Overview,
        Self::Websites,
        Self::Projects,
        Self::Assets,
        Self::Source,
        Self::Api,
        Self::Findings,
        Self::Evidence,
        Self::Graph,
        Self::History,
        Self::Reports,
        Self::Performance,
        Self::Budget,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Websites => "Website review",
            Self::Projects => "Projects",
            Self::Assets => "Asset explorer",
            Self::Source => "JavaScript explorer",
            Self::Api => "API explorer",
            Self::Findings => "Security findings",
            Self::Evidence => "Evidence viewer",
            Self::Graph => "Relationships",
            Self::History => "Analysis history",
            Self::Reports => "Report generator",
            Self::Performance => "Performance",
            Self::Budget => "AI budget",
        }
    }
    fn icon(self) -> &'static str {
        match self {
            Self::Overview => "◫",
            Self::Websites => "◎",
            Self::Projects => "▤",
            Self::Assets => "◇",
            Self::Source => "‹›",
            Self::Api => "⇄",
            Self::Findings => "△",
            Self::Evidence => "≡",
            Self::Graph => "⌘",
            Self::History => "◷",
            Self::Reports => "▧",
            Self::Performance => "∿",
            Self::Budget => "◎",
        }
    }
}
#[derive(Clone)]
pub enum Action {
    Nav(Page),
    Choose,
    ChooseFile,
    Preflight,
    Website,
    MoreTools,
    Sample,
    Approve(PathBuf, bool),
    Switch(i64),
    Scan,
    Force,
    RunTool(crate::analyzers::Tool),
    Cancel,
    SetProfile(crate::profile::Profile),
    BodyBudget(u64),
    Revoke(i64),
    Asset(usize),
    Finding(usize, Option<usize>),
    Run(i64),
    Export,
    ExportJson,
    ReviewTemplate,
    Pack,
    ImportDecision,
    Budget(u32),
    Explain,
    Page(usize),
    Filter(String),
    ConfirmHead(String),
}
pub struct Desktop {
    pub store: Store,
    pub rt: Arc<Runtime>,
    pub projects: Vec<Project>,
    pub project: Option<i64>,
    pub history: Vec<Run>,
    pub run: Option<i64>,
    pub snap: Snapshot,
    pub page: Page,
    pub offset: usize,
    pub asset: Option<usize>,
    pub finding: Option<(usize, Option<usize>)>,
    pub filter: String,
    pub status: String,
    pub busy: bool,
    pub options: crate::profile::ScanOptions,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub site_message: String,
    pub expanded: bool,
    pub checks: Vec<(i64, crate::headers::Check)>,
    pub budget: u32,
    pub spent: u32,
    pub advice: String,
    pub installed: usize,
}
impl Desktop {
    fn new(store: Store, rt: Arc<Runtime>) -> Result<Self> {
        let projects = store.projects()?;
        let initial = projects.first().map(|p| p.id);
        let budget = store.setting("budget")?;
        let spent = ai::used(&store)?;
        let installed = store.setting::<Pack>("rules")?.rules.len();
        let options = store.setting::<crate::profile::ScanOptions>("analysis")?;
        let mut d = Self {
            options,
            cancel: None,
            store,
            rt,
            projects,
            project: None,
            history: vec![],
            run: None,
            snap: Snapshot::default(),
            page: Page::Overview,
            offset: 0,
            asset: None,
            finding: None,
            filter: "All".into(),
            status: "Ready".into(),
            busy: false,
            site_message: String::new(),
            expanded: false,
            checks: vec![],
            budget,
            spent,
            advice: String::new(),
            installed,
        };
        if let Some(id) = initial {
            d.switch(id)?;
        }
        Ok(d)
    }
    pub fn active(&self) -> Option<&Project> {
        self.projects.iter().find(|p| Some(p.id) == self.project)
    }
    pub fn current_run(&self) -> Option<&Run> {
        self.history.iter().find(|r| Some(r.id) == self.run)
    }
    fn switch(&mut self, id: i64) -> Result<()> {
        self.projects = self.store.projects()?;
        let history = self.store.history(id)?;
        let rid = history.first().map(|r| r.id);
        let snap = rid
            .map(|r| self.store.snapshot(id, r))
            .transpose()?
            .unwrap_or_default();
        self.checks = crate::headers::recent(&self.store, id)?;
        self.project = Some(id);
        self.history = history;
        self.run = rid;
        self.snap = snap;
        self.reset();
        Ok(())
    }
    fn reset(&mut self) {
        self.offset = 0;
        self.asset = None;
        self.finding = None;
        self.filter = "All".into();
        self.advice.clear();
    }
    pub(crate) fn selected_occurrence(&self) -> Option<(&crate::model::Asset, &Issue)> {
        let (row, origin) = self.finding.unwrap_or((0, None));
        self.snap.selection(row, origin)
    }
    fn selected_id(&self) -> Result<String> {
        let (a, i) = self
            .selected_occurrence()
            .context("Select a finding in this run")?;
        Ok(crate::evidence::id(a, i))
    }
    fn scan(&mut self, force: bool, cx: &mut Context<Self>) -> Result<()> {
        self.scan_selected(force, None, cx)
    }
    fn scan_selected(
        &mut self,
        force: bool,
        tool: Option<crate::analyzers::Tool>,
        cx: &mut Context<Self>,
    ) -> Result<()> {
        let id = self.project.context("Authorize a project folder first")?;
        let store = self.store.clone();
        self.busy = true;
        self.status = tool.map_or_else(
            || "Reading approved artifacts…".into(),
            |t| format!("Running {} offline…", t.name()),
        );
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.cancel = Some(stop.clone());
        let job = self.rt.spawn_blocking(move || match tool {
            Some(tool) => store.scan_tool(id, tool, &stop),
            None => store.scan_controlled(id, force, &stop),
        });
        cx.spawn(async move |this, cx| {
            let result = job.await.map_err(anyhow::Error::from).and_then(|v| v);
            let _ = this.update(cx, |v, cx| {
                v.busy = false;
                v.cancel = None;
                match result {
                    Ok(s) => {
                        let files = s.assets.len();
                        let hits = s.cached;
                        let status = s.status();
                        match v.switch(id) {
                            Ok(()) => {
                                v.status = if s.zap_failure.is_some() {
                                    "ZAP analysis incomplete · Native Fieldglass results saved"
                                        .into()
                                } else {
                                    format!("{status} · {files} artifacts · {hits} cache hits")
                                }
                            }
                            Err(e) => v.status = e.to_string(),
                        }
                    }
                    Err(e) => v.status = format!("Analysis stopped · {e}"),
                }
                cx.notify();
            });
        })
        .detach();
        Ok(())
    }
    pub fn act(&mut self, act: Action, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy
            && !matches!(
                act,
                Action::Nav(_) | Action::Page(_) | Action::Filter(_) | Action::Cancel
            )
        {
            return;
        }
        if let Err(e) = self.handle(act, w, cx) {
            self.status = format!("{e:#}");
        }
        cx.notify();
    }
    fn confirm_scope(path: PathBuf, file: bool, window: &mut Window, cx: &mut Context<Self>) {
        let title = if file {
            "Analyze this file?"
        } else {
            "Analyze this folder?"
        };
        let detail = if file {
            format!(
                "Authorize local analysis of this file only.\n\n{}",
                path.display()
            )
        } else {
            format!(
                "Authorize local analysis of supported files in this folder and its subfolders.\n\n{}",
                path.display()
            )
        };
        let confirm = window.prompt(
            PromptLevel::Info,
            title,
            Some(&detail),
            &["Cancel", "Authorize and analyze"],
            cx,
        );
        let handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            if confirm.await.ok() == Some(1) {
                let _ = handle.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |view, cx| {
                        view.act(Action::Approve(path, file), window, cx)
                    });
                });
            }
        })
        .detach();
    }
    fn handle(&mut self, act: Action, w: &mut Window, cx: &mut Context<Self>) -> Result<()> {
        match act {
            Action::Nav(page) => {
                self.page = page;
                self.offset = 0;
                self.asset = None;
                self.filter = "All".into();
            }
            Action::Page(offset) => self.offset = offset,
            Action::Filter(f) => {
                self.filter = f;
                self.offset = 0;
            }
            Action::MoreTools => self.expanded = !self.expanded,
            Action::Choose
            | Action::ChooseFile
            | Action::Preflight
            | Action::Pack
            | Action::ImportDecision => {
                let preflight = matches!(act, Action::Preflight);
                let decision = matches!(act, Action::ImportDecision);
                let selected_id = decision.then(|| self.selected_id()).transpose()?;
                let target = self.project.zip(self.run);
                let file = matches!(act, Action::ChooseFile);
                let folder = matches!(act, Action::Choose);
                let rx = cx.prompt_for_paths(PathPromptOptions {
                    files: !folder,
                    directories: folder,
                    multiple: false,
                    prompt: Some(
                        if folder {
                            "Choose project folder"
                        } else if preflight {
                            "Choose a HAR to check its capture completeness"
                        } else if file {
                            "Open file for local review"
                        } else {
                            if decision {
                                "Select operator review JSON"
                            } else {
                                "Select JSON rule pack"
                            }
                        }
                        .into(),
                    ),
                });
                let handle = w.window_handle();
                cx.spawn(async move |this, cx| {
                    let chosen = match rx.await {
                        Ok(Ok(paths)) => paths.and_then(|p| p.into_iter().next()),
                        Ok(Err(e)) => {
                            let _ = this.update(cx, |v, cx| {
                                v.status = format!("File picker failed · {e}");
                                cx.notify();
                            });
                            return;
                        }
                        Err(_) => {
                            let _ = this.update(cx, |v, cx| {
                                v.status = "File picker closed unexpectedly".into();
                                cx.notify();
                            });
                            return;
                        }
                    };
                    let Some(path) = chosen else { return };
                    if preflight {
                        let Ok(job)=this.update(cx,|view,cx|{
                            view.busy=true;
                            view.site_message="Checking capture completeness locally…".into();
                            cx.notify();
                            let store=view.store.clone();
                            view.rt.spawn_blocking(move || store.capture_quality(&path))
                        }) else {return};
                        let result=job.await;
                        let _=this.update(cx,|view,cx|{
                            view.busy=false;
                            view.site_message=match result {
                                Ok(Ok((quality,enumerated)))=>{
                                    let states=quality.states.iter().map(|(s,n)|format!("{n} {s}"))
                                        .collect::<Vec<_>>().join(" · ");
                                    let end=if enumerated {"All entries enumerated."} else {"Capture enumeration incomplete."};
                                    format!("{} entries reviewed before security analysis. {end}\n{states}\n{}",quality.entries,quality.guidance().join(" "))
                                }
                                Ok(Err(e))=>format!("Capture preflight failed · {e:#}"),
                                Err(e)=>format!("Capture preflight worker failed · {e}"),
                            };
                            cx.notify();
                        });
                    } else if decision {
                        let _ = this.update(cx, |view, cx| {
                            let result = (|| -> Result<()> {
                                let (project, run) = target.context("Select a saved run")?;
                                let key = selected_id.as_deref().context("Select a finding")?;
                                view.store.review_selected(project, run, &path, Some(key))?;
                                if view.project.zip(view.run) == target {
                                    view.snap = view.store.snapshot(project, run)?;
                                    view.finding = view.snap.findings().iter().position(|(a,i)|crate::evidence::id(a,i)==key).map(|n| (n,None));
                                }
                                Ok(())
                            })();
                            view.status = result
                                .map(|()| "Operator review saved".into())
                                .unwrap_or_else(|e| e.to_string());
                            cx.notify();
                        });
                    } else if folder || file {
                        let _ = handle.update(cx, |_, window, cx| {
                            let _ = this
                                .update(cx, |_, cx| Self::confirm_scope(path, file, window, cx));
                        });
                    } else {
                        let _ = this.update(cx, |view, cx| {
                            view.status = match Pack::read(&path).and_then(|pack| {
                                view.store.set("rules", &pack)?;
                                Ok(pack.rules.len())
                            }) {
                                Ok(n) => {
                                    view.installed = n;
                                    format!("Installed {n} rules. Analyze again to apply them.")
                                }
                                Err(e) => e.to_string(),
                            };
                            cx.notify();
                        });
                    }
                })
                .detach();
            }
            Action::Sample => {
                let path = example::create(
                    self.store
                        .path
                        .parent()
                        .context("database directory missing")?,
                )?;
                return self.handle(Action::Approve(path, false), w, cx);
            }
            Action::Approve(root, file) => {
                let id = if file {
                    self.store.permit_file(&root)?
                } else {
                    self.store.permit(&root)?
                };
                let capture = file
                    && root.extension().and_then(|v| v.to_str()).is_some_and(|v| {
                        v.eq_ignore_ascii_case("har") || v.eq_ignore_ascii_case("xml")
                    });
                self.switch(id)?;
                self.page = if self.page == Page::Websites || capture {
                    Page::Websites
                } else {
                    Page::Overview
                };
                self.site_message.clear();
                self.scan(false, cx)?;
            }
            Action::Switch(id) => {
                self.switch(id)?;
                self.page = Page::Overview;
                if self.active().is_some_and(|p| p.website.is_some()) {
                    self.page = Page::Websites;
                }
                self.site_message.clear();
                self.status = "Project opened".into();
            }
            Action::Scan if self.active().is_some_and(|p| p.website.is_some()) => {
                return self.handle(Action::Website, w, cx);
            }
            Action::Cancel => {
                if let Some(stop) = &self.cancel {
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    self.status = "Cancellation requested…".into();
                }
            }
            Action::SetProfile(profile) => {
                let mut options = self.options.clone();
                options.profile = profile;
                self.store.set("analysis", &options)?;
                self.options = options;
                self.status = "Profile saved for the next analysis".into();
            }
            Action::BodyBudget(mib) => {
                let mut options = self.options.clone();
                options.body_mib = mib;
                options.validate()?;
                self.store.set("analysis", &options)?;
                self.options = options;
            }
            Action::Force => self.scan(true, cx)?,
            Action::RunTool(tool) => self.scan_selected(false, Some(tool), cx)?,
            Action::Scan => self.scan(false, cx)?,
            Action::Website => {
                use raw_window_handle::{HasWindowHandle, RawWindowHandle};
                let RawWindowHandle::Win32(handle) = HasWindowHandle::window_handle(w)
                    .map_err(|_| anyhow::anyhow!("Desktop window is unavailable"))?
                    .as_raw()
                else {
                    anyhow::bail!("Windows desktop window required")
                };
                let parent = handle.hwnd.get();
                let initial = self
                    .active()
                    .and_then(|p| p.website.clone())
                    .unwrap_or_default();
                self.busy = true;
                self.page = Page::Websites;
                self.site_message.clear();
                let form = self
                    .rt
                    .spawn_blocking(move || crate::website_dialog::approved_url(parent, initial));
                let rt = self.rt.clone();
                let store = self.store.clone();
                cx.spawn(async move |this, cx| {
                    let result = async {
                        let Some(url) = form.await?? else {
                            return Ok::<_, anyhow::Error>(None);
                        };
                        let _ = this.update(cx, |v, cx| {
                            v.site_message = "Reading the approved page’s response headers…".into();
                            cx.notify();
                        });
                        Ok(Some(rt.spawn(crate::website::review(store, url)).await??))
                    }
                    .await;
                    let _ = this.update(cx, |v, cx| {
                        v.busy = false;
                        v.site_message = match result {
                            Ok(Some(id)) => match v.switch(id) {
                                Ok(()) => {
                                    v.page = Page::Websites;
                                    v.status =
                                        format!("Website review saved · {}", v.snap.status());
                                    String::new()
                                }
                                Err(e) => e.to_string(),
                            },
                            Ok(None) => String::new(),
                            Err(e) => format!("{e:#}"),
                        };
                        cx.notify();
                    });
                })
                .detach();
            }
            Action::Revoke(id) => {
                let rx=w.prompt(PromptLevel::Warning,"Revoke folder authorization?",Some("This removes the project from the active list. Its saved history can be reopened by authorizing the folder again."),&["Cancel","Revoke scope"],cx);
                cx.spawn(async move |this, cx| {
                    if rx.await.ok() == Some(1) {
                        let _ = this.update(cx, |v, cx| {
                            let result = (|| -> Result<()> {
                                v.store.revoke(id)?;
                                v.projects = v.store.projects()?;
                                if v.project == Some(id) {
                                    if let Some(p) = v.projects.first() {
                                        v.switch(p.id)?;
                                    } else {
                                        v.project = None;
                                        v.history.clear();
                                        v.run = None;
                                        v.snap = Snapshot::default();
                                        v.reset();
                                    }
                                }
                                Ok(())
                            })();
                            v.status = result
                                .map(|_| "Scope revoked".into())
                                .unwrap_or_else(|e| e.to_string());
                            cx.notify();
                        });
                    }
                })
                .detach();
            }
            Action::Asset(i) => {
                self.asset = Some(i);
                self.offset = 0;
            }
            Action::Finding(i, origin) => {
                self.finding = Some((i, origin));
                self.page = Page::Evidence;
                self.advice.clear();
                self.offset = 0;
            }
            Action::Run(id) => {
                self.snap = self
                    .store
                    .snapshot(self.project.context("Select a project")?, id)?;
                self.run = Some(id);
                self.reset();
                self.page = Page::Overview;
                if self.active().is_some_and(|p| p.website.is_some()) {
                    self.page = Page::Websites;
                }
                self.site_message.clear();
                self.status = format!("Viewing saved run {id}");
            }
            Action::Export | Action::ExportJson | Action::ReviewTemplate => {
                let (project, run) = self.project.zip(self.run).context("Select a saved run")?;
                let store = self.store.clone();
                let rt = self.rt.clone();
                let (format, name, extension) = match act {
                    Action::ReviewTemplate => {
                        (report::Export::Form(self.selected_id()?), "review", "json")
                    }
                    Action::ExportJson => (report::Export::Json, "run", "json"),
                    _ => (report::Export::Html, "run", "html"),
                };
                let rx = cx.prompt_for_new_path(
                    &std::env::var_os("USERPROFILE")
                        .map(PathBuf::from)
                        .unwrap_or_default()
                        .join("Documents"),
                    Some(&format!("fieldglass-{name}-{run}.{extension}")),
                );
                cx.spawn(async move |this, cx| {
                    let selected = match rx.await {
                        Ok(Ok(p)) => p,
                        Ok(Err(e)) => {
                            let _ = this.update(cx, |v, cx| {
                                v.status = format!("Report destination unavailable · {e}");
                                cx.notify();
                            });
                            return;
                        }
                        Err(_) => {
                            let _ = this.update(cx, |v, cx| {
                                v.status = "Report dialog closed unexpectedly".into();
                                cx.notify();
                            });
                            return;
                        }
                    };
                    if let Some(mut path) = selected {
                        if path.extension().is_none() {
                            path.set_extension(extension);
                        }
                        let destination = path.clone();
                        let _ = this.update(cx, |v, cx| {
                            v.status = "Preparing a fresh export…".into();
                            cx.notify();
                        });
                        let result = rt
                            .spawn_blocking(move || {
                                report::export(&store, project, run, format, &destination)
                            })
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|r| r);
                        let _ = this.update(cx, |v, cx| {
                            v.status = result
                                .map(|_| format!("Saved · {}", path.display()))
                                .unwrap_or_else(|e| format!("Export failed · {e}"));
                            cx.notify();
                        });
                    }
                })
                .detach();
            }
            Action::Budget(n) => {
                self.store.set("budget", &n)?;
                self.budget = n;
                self.status = format!("Daily local request limit set to {n}");
            }
            Action::ConfirmHead(origin) => {
                let project = self.project.context("Select an authorized project")?;
                let run = self.run.context("Select a run")?;
                let detail = format!(
                    "Authorize exactly one HEAD request to {origin}/ for this check. Fieldglass reads response headers and sends no credentials. Redirects are disabled."
                );
                let rx = w.prompt(
                    PromptLevel::Info,
                    "Approve local header check?",
                    Some(&detail),
                    &["Cancel", "Send one HEAD request"],
                    cx,
                );
                let store = self.store.clone();
                let rt = self.rt.clone();
                cx.spawn(async move |this, cx| {
                    if rx.await.ok() != Some(1) {
                        return;
                    }
                    let _ = this.update(cx, |v, cx| {
                        v.busy = true;
                        v.status = "Reading local response headers…".into();
                        cx.notify();
                    });
                    let job = rt.spawn(crate::headers::approved_head(store, project, run, origin));
                    let result = job.await.map_err(anyhow::Error::from).and_then(|v| v);
                    let _ = this.update(cx, |v, cx| {
                        v.busy = false;
                        v.status = match result {
                            Ok(check) => match crate::headers::recent(&v.store, project) {
                                Ok(checks) => {
                                    if v.project == Some(project) {
                                        v.checks = checks;
                                    }
                                    format!("Local header check saved · HTTP {}", check.status)
                                }
                                Err(e) => format!("Check saved. Reload failed · {e}"),
                            },
                            Err(e) => format!("{e:#}"),
                        };
                        cx.notify();
                    });
                })
                .detach();
            }
            Action::Explain => {
                let issue = self
                    .selected_occurrence()
                    .context("Select a finding first")?
                    .1
                    .clone();
                self.busy = true;
                self.status = "Requesting a local model review…".into();
                let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
                self.cancel = Some(stop.clone());
                let job = self
                    .rt
                    .spawn(ai::explain_controlled(self.store.clone(), issue, stop));
                cx.spawn(async move |this, cx| {
                    let result = job.await.map_err(anyhow::Error::from).and_then(|r| r);
                    let _ = this.update(cx, |v, cx| {
                        v.busy = false;
                        v.cancel = None;
                        let budget = ai::used(&v.store);
                        match result {
                            Ok(advice) => {
                                v.advice = advice;
                                v.status = "Local review ready".into()
                            }
                            Err(e) => v.status = format!("{e:#}"),
                        };
                        match budget {
                            Ok(n) => v.spent = n,
                            Err(e) => v.status.push_str(&format!(" · Budget read failed: {e}")),
                        };
                        cx.notify();
                    });
                })
                .detach();
            }
        };
        Ok(())
    }
}
impl Render for Desktop {
    fn render(&mut self, w: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let compact = w.viewport_size().width < px(980.);
        let mut menu = col().gap_0p5().px_3().pt_2();
        for (i, page) in Page::ALL.iter().enumerate() {
            let primary = matches!(
                page,
                Page::Overview | Page::Projects | Page::Findings | Page::Reports | Page::Websites
            );
            if !self.expanded && !primary && self.page != *page {
                continue;
            }
            if self.expanded && matches!(i, 0 | 6 | 9) {
                menu = menu.child(
                    mono(
                        match i {
                            0 => "WORKSPACE",
                            6 => "REVIEW",
                            _ => "OPERATIONS",
                        },
                        MUTED,
                    )
                    .pt_3()
                    .pb_1()
                    .pl_2(),
                );
            }
            let active = self.page == *page;
            let dest = *page;
            menu = menu.child(
                row()
                    .id(("nav", i))
                    .gap_3()
                    .px_2()
                    .h(px(33.))
                    .rounded_md()
                    .cursor_pointer()
                    .bg(rgb(if active { 0x214137 } else { NAV }))
                    .hover(|s| s.bg(rgb(0x22343a)))
                    .on_click(cx.listener(move |v, _, w, cx| v.act(Action::Nav(dest), w, cx)))
                    .child(
                        txt(page.icon(), 18., if active { MINT } else { MUTED })
                            .w(px(21.))
                            .text_center(),
                    )
                    .child(txt(page.name(), 13., if active { MINT } else { INK })),
            );
        }
        menu = menu.child(button(
            "tools".into(),
            if self.expanded {
                "Fewer tools"
            } else {
                "More tools"
            },
            Action::MoreTools,
            false,
            cx,
        ));
        let side = col()
            .w(px(if compact { 174. } else { 198. }))
            .h_full()
            .flex_none()
            .bg(rgb(NAV))
            .border_r_1()
            .border_color(rgb(LINE))
            .child(
                row()
                    .px_4()
                    .h(px(68.))
                    .gap_2()
                    .border_b_1()
                    .border_color(rgb(LINE))
                    .child(
                        row()
                            .size(px(31.))
                            .rounded_md()
                            .justify_center()
                            .bg(rgb(MINT))
                            .child(txt("◫", 24., 0x142d27)),
                    )
                    .child(txt("Fieldglass", 22., INK).font_weight(FontWeight::SEMIBOLD)),
            )
            .child(
                col()
                    .id("sidebar-scroll")
                    .flex_1()
                    .overflow_y_scroll()
                    .child(menu),
            )
            .child(
                row()
                    .gap_2()
                    .p_4()
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .child(div().size(px(7.)).rounded_full().bg(rgb(MINT)))
                    .child(mono("Local workspace", MUTED)),
            );
        let bar = row()
            .h(px(55.))
            .flex_none()
            .justify_between()
            .px_6()
            .border_b_1()
            .border_color(rgb(LINE))
            .child(
                row()
                    .gap_2()
                    .child(txt("Workspace", 13., MUTED))
                    .child(txt("/", 14., MUTED))
                    .child(txt(
                        self.active()
                            .map(|p| p.name.clone())
                            .unwrap_or_else(|| "No project selected".into()),
                        13.,
                        INK,
                    )),
            )
            .child(mono("0 paid credits", MINT));
        let mut title = row()
            .justify_between()
            .gap_2()
            .flex_wrap()
            .child(txt(self.page.name(), 29., INK).font_weight(FontWeight::SEMIBOLD));
        if self.cancel.is_some() {
            title = title.child(button(
                "cancel-scan".into(),
                "Cancel",
                Action::Cancel,
                false,
                cx,
            ));
        }
        if self.project.is_some() && self.page != Page::Websites && !self.busy {
            title = title.child(button(
                "scan".into(),
                if self.busy {
                    "Working…"
                } else {
                    if self.active().is_some_and(|p| p.website.is_some()) {
                        "Review website…"
                    } else {
                        "Analyze project"
                    }
                },
                Action::Scan,
                true,
                cx,
            ))
        }
        let content = col()
            .max_w(px(1320.))
            .w_full()
            .gap_5()
            .p_6()
            .child(title)
            .child(self.body(cx));
        row()
            .on_drop(cx.listener(|view, paths: &ExternalPaths, window, cx| {
                if view.busy {
                    return;
                }
                if let [path] = paths.paths() {
                    if let Err(e) = crate::scope::local(path) {
                        view.status = e.to_string();
                        cx.notify();
                        return;
                    }
                    Self::confirm_scope(path.clone(), !path.is_dir(), window, cx);
                } else {
                    view.status = "Drop one file or one folder at a time.".into();
                    cx.notify();
                }
            }))
            .size_full()
            .bg(rgb(BASE))
            .text_color(rgb(INK))
            .font_family("Segoe UI")
            .child(side)
            .child(
                col()
                    .flex_1()
                    .h_full()
                    .child(bar)
                    .child(
                        col()
                            .id(SharedString::from(format!("content-{}", self.page.name())))
                            .overflow_y_scroll()
                            .flex_1()
                            .child(content),
                    )
                    .child(
                        row()
                            .flex_none()
                            .gap_3()
                            .px_5()
                            .py_2()
                            .border_t_1()
                            .border_color(rgb(LINE))
                            .child(mono(
                                self.run
                                    .map(|r| format!("RUN {r:04}"))
                                    .unwrap_or_else(|| "ENGINE".into()),
                                MINT,
                            ))
                            .child(txt(self.status.clone(), 12., MUTED).min_w_0().truncate()),
                    ),
            )
    }
}
struct StartupError(String);
impl Render for StartupError {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        panel()
            .size_full()
            .child(heading("Workspace unavailable"))
            .child(txt(self.0.clone(), 16., INK))
    }
}
pub fn launch() {
    let setup = (|| -> Result<Desktop> {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?,
        );
        let store = Store::init(Store::default_path()?)?;
        Desktop::new(store, rt)
    })();
    Application::new().run(move |cx| {
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        let preferred = size(px(1170.), px(770.));
        let display = cx
            .primary_display()
            .map(|d| d.bounds().size)
            .unwrap_or(preferred);
        let bounds = Bounds::centered(None, preferred.min(&display), cx);
        let placement =
            if display.height < preferred.height + px(60.) || display.width < preferred.width {
                WindowBounds::Maximized(bounds)
            } else {
                WindowBounds::Windowed(bounds)
            };
        let options = WindowOptions {
            window_bounds: Some(placement),
            window_min_size: Some(size(px(780.), px(510.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Fieldglass · Security workspace".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        match setup {
            Ok(d) => {
                cx.open_window(options, |_, cx| cx.new(|_| d))
                    .expect("desktop window");
            }
            Err(e) => {
                cx.open_window(options, |_, cx| cx.new(|_| StartupError(format!("{e:#}"))))
                    .expect("error window");
            }
        }
        cx.activate(true);
    });
}
