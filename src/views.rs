use crate::{
    ai,
    assessment::{Class, Row},
    desktop::{Action, Desktop, Page},
    model::utc,
    ui::*,
};
use gpui::{prelude::FluentBuilder, *};
use std::collections::BTreeMap;
const PAGE: usize = 30;
impl Desktop {
    pub fn body(&self, cx: &Context<Self>) -> Div {
        match self.page {
            Page::Overview => self.overview(cx),
            Page::Websites => self.website_view(cx),
            Page::Projects => self.projects_view(cx),
            Page::Budget => self.budget_view(cx),
            _ if self.run.is_none() => panel()
                .child(heading("No analysis available"))
                .child(txt(
                    "Authorize a project folder and analyze its supported artifacts.",
                    14.,
                    MUTED,
                ))
                .child(row().child(button(
                    "open".into(),
                    "Open projects",
                    Action::Nav(Page::Projects),
                    true,
                    cx,
                ))),
            Page::Assets | Page::Source => self.assets_view(cx),
            Page::Api | Page::Graph => self.routes_view(cx),
            Page::Findings => self.findings_view(cx, false, &self.snap.review_rows()),
            Page::Evidence => self.evidence_view(cx),
            Page::History => self.history_view(cx),
            Page::Reports => self.reports_view(cx),
            Page::Performance => self.performance_view(),
        }
    }
    fn pager(&self, total: usize, cx: &Context<Self>) -> Div {
        let mut r = row().gap_3();
        if total > PAGE {
            if self.offset > 0 {
                r = r.child(button(
                    "prev".into(),
                    "Previous",
                    Action::Page(self.offset.saturating_sub(PAGE)),
                    false,
                    cx,
                ));
            }
            r = r.child(mono(
                format!(
                    "{}–{} of {total}",
                    self.offset + 1,
                    (self.offset + PAGE).min(total)
                ),
                MUTED,
            ));
            if self.offset + PAGE < total {
                r = r.child(button(
                    "next".into(),
                    "Next",
                    Action::Page(self.offset + PAGE),
                    false,
                    cx,
                ));
            }
        }
        r
    }
    fn start(&self, cx: &Context<Self>) -> Div {
        panel().p_6().gap_4().border_color(rgb(0x315549))
            .child(heading("What would you like to review?"))
            .child(txt("Open a captured website session, a local test page, or a source folder.",15.,MUTED))
            .child(row().gap_3().flex_wrap()
                .child(button("website".into(),"Review website…",Action::Nav(Page::Websites),true,cx))
                .child(button("file".into(),"Open file…",Action::ChooseFile,false,cx))
                .child(button("folder".into(),"Open folder…",Action::Choose,false,cx))
                .child(button("sample".into(),"Try sample",Action::Sample,false,cx)))
            .child(txt("Open an authorized capture, source file, configuration, dependency lockfile, or structured log.",13.,MUTED))
    }
    fn website_view(&self, cx: &Context<Self>) -> Div {
        let quality = crate::profile::Profile::MaximumQuality;
        let mode = self.options.label();
        let mut body=col().gap_4().child(panel()
            .child(heading("Import an authorized browser capture"))
            .child(txt("Open Developer Tools → Network. Record the session you're authorized to review, then use Export HAR or Save all as HAR with content. Choose sanitized export when available.",15.,MUTED))
            .child(txt("Some exports omit bodies. After import, Response coverage identifies missing, blocked, unsupported, and analyzed bodies. Access decisions and runtime impact require separate evidence.",14.,MUTED))
            .child(pair("Profile for the next import", mode))
            .child(row().gap_3().flex_wrap()
                .child(button("web-quality".into(),"Maximum Quality (recommended)",Action::SetProfile(quality),self.options.profile==quality,cx))
                .child(button("web-import".into(),"Open HAR or Burp capture…",Action::ChooseFile,true,cx))
                .child(button("web-preflight".into(),"Check HAR completeness…",Action::Preflight,false,cx))
                .child(button("web-sample".into(),"Try sample",Action::Sample,false,cx))))
            .child(panel().child(heading("Quick Header Review"))
                .child(txt("Send one approved HEAD request to a numeric loopback test server and inspect the response headers.",14.,MUTED))
                .child(button("web-review".into(),"Local test URL…",Action::Website,false,cx)));
        if !self.site_message.is_empty() {
            body = body.child(panel().child(txt(self.site_message.clone(), 15., INK)));
        }
        if self
            .active()
            .is_some_and(|p| p.website.is_none() && p.root.is_file())
            && self.snap.assets.iter().any(|a| a.kind == "HAR")
        {
            body = body.child(
                panel()
                    .child(heading("Optional ZAP passive analysis"))
                    .child(button(
                        "zap-passive".into(),
                        "Run ZAP on approved HAR",
                        Action::RunTool(crate::analyzers::Tool::Zap),
                        false,
                        cx,
                    )),
            );
        }
        if let Some(error) = &self.snap.zap_failure {
            body = body.child(panel().child(txt(error.clone(), 14., INK)));
        }
        if let Some(t) = self
            .snap
            .tool_run
            .as_ref()
            .filter(|t| t.tool == crate::analyzers::Tool::Zap)
        {
            body = body.child(optional_tool_panel(t));
        }
        let assets = self
            .snap
            .assets
            .iter()
            .filter(|a| a.result.coverage.is_some() || matches!(a.kind.as_str(), "HTTP" | "HAR"))
            .collect::<Vec<_>>();
        if assets.is_empty() && self.snap.request_summary().is_none() {
            return body;
        }
        let mut summary = panel().child(heading("Response coverage"));
        let measured = self.snap.coverage_summary();
        if let Some(preflight) = &measured.preflight {
            summary = summary.child(pair(
                "Capture preflight",
                format!("{} entries assessed", preflight.entries),
            ));
            for (state, count) in &preflight.states {
                summary = summary.child(pair(state, count.to_string()));
            }
            for guide in preflight.guidance() {
                summary = summary.child(txt(guide, 13., MUTED));
            }
        }
        summary = summary
            .child(pair(
                "Supported body evidence",
                format!(
                    "{} / {} body outcomes requiring evidence",
                    measured.body_evidence_available, measured.body_evidence_required
                ),
            ))
            .child(txt(crate::quality::RULE_LIMITATION, 13., MUTED));
        if let Some(profile) = &self.snap.profile {
            summary = summary.child(pair("Run profile", profile.label()));
        }
        for note in &self.snap.diagnostics {
            summary = summary.child(txt(note.clone(), 14., MUTED));
        }
        summary = summary.child(txt(self.snap.status(), 14., INK));
        if let Some(counts) = self.snap.request_summary() {
            summary = summary.child(pair("HTTP metadata coverage", counts));
        }
        for a in assets.iter().take(10) {
            summary = summary.child(mono(a.path.clone(), MINT));
            let executions = a
                .result
                .rule_runs
                .iter()
                .map(|(r, n)| format!("{r} × {n}"))
                .collect::<Vec<_>>()
                .join(", ");
            if !executions.is_empty() {
                summary = summary.child(pair("Applicable rules executed", executions));
            }
            if let Some(c) = &a.result.coverage {
                summary = summary.child(txt(c.summary(), 14., MUTED));
                if !c.bodies.is_empty() {
                    let parsed = c.bodies.get("Analyzed body").unwrap_or(&0)
                        + c.bodies.get("Partially analyzed body").unwrap_or(&0);
                    summary = summary.child(pair("Parsed bodies", parsed.to_string()));
                }
                for detail in c.diagnostics.iter().take(8) {
                    summary = summary.child(txt(detail.summary(), 13., MUTED));
                }
                if c.diagnostics.len() > 8 || c.diagnostic_overflow > 0 {
                    summary=summary.child(txt("Export the report for retained entry diagnostics. Aggregate counts include entries beyond the detail limit.",13.,MUTED));
                }
                for (reason, n) in c.reasons.iter().chain(&c.bodies).chain(&c.modules) {
                    summary = summary.child(txt(format!("{n} · {reason}"), 14., MUTED));
                }
            }
            for note in a.result.notes.iter().take(6) {
                summary = summary.child(txt(note.clone(), 14., MUTED));
            }
        }
        if assets.len() > 10 {
            summary = summary.child(mono(
                format!("Showing 10 of {} capture artifacts", assets.len()),
                MUTED,
            ));
        }
        let issues = self.snap.review_rows();
        let web = issues
            .iter()
            .filter(|r| r.issue.is_website())
            .collect::<Vec<_>>();
        let mut findings = panel().child(
            row()
                .justify_between()
                .child(heading(format!("Website observations ({})", web.len())))
                .child(button(
                    "web-export".into(),
                    "Save report…",
                    Action::Export,
                    false,
                    cx,
                )),
        );
        if web.is_empty() {
            findings = findings.child(txt(
                format!(
                    "{} · No website rule matches in the evidence reviewed.",
                    self.snap.status()
                ),
                14.,
                MUTED,
            ));
        }
        for item in web.iter().skip(self.offset).take(PAGE) {
            let (id, i) = (item.index, item.issue);
            findings = findings.child(
                col()
                    .id(("web-finding", id))
                    .gap_1()
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(LINE))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(BASE)))
                    .on_click(
                        cx.listener(move |v, _, w, cx| v.act(Action::Finding(id, None), w, cx)),
                    )
                    .child(
                        row()
                            .gap_2()
                            .child(assessment_badge(item.assessment))
                            .child(txt(i.title.clone(), 15., INK)),
                    )
                    .child(mono(
                        i.url.clone().unwrap_or_else(|| i.evidence.clone()),
                        MUTED,
                    )),
            );
        }
        body.child(summary)
            .child(findings.child(self.pager(web.len(), cx)))
    }
    fn overview(&self, cx: &Context<Self>) -> Div {
        if self.project.is_none() {
            return self.start(cx);
        }
        let s = &self.snap;
        let findings = s.review_rows();
        let active = findings
            .iter()
            .filter(|f| f.assessment.class.is_some())
            .count();
        let verified = findings
            .iter()
            .filter(|f| f.assessment.class == Some(Class::Verified))
            .count();
        let metrics = row()
            .gap_3()
            .flex_wrap()
            .child(metric("Reviewed artifacts", s.assets.len(), INK))
            .child(metric(
                "Operator verified",
                verified,
                if verified == 0 { INK } else { 0xffb1a5 },
            ))
            .child(metric("Distinct displayed endpoints", s.route_count(), INK))
            .child(metric("Cached artifacts", s.cached, MINT));
        let mut levels = row().gap_5().flex_wrap();
        let mut bar = row()
            .w_full()
            .h(px(7.))
            .rounded_sm()
            .overflow_hidden()
            .bg(rgb(LINE));
        for class in Class::ALL {
            let count = findings
                .iter()
                .filter(|f| f.assessment.class == Some(class))
                .count();
            let color = assessment_color(Some(class));
            levels = levels.child(
                row()
                    .gap_2()
                    .child(div().size(px(7.)).rounded_full().bg(rgb(color)))
                    .child(txt(format!("{}  {count}", class.short()), 13., INK)),
            );
            if count > 0 {
                bar = bar.child(
                    div()
                        .h_full()
                        .flex_grow()
                        .flex_basis(relative(count as f32 / active as f32))
                        .bg(rgb(color)),
                );
            }
        }
        let dist = panel()
            .child(
                row()
                    .justify_between()
                    .child(heading("Evidence by class"))
                    .child(mono(format!("{active} active · {} closed", findings.len()-active), MUTED)),
            )
            .child(bar)
            .child(levels)
            .child(txt("Verification requires an operator's evidence of repeated impact. Passive alerts alone remain unverified.",13.,MUTED));
        col()
            .gap_4()
            .child(metrics)
            .child(dist)
            .child(self.findings_view(cx, true, &findings))
            .child(
                panel()
                    .child(heading("Analysis coverage"))
                    .child(pair(
                        "Selected run",
                        self.current_run()
                            .map(|r| utc(r.at))
                            .unwrap_or_else(|| "Awaiting analysis".into()),
                    ))
                    .child(pair("Coverage", s.status()))
                    .when_some(s.request_summary(), |p, counts| {
                        p.child(pair("HTTP metadata coverage", counts))
                    })
                    .child(pair("Files skipped", s.skipped.len().to_string()))
                    .child(pair(
                        "Artifacts with parser or coverage notes",
                        s.assets
                            .iter()
                            .filter(|a| !a.result.notes.is_empty())
                            .count()
                            .to_string(),
                    )),
            )
    }
    fn projects_view(&self, cx: &Context<Self>) -> Div {
        let mut list = panel().child(
            row()
                .flex_wrap()
                .gap_3()
                .justify_between()
                .child(heading("Your projects"))
                .child(button(
                    "addfile".into(),
                    "Open file…",
                    Action::ChooseFile,
                    true,
                    cx,
                ))
                .child(button(
                    "add".into(),
                    "Open folder…",
                    Action::Choose,
                    true,
                    cx,
                )),
        );
        if self.projects.is_empty() {
            list = list
                .child(txt("Open a file or folder to start a project.", 14., MUTED))
                .child(row().child(button(
                    "sample".into(),
                    "Try sample",
                    Action::Sample,
                    false,
                    cx,
                )))
        }
        for p in &self.projects {
            list = list.child(
                col()
                    .gap_2()
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .pt_3()
                    .child(heading(p.name.clone()))
                    .child(mono(p.location(), MUTED))
                    .child(
                        row()
                            .gap_2()
                            .child(button(
                                format!("switch{}", p.id),
                                "Open",
                                Action::Switch(p.id),
                                false,
                                cx,
                            ))
                            .child(button(
                                format!("del{}", p.id),
                                "Revoke scope",
                                Action::Revoke(p.id),
                                false,
                                cx,
                            )),
                    ),
            );
        }
        use crate::profile::Profile;
        let mut controls=panel().child(heading("Offline analysis profile")).child(txt("Maximum Quality parses captured bodies and correlates their evidence. Changes apply to the next scan.",14.,MUTED))
            .child(row().gap_2().child(button("standard".into(),"Standard",Action::SetProfile(Profile::Standard),self.options.profile==Profile::Standard,cx))
            .child(button("quality".into(),"Maximum Quality",Action::SetProfile(Profile::MaximumQuality),self.options.profile==Profile::MaximumQuality,cx)))
            .child(pair("Captured body budget",format!("{} MiB per entry",self.options.body_mib)));
        let mut budgets = row().gap_2();
        for n in [1, 4, 16, 64] {
            budgets = budgets.child(button(
                format!("body-{n}"),
                format!("{n} MiB"),
                Action::BodyBudget(n),
                self.options.body_mib == n,
                cx,
            ));
        }
        controls = controls.child(budgets);
        if self.active().is_some_and(|p| p.website.is_none()) {
            controls = controls.child(row().child(button(
                "force".into(),
                "Force reanalysis",
                Action::Force,
                false,
                cx,
            )));
        }
        if self.active().is_some_and(|p| {
            p.website.is_none()
                && (p.root.is_dir()
                    || (p.root.is_file() && !self.snap.assets.iter().any(|a| a.kind == "HAR")))
        }) {
            controls = controls.child(row().child(button(
                "run-gitleaks".into(),
                "Run Gitleaks on approved source",
                Action::RunTool(crate::analyzers::Tool::Gitleaks),
                false,
                cx,
            )));
        }
        if let Some(t) = self
            .snap
            .tool_run
            .as_ref()
            .filter(|t| t.tool == crate::analyzers::Tool::Gitleaks)
        {
            controls = controls.child(optional_tool_panel(t));
        }
        col().gap_4().child(controls).child(list).child(panel().child(heading("Rule extensions")).child(txt("Install a local JSON rule pack to check exact configuration values. Changes apply to the next analysis.",14.,MUTED)).child(pair("Installed extension rules",self.installed.to_string())).child(row().child(button("rules".into(),"Install rule pack…",Action::Pack,false,cx))))
    }
    fn assets_view(&self, cx: &Context<Self>) -> Div {
        if let Some(a) = self.asset.and_then(|i| self.snap.assets.get(i)) {
            let mut p = panel()
                .child(
                    row()
                        .justify_between()
                        .child(heading(a.path.clone()))
                        .child(button(
                            "back".into(),
                            "Back to list",
                            Action::Nav(self.page),
                            false,
                            cx,
                        )),
                )
                .child(pair("Artifact", format!("{} · {} bytes", a.kind, a.bytes)));
            for note in &a.result.notes {
                p = p.child(txt(note.clone(), 13., MUTED));
            }
            if !a.result.symbols.is_empty() {
                p = p.child(heading("Source outline"));
                for (line, name) in a.result.symbols.iter().take(200) {
                    p = p.child(pair(name, format!("line {line}")));
                }
                if a.result.symbols.len() > 200 {
                    p = p.child(mono("Showing the first 200 symbols", MUTED));
                }
            }
            for (i, (asset, issue)) in self
                .snap
                .groups()
                .into_iter()
                .enumerate()
                .filter_map(|(i, group)| {
                    group
                        .origins()
                        .find(|(origin, _)| std::ptr::eq(*origin, a))
                        .map(|item| (i, item))
                })
                .take(100)
            {
                p = p.child(item(
                    format!("af{i}"),
                    issue.title.clone(),
                    if issue.line > 0 {
                        format!("{} · L{}", asset.kind, issue.line)
                    } else {
                        issue.rule.clone()
                    },
                    Action::Finding(i, self.asset),
                    cx,
                ));
            }
            for e in a.result.edges.iter().take(100) {
                p = p.child(pair(
                    &format!("{} · {}", e.relation, e.method),
                    e.route.clone(),
                ));
            }
            if a.result.edges.len() > 100 || a.result.issues.len() > 100 {
                p=p.child(txt("Showing the first 100 entries per section. The API explorer and findings list contain the full results.",13.,MUTED));
            }
            return p;
        }
        let source = self.page == Page::Source;
        let assets = self
            .snap
            .assets
            .iter()
            .enumerate()
            .filter(|(_, a)| !source || matches!(a.kind.as_str(), "JS" | "TS" | "TSX" | "MAP"))
            .collect::<Vec<_>>();
        let mut p = panel().child(heading(format!("{} artifacts", assets.len())));
        for &(i, a) in assets.iter().skip(self.offset).take(PAGE) {
            p = p.child(item(
                format!("a{i}"),
                a.path.clone(),
                format!(
                    "{}  ·  {} B  ·  {} {}",
                    a.kind,
                    a.bytes,
                    a.result.issues.len(),
                    if a.result.issues.len() == 1 {
                        "observation"
                    } else {
                        "observations"
                    }
                ),
                Action::Asset(i),
                cx,
            ));
        }
        if assets.is_empty() {
            p = p.child(txt("No matching artifacts in this run.", 14., MUTED));
        }
        p = p.child(self.pager(assets.len(), cx));
        if !self.snap.skipped.is_empty() && !source {
            p = p.child(heading("Skipped artifacts"));
            for s in self.snap.skipped.iter().take(100) {
                p = p.child(mono(s.clone(), MUTED));
            }
        }
        p
    }
    fn findings_view(&self, cx: &Context<Self>, preview: bool, issues: &[Row<'_>]) -> Div {
        let filtered = issues
            .iter()
            .filter(|r| {
                if preview {
                    r.assessment.in_focus()
                } else {
                    self.filter == "All" || r.assessment.short() == self.filter
                }
            })
            .collect::<Vec<_>>();
        let mut p = panel().child(if preview {
            row()
                .justify_between()
                .child(heading("Verified and potential vulnerabilities"))
                .child(button(
                    "all".into(),
                    "View all",
                    Action::Nav(Page::Findings),
                    false,
                    cx,
                ))
        } else {
            let mut r = row().gap_2().flex_wrap();
            for f in std::iter::once("All")
                .chain(Class::ALL.map(Class::short))
                .chain(["False Positive", "Duplicate"])
            {
                r = r.child(button(
                    format!("filter-{f}"),
                    f,
                    Action::Filter(f.into()),
                    self.filter == f,
                    cx,
                ));
            }
            r
        });
        if filtered.is_empty() {
            p = p.child(txt(
                format!("{} · No observations match this view.", self.snap.status()),
                14.,
                MUTED,
            ));
        }
        for item in filtered
            .iter()
            .skip(if preview { 0 } else { self.offset })
            .take(if preview { 5 } else { PAGE })
        {
            let (n, asset, i) = (item.index, item.asset, item.issue);
            p = p.child(
                row()
                    .id(("issue", n))
                    .py_2()
                    .px_2()
                    .gap_3()
                    .border_b_1()
                    .border_color(rgb(LINE))
                    .rounded_sm()
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(0x21323c)))
                    .on_click(
                        cx.listener(move |v, _, w, cx| v.act(Action::Finding(n, None), w, cx)),
                    )
                    .child(assessment_badge(item.assessment))
                    .child(
                        col()
                            .gap_1()
                            .flex_1()
                            .child(txt(i.title.clone(), 14., INK))
                            .child(mono(
                                format!(
                                    "{}  ·  {}",
                                    i.url.as_deref().unwrap_or(&asset.path),
                                    i.rule
                                ),
                                MUTED,
                            )),
                    )
                    .child(mono(i.basis().to_owned(), MUTED)),
            );
        }
        if !preview {
            p = p.child(self.pager(filtered.len(), cx));
        }
        p
    }
    fn evidence_view(&self, cx: &Context<Self>) -> Div {
        let Some((a, i)) = self.selected_occurrence() else {
            return panel().child(heading("No evidence selected")).child(txt(
                "Open a finding to inspect its evidence and remediation.",
                14.,
                MUTED,
            ));
        };
        let locator = if i.line > 0 {
            format!("{} · line {}", a.path, i.line)
        } else {
            self.snap.locations(a, i).join(", ")
        };
        let assessment = self.snap.assess(a, i);
        let mut p = col().gap_4().child(
            panel()
                .child(
                    row()
                        .gap_2()
                        .child(assessment_badge(assessment))
                        .child(mono(i.rule.clone(), MUTED)),
                )
                .child(heading(i.title.clone()))
                .children(
                    self.snap
                        .details(a, i)
                        .into_iter()
                        .filter(|(key, _)| *key != "Observed behavior")
                        .map(|(k, v)| pair(k, v)),
                )
                .child(pair("Review target", a.path.clone()))
                .child(pair("Artifact locations", locator))
                .when_some(i.url.clone(), |panel, url| {
                    panel.child(pair("Affected page", url))
                })
                .child(txt(i.evidence.clone(), 16., INK))
                .when(assessment.class.is_some(), |panel| {
                    panel
                        .child(heading("Remediation"))
                        .child(txt(i.fix.clone(), 15., MUTED))
                }),
        );
        let checklist = assessment.checklist(&i.rule);
        if !checklist.is_empty() {
            p = p.child(
                panel()
                    .child(heading("Manual verification checklist"))
                    .children(
                        checklist
                            .iter()
                            .enumerate()
                            .map(|(n, step)| txt(format!("{}. {step}", n + 1), 14., INK)),
                    ),
            );
        }
        p = p.child(
            row()
                .gap_2()
                .when(a.sha256.is_some(), |r| {
                    r.child(button(
                        "template".into(),
                        "Save review form…",
                        Action::ReviewTemplate,
                        false,
                        cx,
                    ))
                })
                .child(button(
                    "decision".into(),
                    "Import operator review…",
                    Action::ImportDecision,
                    false,
                    cx,
                )),
        );
        if self.budget > 0 {
            let mut advice = panel().child(heading("Optional local review"));
            if !self.advice.is_empty() {
                advice = advice.child(txt(self.advice.clone(), 15., INK));
            }
            p = p.child(advice.child(row().child(button(
                "explain".into(),
                "Ask local model",
                Action::Explain,
                false,
                cx,
            ))));
        }
        p = p.child(
            row()
                .gap_2()
                .flex_wrap()
                .child(button(
                    "back".into(),
                    "All findings",
                    Action::Nav(Page::Findings),
                    false,
                    cx,
                ))
                .child(button(
                    "export".into(),
                    "Save report…",
                    Action::Export,
                    true,
                    cx,
                )),
        );
        p
    }
    fn routes_view(&self, cx: &Context<Self>) -> Div {
        // Group only equal methods and paths. Absolute origins remain visible as individual evidence.
        let mut groups: BTreeMap<(String, String), Vec<(usize, &crate::model::Edge)>> =
            BTreeMap::new();
        for (i, a) in self.snap.assets.iter().enumerate() {
            for e in &a.result.edges {
                let path = e.route.clone();
                groups
                    .entry((e.method.clone(), path))
                    .or_default()
                    .push((i, e));
            }
        }
        let graph = self.page == Page::Graph;
        let mut p=panel().child(heading(if graph{"Artifact relationships"}else{"Endpoint evidence"}))
            .child(txt("Grouped by method and recorded address. Relative source references appear separately.",13.,MUTED));
        if graph {
            let facts = self
                .snap
                .assets
                .iter()
                .flat_map(|a| &a.result.facts)
                .collect::<std::collections::BTreeSet<_>>();
            if !facts.is_empty() {
                p = p.child(heading(format!("Recorded relationships ({})", facts.len())));
                for (s, r, o) in facts.iter().take(30) {
                    p = p.child(mono(format!("{s} · {r} · {o}"), MUTED));
                }
                if facts.len() > 30 {
                    p = p.child(txt(
                        "First 30 relationships. Export the report for the complete list.",
                        13.,
                        MUTED,
                    ));
                }
            }
        }
        if !graph {
            let origins: std::collections::BTreeSet<_> = groups
                .values()
                .flatten()
                .filter_map(|(_, e)| crate::headers::loopback_origin(&e.route))
                .collect();
            for (n, origin) in origins.into_iter().enumerate() {
                p = p.child(
                    row()
                        .gap_2()
                        .flex_wrap()
                        .child(mono(origin.clone(), INK))
                        .child(button(
                            format!("head{n}"),
                            "Check local headers…",
                            Action::ConfirmHead(origin),
                            false,
                            cx,
                        )),
                );
            }
            if !self.checks.is_empty() {
                p = p.child(heading("Recent checks for this project"));
            }
            for (at, check) in &self.checks {
                let mut c = col().gap_1().child(pair(
                    &format!(
                        "{} · HTTP {}",
                        check
                            .page
                            .as_ref()
                            .map(|u| format!("HEAD {u}"))
                            .unwrap_or_else(|| format!("Origin {}", check.origin)),
                        check.status
                    ),
                    utc(*at),
                ));
                for f in &check.analysis.issues {
                    c = c.child(txt(f.title.clone(), 13., MUTED));
                }
                p = p.child(c);
            }
        }
        if groups.is_empty() {
            return p.child(txt("No endpoint references in this snapshot.", 14., MUTED));
        }
        if graph {
            p = p.child(crate::graph::diagram(self, &groups, cx));
        }
        for (g, ((m, path), edges)) in groups.iter().enumerate().skip(self.offset).take(PAGE) {
            let mut block = col()
                .gap_2()
                .p_3()
                .border_1()
                .border_color(rgb(LINE))
                .rounded_md()
                .child(
                    row()
                        .gap_3()
                        .child(pill(m, MINT))
                        .child(mono(path.clone(), INK))
                        .child(mono(format!("{} references", edges.len()), MUTED)),
                );
            for (j, (i, e)) in edges.iter().take(50).enumerate() {
                let a = &self.snap.assets[*i];
                let index = *i;
                let source = if e.line > 0 {
                    format!("{} · L{}", a.path, e.line)
                } else {
                    a.path.clone()
                };
                let detail = if graph {
                    format!("{}   ──→   {}", e.relation, e.route)
                } else {
                    format!("{}   {}", e.relation, e.route)
                };
                block = block.child(
                    row()
                        .id(SharedString::from(format!("edge{g}-{j}")))
                        .flex_wrap()
                        .gap_2()
                        .pl_2()
                        .py_1()
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(BASE)))
                        .on_click(cx.listener(move |v, _, w, cx| {
                            v.act(Action::Nav(Page::Assets), w, cx);
                            v.act(Action::Asset(index), w, cx);
                        }))
                        .child(if graph {
                            pill(&source, 0xa4c7e7)
                        } else {
                            mono(source, INK)
                        })
                        .child(mono(detail, MUTED)),
                );
            }
            if edges.len() > 50 {
                block = block.child(mono(
                    format!("First 50 of {} references", edges.len()),
                    MUTED,
                ));
            }
            p = p.child(block);
        }
        p.child(self.pager(groups.len(), cx))
    }
    fn history_view(&self, cx: &Context<Self>) -> Div {
        let mut p = panel().child(heading("Saved runs"));
        for r in self.history.iter().skip(self.offset).take(PAGE) {
            p = p.child(item(
                format!("r{}", r.id),
                format!("Run {:04}  ·  {}", r.id, utc(r.at)),
                format!(
                    "{} · {} artifacts · {} groups at scan time",
                    r.coverage_status, r.files, r.findings
                ),
                Action::Run(r.id),
                cx,
            ));
        }
        p = p
            .child(self.pager(self.history.len(), cx))
            .child(heading("Selected run changes"));
        if let Some(note) = &self.snap.comparison_note {
            return p.child(txt(note.clone(), 14., MUTED));
        }
        for (name, items) in [
            ("New observations", &self.snap.added),
            ("Prior observations absent", &self.snap.removed),
        ] {
            p = p.child(pair(name, items.len().to_string()));
            for v in items.iter().take(15) {
                p = p.child(mono(v.clone(), MUTED));
            }
            if items.len() > 15 {
                p = p.child(mono("Full change list available in the report", MUTED));
            }
        }
        p
    }
    fn reports_view(&self, cx: &Context<Self>) -> Div {
        panel().child(heading("Assessment report")).child(txt("Save the selected run with evidence classes, manual review checklists, coverage notes and changes since the previous analysis.",15.,MUTED))
            .child(pair("Project",self.active().map(|p|p.name.clone()).unwrap_or_default())).child(pair("Selected run",self.run.unwrap_or_default().to_string()))
            .child(row().gap_2().child(button("export".into(),"Save HTML…",Action::Export,true,cx))
                .child(button("export-json".into(),"Save JSON…",Action::ExportJson,false,cx)))
    }
    fn performance_view(&self) -> Div {
        let s = &self.snap;
        let total = s.parsed + s.cached;
        let percent = if total == 0 {
            0.
        } else {
            100. * s.cached as f64 / total as f64
        };
        col().gap_4().child(row().gap_3().flex_wrap().child(metric("Analysis time",format!("{:.1} ms",s.elapsed_us as f64/1000.),INK))
            .child(metric("Cache hit rate",format!("{percent:.0}%"),MINT)).child(metric("Bytes read",s.bytes,INK)))
            .child(panel().child(heading("Advisory snapshot")).child(txt(
                crate::imports::advisory_snapshot().map(|s|format!("{} {} ranges · captured {}",s.ranges,s.ecosystem,s.captured_on)).unwrap_or_else(|e|e.to_string()),13.,MUTED)))
            .child(panel().child(heading("Work performed")).child(pair("New content analyzed",s.parsed.to_string())).child(pair("Cached analyses reused",s.cached.to_string())).child(pair("Files excluded with diagnostics",s.skipped.len().to_string())).child(txt("Analysis time includes inventory, hashing and rule evaluation. Snapshot serialization and final database commit follow this measurement.",13.,MUTED)))
    }
    fn budget_view(&self, cx: &Context<Self>) -> Div {
        let config = self.store.setting::<ai::Config>("ai_config");
        let mut options = row().gap_2().flex_wrap();
        for n in [0, 2, 5, 10, 20] {
            options = options.child(button(
                format!("b{n}"),
                if n == 0 {
                    "Off".into()
                } else {
                    format!("{n} / day")
                },
                Action::Budget(n),
                n == self.budget,
                cx,
            ));
        }
        col().gap_4().child(row().gap_3().flex_wrap().child(metric("Daily request limit",self.budget,INK)).child(metric("Attempts today",self.spent,MINT)).child(metric("Paid credits","0",INK)))
           .child(panel().child(heading("Local generation budget")).child(options).child(txt("Limits reset at midnight UTC. An uncached attempt reserves one request before contacting Ollama, including failed attempts.",14.,MUTED))
             .child(pair("Provider","Ollama · 127.0.0.1:11434")).child(txt(match config {
                 Ok(c) => format!("{} · {} context tokens · {} output tokens", c.model, c.context_tokens, c.output_tokens),
                 Err(e) => format!("Model settings could not be read · {e}"),
             },14.,MUTED)).child(txt("Use the CLI’s ai-models and ai-config commands to choose an installed model and token limits.",13.,MUTED)).child(pair("Rate limit","1 generation attempt / minute"))
             .child(txt("Use Request local review on an individual finding. Fieldglass sends its rule description and remediation. Cached explanations are reused.",14.,MUTED)))
    }
}

fn optional_tool_panel(t: &crate::analyzers::ToolRun) -> Div {
    let mut summary = panel().child(pair(
        "Optional analyzer",
        format!(
            "{} {} · {} submitted · {} excluded · {} observations",
            t.tool.name(),
            t.version,
            t.eligible_inputs,
            t.skipped_inputs,
            t.normalized_observations
        ),
    ));
    for note in &t.incompleteness {
        summary = summary.child(txt(note.clone(), 13., MUTED));
    }
    summary
}
