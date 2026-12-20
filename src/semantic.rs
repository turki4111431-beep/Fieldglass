use super::{Flow, line, literal, member, origin, text};
use crate::model::{Analysis, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tree_sitter::Node;

const LIMIT: usize = 4096;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Module {
    exports: BTreeMap<String, Return>,
    sinks: Vec<PendingSink>,
    boundary: bool,
}

impl Module {
    pub fn observations(&self) -> usize {
        self.exports.len() + self.sinks.len()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Return {
    Browser(u32),
    Constant,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Binding {
    path: String,
    name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingSink {
    binding: Binding,
    line: u32,
}

fn safe_path(value: &str) -> bool {
    crate::privacy::label(value) == value
        && value.len() <= 240
        && (value.starts_with("./") || value.starts_with("../"))
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"./_-".contains(&c))
        && value.split('/').all(|s| !s.is_empty())
}

fn safe_symbol(value: &str) -> bool {
    crate::privacy::label(value) == value
        && !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_$".contains(&c))
}

fn read_import(n: Node, src: &str, bindings: &mut BTreeMap<String, Binding>) {
    if text(n, src).starts_with("import type") {
        return;
    }
    let Some(path) = n
        .child_by_field_name("source")
        .and_then(|v| literal(v, src))
    else {
        return;
    };
    if !safe_path(path) {
        return;
    }
    let Some(clause) = n.named_child(0).filter(|v| v.kind() == "import_clause") else {
        return;
    };
    let mut cur = clause.walk();
    let Some(named) = clause
        .named_children(&mut cur)
        .find(|n| n.kind() == "named_imports")
    else {
        return;
    };
    let mut cur = named.walk();
    for spec in named.named_children(&mut cur).take(LIMIT) {
        if text(spec, src).starts_with("type ") {
            continue;
        }
        let Some(export) = spec.child_by_field_name("name") else {
            continue;
        };
        let local = spec.child_by_field_name("alias").unwrap_or(export);
        let (local, export) = (text(local, src), text(export, src));
        if safe_symbol(local) && safe_symbol(export) {
            bindings.insert(
                local.into(),
                Binding {
                    path: path.into(),
                    name: export.into(),
                },
            );
        }
    }
}

fn exported_return<'s>(n: Node, src: &'s str) -> Option<(&'s str, Return)> {
    let f = n.child_by_field_name("declaration")?;
    if f.kind() != "function_declaration"
        || !text(f, src).starts_with("function")
        || f.child_by_field_name("parameters")?.named_child_count() != 0
        || text(n, src).starts_with("export default")
    {
        return None;
    }
    let name = text(f.child_by_field_name("name")?, src);
    let body = f.child_by_field_name("body")?;
    let mut cur = body.walk();
    let mut statements = body
        .named_children(&mut cur)
        .filter(|c| c.kind() != "comment");
    let ret = statements.next()?;
    if !safe_symbol(name) || ret.kind() != "return_statement" || statements.next().is_some() {
        return None;
    }
    let expr = ret.named_child(0)?;
    let value = if let Some(line) = origin(expr, src, &Flow::default(), 0) {
        Return::Browser(line)
    } else if matches!(expr.kind(), "string" | "number" | "true" | "false" | "null") {
        Return::Constant
    } else {
        return None;
    };
    Some((name, value))
}

fn call(n: Node, src: &str, bindings: &BTreeMap<String, Binding>) -> Option<Binding> {
    if n.kind() == "call_expression" && n.child_by_field_name("arguments")?.named_child_count() == 0
    {
        let method = n.child_by_field_name("function")?;
        return bindings.get(text(method, src)).cloned();
    }
    None
}

#[derive(Clone, Default)]
struct Locals {
    callables: BTreeMap<String, Binding>,
    values: BTreeMap<String, Binding>,
}

fn walk_statement(n: Node, src: &str, env: &mut Locals, out: &mut Module, depth: usize) -> bool {
    if depth > 32 || out.sinks.len() >= LIMIT {
        return false;
    }
    match n.kind() {
        "comment" | "import_statement" => true,
        "function_declaration" => {
            if let Some(name) = n.child_by_field_name("name") {
                env.callables.remove(text(name, src));
                env.values.remove(text(name, src));
            }
            true
        }
        "export_statement" => n
            .child_by_field_name("declaration")
            .is_some_and(|d| d.kind() == "function_declaration"),
        "lexical_declaration" if text(n, src).starts_with("const ") => {
            let mut c = n.walk();
            for declaration in n.named_children(&mut c).filter(|c| c.kind() != "comment") {
                let Some(name) = declaration
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "identifier")
                else {
                    return false;
                };
                let Some(init) = declaration.child_by_field_name("value") else {
                    return false;
                };
                let id = text(name, src);
                env.values.remove(id);
                env.callables.remove(id);
                if let Some(v) = call(init, src, &env.callables)
                    .or_else(|| env.values.get(text(init, src)).cloned())
                {
                    env.values.insert(id.into(), v);
                } else if let Some(binding) = env.callables.get(text(init, src)).cloned() {
                    env.callables.insert(id.into(), binding);
                }
            }
            true
        }
        "if_statement" => {
            let Some(condition) = n
                .child_by_field_name("condition")
                .and_then(|c| c.named_child(0))
            else {
                return false;
            };
            let branch = match condition.kind() {
                "true" => n.child_by_field_name("consequence"),
                "false" => n
                    .child_by_field_name("alternative")
                    .and_then(|a| a.named_child(0)),
                _ => return false,
            };
            branch.is_none_or(|b| walk_statement(b, src, &mut env.clone(), out, depth + 1))
        }
        "statement_block" => {
            let mut c = n.walk();
            let mut local = env.clone();
            // Start a new conservative scope when child declarations could shadow a name.
            if n.named_children(&mut c).any(|child| {
                matches!(
                    child.kind(),
                    "lexical_declaration"
                        | "variable_declaration"
                        | "function_declaration"
                        | "class_declaration"
                )
            }) {
                return false;
            }
            n.named_children(&mut c)
                .all(|child| walk_statement(child, src, &mut local, out, depth + 1))
        }
        "expression_statement" => {
            let Some(expr) = n
                .named_child(0)
                .filter(|c| c.kind() == "assignment_expression")
            else {
                return false;
            };
            let Some(lhs) = expr.child_by_field_name("left") else {
                return false;
            };
            let Some(rhs) = expr.child_by_field_name("right") else {
                return false;
            };
            if !member(lhs, src).is_some_and(|(_, p)| matches!(p, "innerHTML" | "outerHTML")) {
                return false;
            }
            if let Some(binding) =
                call(rhs, src, &env.callables).or_else(|| env.values.get(text(rhs, src)).cloned())
            {
                out.sinks.push(PendingSink {
                    binding,
                    line: line(expr),
                });
            }
            true
        }
        _ => false,
    }
}

pub(super) fn inspect(root: Node, src: &str, analysis: &mut Analysis) {
    let mut env = Locals::default();
    let mut cur = root.walk();
    for node in root.named_children(&mut cur) {
        if node.kind() == "import_statement" && env.callables.len() < LIMIT {
            read_import(node, src, &mut env.callables);
        }
    }
    // Restrict summaries to declaration-only modules. Other top-level code can mutate
    // the export or replace assumptions about the browser environment.
    let mut cur = root.walk();
    let declarations_only = root.named_children(&mut cur).all(|n| {
        if n.kind() == "comment" {
            return true;
        }
        let decl = if n.kind() == "export_statement" {
            n.child_by_field_name("declaration")
        } else {
            Some(n)
        };
        decl.filter(|d| d.kind() == "function_declaration")
            .and_then(|d| d.child_by_field_name("name"))
            .is_some_and(|id| !matches!(text(id, src), "location" | "window" | "document"))
    });
    let mut module = Module::default();
    for node in root.named_children(&mut cur) {
        if node.kind() == "comment" {
            continue;
        }
        if declarations_only && let Some((name, summary)) = exported_return(node, src) {
            if module.exports.len() == LIMIT {
                module.boundary = true;
                break;
            }
            module.exports.insert(name.into(), summary);
        }
    }
    if !env.callables.is_empty() {
        let mut cur = root.walk();
        if !root
            .named_children(&mut cur)
            .all(|n| walk_statement(n, src, &mut env, &mut module, 0))
        {
            module.boundary = true;
        }
    }
    analysis.module = module;
}

fn relative_path(parent: &str, request: &str) -> Option<String> {
    let mut components: Vec<_> = parent.split('/').collect();
    components.pop()?;
    for part in request.split('/') {
        match part {
            "." => (),
            ".." => {
                components.pop()?;
            }
            name => components.push(name),
        }
    }
    Some(components.join("/"))
}

pub(crate) fn resolve(snapshot: &mut Snapshot) {
    // Only resolve against the analyzed artifacts in this run. Never open an import path.
    let paths: BTreeMap<_, _> = snapshot
        .assets
        .iter()
        .filter(|a| matches!(a.kind.as_str(), "JS" | "TS" | "TSX") && !a.result.incomplete)
        .map(|a| (a.path.as_str(), &a.result.module))
        .collect();
    let mut decisions = Vec::new();
    for (index, asset) in snapshot.assets.iter().enumerate() {
        if asset.result.incomplete {
            continue;
        }
        for sink in &asset.result.module.sinks {
            let result = relative_path(&asset.path, &sink.binding.path)
                .and_then(|relative| {
                    if let Some((path, module)) = paths.get_key_value(relative.as_str()) {
                        return Some((*path, *module));
                    }
                    let mut candidates = [".js", ".ts", ".tsx", ".mjs", ".mts"]
                        .into_iter()
                        .filter_map(|ext| {
                            paths
                                .get_key_value(format!("{relative}{ext}").as_str())
                                .map(|(path, module)| (*path, *module))
                        });
                    let first = candidates.next()?;
                    candidates.next().is_none().then_some(first)
                })
                .and_then(|(path, module)| {
                    module
                        .exports
                        .get(&sink.binding.name)
                        .map(|r| (path.to_owned(), r.clone()))
                });
            decisions.push((index, sink.line, result));
        }
    }
    for asset in &mut snapshot.assets {
        if asset.result.module.boundary {
            asset.result.incomplete = true;
            asset.result.notes.insert("Cross-module flow stopped at an unsupported statement, control-flow boundary, or analysis limit.".into());
        }
    }
    for (index, sink, decision) in decisions {
        let a = &mut snapshot.assets[index].result;
        a.executed(&["DOM-002"]);
        match decision {
            Some((path, Return::Browser(source))) => {
                a.issue("DOM-002","Medium","Imported browser URL data reaches an HTML sink",
                    format!("Named import resolves to {path} · line {source}. Its return value flows to an HTML assignment at line {sink}."),
                    "Use textContent for plain text or inspect and sanitize the HTML before assignment.",sink);
            }
            Some((_, Return::Constant)) => (),
            None => {
                a.incomplete = true;
                a.notes.insert("A potential imported HTML input could not be resolved to a supported return summary. Review the source manually.".into());
            }
        }
    }
}
