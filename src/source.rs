use crate::model::Analysis;
use anyhow::{Result, ensure};
use std::collections::HashMap;
use tree_sitter::{Node, Parser};

#[path = "semantic.rs"]
pub(crate) mod semantic;

fn text<'a>(node: Node, src: &'a str) -> &'a str {
    &src[node.byte_range()]
}
fn line(n: Node) -> u32 {
    n.start_position().row as u32 + 1
}
fn literal<'a>(n: Node, src: &'a str) -> Option<&'a str> {
    let s = text(n, src);
    (matches!(n.kind(), "string" | "template_string")
        && s.len() >= 2
        && !s.contains('$')
        && !s.contains('\\'))
    .then(|| &s[1..s.len() - 1])
}
fn member<'a>(n: Node, src: &'a str) -> Option<(&'a str, &'a str)> {
    let object = text(n.child_by_field_name("object")?, src);
    let property = if n.kind() == "subscript_expression" {
        literal(n.child_by_field_name("index")?, src)?
    } else {
        text(n.child_by_field_name("property")?, src)
    };
    Some((object, property))
}
fn option_value<'a>(object: Node<'a>, key: &str, src: &str) -> Option<Node<'a>> {
    let mut c = object.walk();
    let mut value = None;
    for p in object.named_children(&mut c) {
        if p.kind() == "comment" {
            continue;
        }
        if p.kind() != "pair" {
            value = None;
            continue;
        }
        if let Some(k) = p.child_by_field_name("key") {
            if k.kind() == "computed_property_name" {
                value = None
            } else if text(k, src).trim_matches(['\'', '"']) == key {
                value = p.child_by_field_name("value");
            }
        }
    }
    value
}
// Only propagate explicit, local flows. Unknown transformations terminate the trace.
#[derive(Clone, Default)]
struct Flow {
    values: HashMap<String, u32>,
    shadow: std::collections::HashSet<String>,
    jwt_modules: std::collections::HashSet<String>,
    helpers: HashMap<String, u32>,
}
impl Flow {
    fn bind(&mut self, name: &str) {
        self.helpers.remove(name);
        self.jwt_modules.remove(name);
        if matches!(
            name,
            "window" | "document" | "location" | "jwt" | "jsonwebtoken" | "require"
        ) {
            self.shadow.insert(name.to_owned());
        }
    }
    fn bind_params(&mut self, n: Node, s: &str, depth: u8) {
        if depth > 32 {
            return;
        }
        if n.kind() == "identifier" {
            self.bind(text(n, s));
            return;
        }
        let mut c = n.walk();
        for child in n.named_children(&mut c) {
            self.bind_params(child, s, depth + 1)
        }
    }
}
fn origin(n: Node, s: &str, env: &Flow, depth: u8) -> Option<u32> {
    if depth > 32 {
        return None;
    }
    match n.kind() {
        "identifier" => env.values.get(text(n, s)).copied(),
        "template_string" => {
            let mut cur = n.walk();
            n.named_children(&mut cur)
                .filter(|c| c.kind() == "template_substitution")
                .find_map(|c| origin(c.named_child(0)?, s, env, depth + 1))
        }
        "subscript_expression" | "member_expression" => {
            let (obj, prop) = member(n, s)?;
            if !env.shadow.contains(obj.split('.').next().unwrap_or(obj))
                && matches!(obj, "location" | "window.location" | "document.location")
                && matches!(prop, "hash" | "search" | "href")
            {
                Some(line(n))
            } else {
                None
            }
        }
        "parenthesized_expression" | "as_expression" | "non_null_expression" => {
            origin(n.named_child(0)?, s, env, depth + 1)
        }
        "call_expression" if n.child_by_field_name("arguments")?.named_child_count() == 0 => {
            let f = n.child_by_field_name("function")?;
            (f.kind() == "identifier")
                .then(|| env.helpers.get(text(f, s)).copied())
                .flatten()
        }
        "binary_expression"
            if n.child_by_field_name("operator")
                .is_some_and(|op| text(op, s) == "+") =>
        {
            origin(n.child_by_field_name("left")?, s, env, depth + 1)
                .or_else(|| origin(n.child_by_field_name("right")?, s, env, depth + 1))
        }
        _ => None,
    }
}
fn walk(n: Node, s: &str, env: &mut Flow, a: &mut Analysis, d: usize) {
    // A debug/instrumented walk frame can be much larger than a release
    // frame. Check before each descent instead of assuming 32 frames fit.
    stacker::maybe_grow(256 * 1024, 2 * 1024 * 1024, || walk_node(n, s, env, a, d));
}
fn walk_node(n: Node, s: &str, env: &mut Flow, a: &mut Analysis, d: usize) {
    if d > 1024 {
        a.incomplete = true;
        a.notes.insert(format!(
            "AST nesting exceeded 1,024 levels at a {} node. Some source checks were omitted.",
            n.kind()
        ));
        return;
    }
    let kind = n.kind();
    if matches!(
        kind,
        "function_declaration"
            | "method_definition"
            | "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
    ) && let Some(name) = n.child_by_field_name("name")
    {
        a.symbols
            .insert((line(n), crate::privacy::label(text(name, s))));
    }
    if matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "generator_function_declaration"
    ) {
        let mut local = Flow {
            shadow: env.shadow.clone(),
            ..Default::default()
        };
        if kind == "function_declaration"
            && n.child_by_field_name("name").is_some_and(|name| {
                matches!(
                    text(name, s),
                    "requireAdmin" | "requireAuth" | "requireRole" | "requirePermission"
                )
            })
            && let (Some(params), Some(body)) = (
                n.child_by_field_name("parameters"),
                n.child_by_field_name("body"),
            )
        {
            let mut cur = body.walk();
            let statements = body
                .named_children(&mut cur)
                .filter(|c| c.kind() != "comment")
                .collect::<Vec<_>>();
            if params.named_child_count() == 3
                && statements.len() == 1
                && matches!(
                    statements[0].kind(),
                    "expression_statement" | "return_statement"
                )
                && let Some(call) = statements[0]
                    .named_child(0)
                    .filter(|c| c.kind() == "call_expression")
            {
                let third = params.named_child(2).and_then(|p| {
                    if p.kind() == "required_parameter" {
                        p.child_by_field_name("pattern")
                    } else {
                        Some(p)
                    }
                });
                let pass = call
                    .child_by_field_name("function")
                    .zip(third)
                    .is_some_and(|(f, p)| f.kind() == "identifier" && text(f, s) == text(p, s));
                if pass
                    && call
                        .child_by_field_name("arguments")
                        .is_some_and(|a| a.named_child_count() == 0)
                {
                    a.issue("ACL-001","Medium","Named access guard forwards every invocation","The guard body consists solely of an unconditional call to the continuation.",
                                "Confirm enforcement earlier in the middleware chain or implement the intended access check in this guard.",line(n));
                }
            }
        }
        if let Some(params) = n
            .child_by_field_name("parameters")
            .or_else(|| n.child_by_field_name("parameter"))
        {
            local.bind_params(params, s, 0);
        }
        if let Some(body) = n.child_by_field_name("body") {
            walk(body, s, &mut local, a, d + 1)
        }
        return;
    }
    if kind == "if_statement" {
        let Some(condition) = n.child_by_field_name("condition") else {
            return;
        };
        walk(condition, s, env, a, d + 1);
        let constant = condition.named_child(0).map(|c| c.kind());
        let mut yes = env.clone();
        let mut no = env.clone();
        if constant != Some("false")
            && let Some(branch) = n.child_by_field_name("consequence")
        {
            walk(branch, s, &mut yes, a, d + 1);
        }
        if constant != Some("true")
            && let Some(branch) = n.child_by_field_name("alternative")
        {
            walk(branch, s, &mut no, a, d + 1);
        }
        match constant {
            Some("true") => *env = yes,
            Some("false") => *env = no,
            _ => {
                yes.values.extend(no.values);
                yes.helpers.retain(|k, v| no.helpers.get(k) == Some(v));
                *env = yes;
            }
        }
        return;
    }
    if matches!(
        kind,
        "switch_statement"
            | "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_statement"
            | "try_statement"
            | "ternary_expression"
            | "switch_case"
    ) {
        let mut c = n.walk();
        for child in n.named_children(&mut c) {
            walk(child, s, &mut env.clone(), a, d + 1)
        }
        env.values.clear();
        env.helpers.clear();
        return;
    }
    if matches!(kind, "program" | "statement_block") {
        let mut local = env.clone();
        let mut names = std::collections::HashSet::new();
        let mut c = n.walk();
        let mut declarations = Vec::new();
        for child in n.named_children(&mut c) {
            if matches!(child.kind(), "lexical_declaration" | "variable_declaration") {
                let mut dec = child.walk();
                for binding in child
                    .named_children(&mut dec)
                    .filter_map(|v| v.child_by_field_name("name"))
                {
                    let name = text(binding, s);
                    names.insert(name);
                    local.bind(name);
                    local.values.remove(name);
                }
            } else if child.kind() == "function_declaration"
                && let Some(name) = child.child_by_field_name("name")
            {
                declarations.push(child);
                names.insert(text(name, s));
                local.bind(text(name, s));
            }
        }
        for n in declarations {
            if let Some(name) = n.child_by_field_name("name") {
                let name = text(name, s);
                local.helpers.remove(name);
                if text(n, s).starts_with("function")
                    && n.child_by_field_name("parameters")
                        .is_some_and(|p| p.named_child_count() == 0)
                    && let Some(body) = n.child_by_field_name("body")
                    && body.named_child_count() == 1
                    && let Some(ret) = body
                        .named_child(0)
                        .filter(|r| r.kind() == "return_statement")
                    && let Some(expr) = ret
                        .named_child(0)
                        .filter(|v| v.kind() == "member_expression")
                    && let Some(start) = origin(expr, s, &local, 0)
                {
                    local.helpers.insert(name.into(), start);
                }
            }
        }
        for child in n.named_children(&mut c) {
            walk(child, s, &mut local, a, d + 1);
        }
        for name in names {
            local.values.remove(name);
            local.helpers.remove(name);
            if let Some(old) = env.values.get(name) {
                local.values.insert(name.into(), *old);
            }
            if let Some(old) = env.helpers.get(name) {
                local.helpers.insert(name.into(), *old);
            }
        }
        env.values = local.values;
        env.helpers = local.helpers;
        return;
    }
    if matches!(kind, "variable_declarator" | "assignment_expression") {
        let target = n.child_by_field_name(if kind == "variable_declarator" {
            "name"
        } else {
            "left"
        });
        let value = n.child_by_field_name(if kind == "variable_declarator" {
            "value"
        } else {
            "right"
        });
        if let Some(t) = target {
            let flow = value.and_then(|v| origin(v, s, env, 0));
            if t.kind() == "identifier" {
                let jwt = value.is_some_and(|v| {
                    v.kind() == "call_expression"
                        && !env.shadow.contains("require")
                        && v.child_by_field_name("function")
                            .is_some_and(|f| text(f, s) == "require")
                        && v.child_by_field_name("arguments")
                            .and_then(|a| a.named_child(0))
                            .and_then(|arg| literal(arg, s))
                            == Some("jsonwebtoken")
                });
                env.bind(text(t, s));
                if jwt {
                    env.jwt_modules.insert(text(t, s).into());
                }
                env.values.remove(text(t, s));
                if let Some(start) = flow {
                    env.values.insert(text(t, s).into(), start);
                }
            } else if let (Some((_, prop @ ("innerHTML" | "outerHTML"))), Some(start)) =
                (member(t, s), flow)
            {
                a.issue(
                    "DOM-001",
                    "Medium",
                    "Browser URL data reaches an HTML sink",
                    format!(
                        "URL source at line {start} can reach {prop} at line {}.",
                        line(n)
                    ),
                    "Use textContent for plain text or sanitize HTML with an appropriate library.",
                    line(n),
                );
            }
        }
    }
    if matches!(
        kind,
        "augmented_assignment_expression" | "update_expression"
    ) {
        env.values.clear()
    }
    if kind == "call_expression"
        && let (Some(f), Some(args)) = (
            n.child_by_field_name("function"),
            n.child_by_field_name("arguments"),
        )
    {
        let callee = text(f, s);
        if let Some(route) = args.named_child(0).and_then(|v| literal(v, s)) {
            if matches!(callee, "fetch" | "window.fetch") {
                let method = match args.named_child(1) {
                    None => Some("GET"),
                    Some(opts) if opts.kind() == "object" => {
                        if let Some(m) = option_value(opts, "method", s) {
                            literal(m, s)
                        } else if text(opts, s).contains("...") {
                            None
                        } else {
                            Some("GET")
                        }
                    }
                    _ => None,
                };
                a.edge(method.unwrap_or("HTTP"), route, "calls", line(n));
            } else if let Some((obj, m)) = member(f, s)
                && matches!(obj, "app" | "router" | "axios")
                && matches!(
                    m,
                    "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
                )
            {
                a.edge(
                    m,
                    route,
                    if obj == "axios" { "calls" } else { "defines" },
                    line(n),
                );
            }
        }
        if member(f, s).is_some_and(|(obj, m)| {
            m == "verify"
                && (env.jwt_modules.contains(obj)
                    || (matches!(obj, "jwt" | "jsonwebtoken") && !env.shadow.contains(obj)))
        }) && args
            .named_child(2)
            .and_then(|o| option_value(o, "ignoreExpiration", s))
            .is_some_and(|v| v.kind() == "true")
        {
            a.issue(
                "AUTH-001",
                "Medium",
                "Token expiration verification disabled",
                "JWT verification explicitly sets ignoreExpiration to true.",
                "Enable expiration validation and handle expired tokens explicitly.",
                line(n),
            );
        }
    }
    let mut c = n.walk();
    for child in n.named_children(&mut c) {
        walk(child, s, env, a, d + 1)
    }
}
pub fn analyze(kind: &str, s: &str, a: &mut Analysis) -> Result<()> {
    let mut parser = Parser::new();
    let language = match kind {
        "TS" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        "TSX" => tree_sitter_typescript::LANGUAGE_TSX,
        _ => tree_sitter_javascript::LANGUAGE,
    };
    parser.set_language(&language.into())?;
    let tree = parser
        .parse(s, None)
        .ok_or_else(|| anyhow::anyhow!("parser stopped"))?;
    ensure!(
        !tree.root_node().has_error(),
        "invalid source syntax; AST checks skipped"
    );
    a.executed(&["DOM-001", "ACL-001", "AUTH-001"]);
    walk(tree.root_node(), s, &mut Flow::default(), a, 0);
    semantic::inspect(tree.root_node(), s, a);
    Ok(())
}
