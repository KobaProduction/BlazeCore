mod flow;
mod lint_policy;
#[cfg(test)]
mod tests;

use std::{env, fs, process::ExitCode};
use syn::{
    Block, FnArg, Signature, Type,
    visit::{self, Visit},
};

#[derive(Default)]
struct Report {
    issues: Vec<String>,
}

impl Report {
    fn check(&mut self, line: usize, name: &str, metric: &str, (value, limit): (usize, usize)) {
        if value > limit {
            self.issues
                .push(format!("{line}\t{name}\t{metric}\t{value}\t{limit}"));
        }
    }

    fn signature(&mut self, sig: &Signature) {
        let line = sig.ident.span().start().line;
        let name = sig.ident.to_string();
        let flags = sig.inputs.iter().filter(|arg| is_flag(arg)).count();
        self.check(line, &name, "arguments", (sig.inputs.len(), 6));
        self.check(line, &name, "bool_arguments", (flags, 1));
    }

    fn function(&mut self, sig: &Signature, block: &Block, attrs: &[syn::Attribute]) {
        let line = sig.ident.span().start().line;
        let name = sig.ident.to_string();
        let flow = flow::measure(block);
        self.check(line, &name, "body_lines", (body_lines(block), 20));
        self.check(line, &name, "cyclomatic", (flow.decisions + 1, 10));
        self.check(line, &name, "weighted_ast", (flow.weight, 15));
        self.check(line, &name, "nesting", (flow.nesting, 3));
        if attrs.iter().any(is_test) {
            self.check(line, &name, "cognitive", (flow.cognitive, 15));
        }
    }
}

fn is_test(attr: &syn::Attribute) -> bool {
    attr.path()
        .segments
        .last()
        .is_some_and(|part| part.ident == "test")
}

fn is_flag(arg: &FnArg) -> bool {
    let FnArg::Typed(arg) = arg else { return false };
    let mut ty = arg.ty.as_ref();
    while let Type::Paren(inner) = ty {
        ty = &inner.elem;
    }
    matches!(ty, Type::Path(path) if path.path.segments.last().is_some_and(|s| s.ident == "bool"))
}

fn body_lines(block: &Block) -> usize {
    use syn::spanned::Spanned;
    let Some(first) = block.stmts.first() else {
        return 0;
    };
    let last = block.stmts.last().unwrap();
    last.span().end().line - first.span().start().line + 1
}

impl<'ast> Visit<'ast> for Report {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        lint_policy::attribute(self, &attr.meta);
        visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        lint_policy::macro_tokens(self, mac.tokens.clone());
        visit::visit_macro(self, mac);
    }

    fn visit_signature(&mut self, sig: &'ast Signature) {
        self.signature(sig);
        visit::visit_signature(self, sig);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.sig, &item.block, &item.attrs);
        visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.function(&item.sig, &item.block, &item.attrs);
        visit::visit_impl_item_fn(self, item);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(body) = &item.default {
            self.function(&item.sig, body, &item.attrs);
        }
        visit::visit_trait_item_fn(self, item);
    }
}

fn analyse(source: &str) -> syn::Result<Report> {
    let mut report = Report::default();
    report.check(1, "-", "file_lines", (source.lines().count(), 500));
    report.visit_file(&syn::parse_file(source)?);
    Ok(report)
}

fn inspect_file(path: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let source = fs::read_to_string(path)?;
    let report = analyse(&source).map_err(|error| format!("{path}: {error}"))?;
    for issue in &report.issues {
        println!("{path}\t{issue}");
    }
    Ok(report.issues.len())
}

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let manifest = fs::read_to_string(env::args_os().nth(1).ok_or("missing source list")?)?;
    if manifest.trim().is_empty() {
        return Err("empty source list".into());
    }
    let mut violations = 0;
    for path in manifest.lines() {
        violations += inspect_file(path)?;
    }
    eprintln!(
        "{violations} violations across {} checked files",
        manifest.lines().count()
    );
    Ok(if violations == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
