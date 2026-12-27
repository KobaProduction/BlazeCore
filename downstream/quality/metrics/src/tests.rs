use super::analyse;

fn metrics(source: &str) -> Vec<String> {
    analyse(source)
        .unwrap()
        .issues
        .into_iter()
        .map(|line| line.split('\t').nth(2).unwrap().to_owned())
        .collect()
}

#[test]
fn file_limit_includes_comments() {
    assert!(metrics(&"//\r\n".repeat(500)).is_empty());
    assert_eq!(metrics(&"//\r\n".repeat(501)), ["file_lines"]);
}

#[test]
fn body_limit_excludes_signature_and_braces() {
    let source = |n| format!("fn demo(\n) {{\nx();\n{}x();\n}}", "//\n".repeat(n));
    assert!(metrics(&source(18)).is_empty());
    assert_eq!(metrics(&source(19)), ["body_lines"]);
}

#[test]
fn checks_trait_signatures_and_counts_self() {
    let source =
        |tail| format!("trait T {{ fn f(&self, a: bool, b: i32, c: i32, d: i32, e: i32{tail}); }}");
    assert!(metrics(&source("")).is_empty());
    assert_eq!(
        metrics(&source(", f: bool")),
        ["arguments", "bool_arguments"]
    );
}

#[test]
fn weighted_statements_include_depth() {
    let source = |condition| format!("fn f() {{ if {condition} {{ {} }} }}", "if ok {}".repeat(7));
    assert!(metrics(&source("ready")).is_empty());
    assert_eq!(metrics(&source("ready && ok")), ["weighted_ast"]);
}

#[test]
fn test_and_inactive_methods_are_measured() {
    let source = |n| {
        format!(
            "#[cfg(any())] impl T {{ #[test] fn f() {{ {} }} }}",
            "if x {}".repeat(n)
        )
    };
    assert!(metrics(&source(9)).is_empty());
    assert_eq!(metrics(&source(10)), ["cyclomatic"]);
}

#[test]
fn nesting_handles_chains_and_local_functions() {
    let source =
        |body| format!("fn f() {{ if a {{}} else if b {{ loop {{ while c {{ {body} }} }} }} }}");
    assert!(metrics(&source("fn g() { if x {} }")).is_empty());
    assert_eq!(metrics(&source("if x {}")), ["nesting"]);
}

#[test]
fn branches_include_short_circuit_and_try() {
    let source = |n| format!("fn f() {{ if {} ready {{ run()?; }} }}", "a && ".repeat(n));
    assert!(metrics(&source(8)).is_empty());
    assert_eq!(metrics(&source(9)), ["cyclomatic"]);
}

#[test]
fn test_cognitive_limit_covers_plain_and_async_tests() {
    for attr in ["test", "tokio::test(start_paused=true)"] {
        let source = |last| {
            format!(
                "#[{attr}] fn f() {{ {} if x {{}} {last} }}",
                "if x {} else {}".repeat(7)
            )
        };
        assert!(metrics(&source("")).is_empty());
        assert_eq!(metrics(&source("else {}")), ["cognitive"]);
    }
}

#[test]
fn cognitive_counts_nesting_chains_and_boolean_sequences() {
    let block = syn::parse_quote!({
        if a && b && c || d {
            loop {
                break;
            }
        } else if e {
        } else {
        }
    });
    let measured = super::flow::measure(&block);
    assert_eq!(measured.cognitive, 7);
    assert_eq!(measured.decisions, 6);
}

#[test]
fn parse_failure_is_an_error() {
    assert!(analyse("fn broken(").is_err());
}

#[test]
fn six_arguments_pass_and_seven_fail() {
    let source = |extra| format!("fn f(a:u8,b:u8,c:u8,d:u8,e:u8,f:u8{extra}) {{}}");
    assert!(metrics(&source("")).is_empty());
    assert_eq!(metrics(&source(",g:u8")), ["arguments"]);
}

#[test]
fn methods_count_self_regardless_of_trait_path() {
    for target in [
        "T",
        "Contract for T",
        "crate::Contract for T",
        "::dep::Contract for T",
    ] {
        let source = |extra: &str, body: &str| {
            format!("impl {target} {{ fn f(&self,a:u8,b:u8,c:u8,d:u8,e:u8{extra}) {{ {body} }} }}")
        };
        assert!(metrics(&source("", "")).is_empty());
        assert_eq!(metrics(&source(",f:u8", "")), ["arguments"]);
        assert_eq!(metrics(&source("", &"if x {}".repeat(10))), ["cyclomatic"]);
        let nested = "impl U { fn own(self,a:u8,b:u8,c:u8,d:u8,e:u8,f:u8){} }";
        assert_eq!(metrics(&source("", nested)), ["arguments"]);
    }
}

#[test]
fn rejects_local_unused_variable_suppression() {
    for level in ["allow", "expect"] {
        for lint in ["unused_variables", "unused", "warnings"] {
            let item = format!("#[{level}(dead_code, {lint}, reason = \"test\")] fn f() {{}}");
            assert_eq!(metrics(&item), ["unused_variables_suppression"]);
        }
    }
}

#[test]
fn checks_inner_conditional_and_macro_attributes() {
    for source in [
        "#![allow(unused_variables)]",
        "fn f() { #[expect(unused)] let v = 1; }",
        "#[cfg_attr(any(), inline, cfg_attr(unix, allow(warnings)))] fn f() {}",
        "macro_rules! x { ($c:meta) => { #[cfg_attr($c, allow(unused))] fn f() {} }; }",
        "use_item! { #![expect(r#unused_variables)] }",
    ] {
        assert_eq!(
            metrics(source),
            ["unused_variables_suppression"],
            "{source}"
        );
    }
}

#[test]
fn accepts_other_attributes_and_quoted_examples() {
    let source = r##"
        #![allow(unused_imports)]
        #[cfg_attr(test, expect(dead_code))]
        #[deny(unused_variables)]
        fn f() {
            // #[expect(unused)]
            show!("#[allow(warnings)]");
        }
    "##;
    assert!(metrics(source).is_empty());
}
