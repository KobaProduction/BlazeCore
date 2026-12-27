use super::*;
use std::path::{Path, PathBuf};
#[test]
fn test_example_files_load_and_validate() {
    let example_files = examples();
    assert!(!example_files.is_empty(), "No example JSON files found");
    println!("Found {} example files to test", example_files.len());

    let mut failures = Vec::new();
    for example in &example_files {
        if let Err(error) = validate_example(example) {
            failures.push(format!("- {}: {error}", example.display()));
        }
    }
    if !failures.is_empty() {
        panic!(
            "Example config validation failed for {} files:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}
fn examples() -> Vec<PathBuf> {
    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");

    // Read all JSON files in the examples directory
    let mut example_files: Vec<PathBuf> = std::fs::read_dir(&examples_dir)
        .expect("Failed to read examples directory")
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            if path.extension()?.to_str()? == "json" {
                Some(path)
            } else {
                None
            }
        })
        .collect();

    // Sort files for consistent test output
    example_files.sort();
    example_files
}

fn validate_example(example_file: &Path) -> Result<(), String> {
    let content =
        std::fs::read_to_string(example_file).map_err(|e| format!("Failed to read file: {e}"))?;
    let mut configs = crate::config::load_config_str(&content)
        .map_err(|e| format!("Failed to parse JSON: {e}"))?;
    let mut compiler = crate::rules::Compiler::default();
    let compiled = crate::rule_set::anchor(&mut configs, example_file)
        .and_then(|()| crate::rule_set::load(&mut configs, &mut compiler))
        .and_then(|()| crate::config::rule_visit::compile(&mut configs, &mut compiler));
    compiled.map_err(|e| format!("invalid rules: {e}"))?;
    if example_file.file_name().unwrap() == "mixed.json" {
        validate_mixed(configs);
    }
    Ok(())
}
fn validate_mixed(mut configs: Vec<Config>) {
    let certificate = rcgen::generate_simple_self_signed(vec!["proxy.local".into()]).unwrap();
    for config in &mut configs {
        if let Config::Server(server) = config
            && let crate::config::ServerProxyConfig::Tls { tls_targets, .. } = &mut server.protocol
        {
            for target in tls_targets.values_mut() {
                target.cert = certificate.cert.pem();
                target.key = certificate.signing_key.serialize_pem();
            }
        }
    }
    crate::config::create_server_configs(configs).expect("mixed example must pass full validation");
}
