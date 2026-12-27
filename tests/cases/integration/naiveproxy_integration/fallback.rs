use super::*;

pub(super) async fn fallback_server(
    fallback_path: &str,
) -> Result<common::test_fixture::BuiltFixture, Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_server_with_fallback(
            "naiveuser",
            "naivepass123",
            "test.naive.local",
            fallback_path,
        )
        .build()
        .await?;
    Ok(fixture)
}

pub(super) async fn probe(
    version: &str,
    method: &str,
    expected: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = fallback_directory()?;
    let fixture = fallback_server(temp_dir.path().to_str().unwrap()).await?;

    let server_ip = fixture.entry_ip();
    let server_port = fixture.entry_port();
    let sni = "test.naive.local";
    let resolve_entry = format!("{}:{}:{}", sni, server_port, server_ip);
    let options = probe_options(version, method, resolve_entry);
    let output =
        common::curl::run_curl(&format!("https://{}:{}/", sni, server_port), options).await?;

    assert_eq!(common::curl::response_status(&output), Some(expected));

    Ok(())
}

fn probe_options(version: &str, method: &str, resolve_entry: String) -> common::curl::CurlOptions {
    // HTTP/1.1 CONNECT should return 400 Bad Request (not 407 Proxy Auth Required)
    common::curl::CurlOptions::new()
        .insecure(true)
        .timeout(10)
        .http_version(version)
        .method(method)
        .headers_to_stderr(true)
        .resolve(&resolve_entry)
}

pub(super) async fn check_file(
    fixture: &common::test_fixture::BuiltFixture,
    path: &str,
    expected: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let server_ip = fixture.entry_ip();
    let server_port = fixture.entry_port();
    let sni = "test.naive.local";

    // Use --resolve to map the SNI hostname to the test server IP
    let resolve_entry = format!("{}:{}:{}", sni, server_port, server_ip);

    // Test: Direct HTTPS request (non-CONNECT, no auth) should get index.html
    let options = common::curl::CurlOptions::new()
        .insecure(true)
        .timeout(10)
        .fail_on_http_error(expected.is_none())
        .resolve(&resolve_entry);
    let url = format!("https://{sni}:{server_port}/{path}");
    let output = common::curl::run_curl(&url, options).await?;
    assert_file(output, expected, path);
    Ok(())
}

fn assert_file(output: std::process::Output, expected: Option<&str>, path: &str) {
    let body = String::from_utf8_lossy(&output.stdout);
    if let Some(expected) = expected {
        assert!(
            output.status.success(),
            "Failed request {path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(body.contains(expected), "Unexpected {path}: {body}");
    } else {
        assert!(!output.status.success(), "Unexpected success: {path}");
    }
}

pub(super) fn static_files() -> std::io::Result<tempfile::TempDir> {
    use std::fs;
    use tempfile::tempdir;

    // Create a temp directory with test files
    let temp_dir = tempdir()?;
    let index_content = b"<html><body>Hello from fallback!</body></html>";
    let test_content = b"Test file content 12345";

    fs::write(temp_dir.path().join("index.html"), index_content)?;
    fs::write(temp_dir.path().join("test.txt"), test_content)?;

    // Create subdir with file
    fs::create_dir(temp_dir.path().join("subdir"))?;
    fs::write(
        temp_dir.path().join("subdir").join("nested.txt"),
        b"Nested file",
    )?;
    Ok(temp_dir)
}

pub(super) async fn check_head(
    fixture: &common::test_fixture::BuiltFixture,
    content: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let server_ip = fixture.entry_ip();
    let server_port = fixture.entry_port();
    let sni = "test.naive.local";
    let resolve_entry = format!("{}:{}:{}", sni, server_port, server_ip);

    // HEAD should return headers (including content-length) but empty body
    let options = common::curl::CurlOptions::new()
        .insecure(true)
        .timeout(10)
        .method("HEAD")
        .include_headers(true)
        .resolve(&resolve_entry);
    let output = common::curl::run_curl(
        &format!("https://{}:{}/test.txt", sni, server_port),
        options,
    )
    .await?;
    assert_head_response(&output, content);
    Ok(())
}

pub(super) fn assert_head_response(output: &std::process::Output, content: &[u8]) {
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Should have Content-Length header matching file size
    assert!(
        stdout.contains(&format!("content-length: {}", content.len()))
            || stdout.contains(&format!("Content-Length: {}", content.len())),
        "Expected content-length header with value {}, got: {}",
        content.len(),
        stdout
    );
    assert_empty_body(&stdout);
}

fn assert_empty_body(stdout: &str) {
    // Body should be empty (only headers in output when using -i)
    // The actual body part after headers should be empty
    let parts: Vec<&str> = stdout.splitn(2, "\r\n\r\n").collect();
    if parts.len() > 1 {
        assert!(
            parts[1].trim().is_empty(),
            "Expected empty body for HEAD, got: {}",
            parts[1]
        );
    }
}

pub(super) fn fallback_directory() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    use std::fs;
    use tempfile::tempdir;

    // Create a temp directory for fallback
    let temp_dir = tempdir()?;
    fs::write(temp_dir.path().join("index.html"), b"<html>Fallback</html>")?;
    Ok(temp_dir)
}

pub(super) async fn check_challenge(
    fixture: common::test_fixture::BuiltFixture,
) -> Result<(), Box<dyn std::error::Error>> {
    let server_ip = fixture.entry_ip();
    let server_port = fixture.entry_port();
    let sni = NAIVE_TEST_HOST;
    let resolve_entry = format!("{}:{}:{}", sni, server_port, server_ip);

    // Direct GET should return 401 Unauthorized (not 407 Proxy Auth Required)
    let options = common::curl::CurlOptions::new()
        .insecure(true)
        .timeout(10)
        .headers_to_stderr(true)
        .resolve(&resolve_entry);
    let output =
        common::curl::run_curl(&format!("https://{}:{}/", sni, server_port), options).await?;

    assert_eq!(common::curl::response_status(&output), Some(401));

    Ok(())
}
