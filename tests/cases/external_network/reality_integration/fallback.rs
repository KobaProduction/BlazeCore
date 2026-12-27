use super::*;

pub(super) fn fallback_settings() -> (
    String,
    u16,
    common::port_helper::PortHelper,
    common::test_fixture::RealityConfig,
) {
    use common::test_fixture::{RealityConfig, RealityInnerProtocol, generate_reality_keypair};

    // Create Reality server with known dest
    let mut port_helper = common::port_helper::PortHelper::new();
    let (ip, port) = port_helper.get_listener_port();
    let (private_key, _public_key) = generate_reality_keypair();

    let config = RealityConfig {
        private_key,
        public_key: String::new(), // Not used for server
        server_name: "www.google.com".to_string(),
        short_id: "0123456789abcdef".to_string(),
        dest: "www.google.com:443".to_string(),
        inner_protocol: RealityInnerProtocol::Vless,
    };
    (ip, port, port_helper, config)
}

pub(super) async fn request_fallback(
    ip: String,
    port: u16,
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    use common::curl::{CurlOptions, run_curl}; // Make a direct HTTPS request (plain TLS, no Reality auth) to the Reality server
    // The server will fail to authenticate and should fallback to google.com
    // Use --resolve to make curl send the correct SNI and connect to our Reality server
    let url = format!("https://www.google.com:{}/", port);

    let output = run_curl(
        &url,
        CurlOptions::new()
            .resolve(format!("www.google.com:{}:{}", port, ip))
            .insecure(true)
            .timeout(15),
    )
    .await?;
    Ok(output)
}

pub(super) fn assert_google_response(output: std::process::Output) {
    // Check that we got a response from google.com (not an error from Reality server)
    let body = String::from_utf8_lossy(&output.stdout);

    // Verify we got google's response (fallback worked)
    // Check for both HTML tags and google-specific content
    let has_html = body.to_lowercase().contains("<html");
    let has_google = body.contains("google") || body.contains("Google");

    assert!(
        output.status.success() && has_html && has_google,
        "Expected fallback to google.com with HTML content, but got error or wrong content.\nStatus: {:?}\nhas_html: {}\nhas_google: {}\nStderr: {}\nBody preview: {}",
        output.status.code(),
        has_html,
        has_google,
        String::from_utf8_lossy(&output.stderr),
        &body[..std::cmp::min(500, body.len())]
    );
}
