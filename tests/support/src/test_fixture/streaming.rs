use super::*;

impl BuiltFixture {
    /// Test a streaming request to the local HTTP/HTTPS server (discards output to /dev/null)
    /// This is useful for benchmarking large transfers without memory buffering.
    /// Returns the time taken in milliseconds.
    pub async fn test_local_server_streaming(
        &self,
        path: &str,
        insecure: bool,
        timeout_secs: u32,
    ) -> Result<std::time::Duration, Box<dyn std::error::Error>> {
        let url = self.local_url(path, insecure)?;
        let options = self
            .request_options(insecure, timeout_secs)
            .discard_output(true);

        let start = std::time::Instant::now();
        let output = crate::curl::run_curl(&url, options).await?;
        let elapsed = start.elapsed();

        assert!(
            output.status.success(),
            "curl failed with exit code: {:?}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );

        Ok(elapsed)
    }
}
