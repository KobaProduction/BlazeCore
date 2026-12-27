use super::*;

pub(super) async fn http() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;

    // Verify TUN is configured
    assert!(fixture.is_tun_entry(), "Should be TUN entry");
    eprintln!("[TEST] TUN interface: {:?}", fixture.tun_interface());
    eprintln!(
        "[TEST] Virtual server IP: {:?}",
        fixture.tun_virtual_server_ip()
    );

    // Test basic HTTP request through TUN
    let response = fixture.test_local_server_via_tun("/bytes/1024").await?;
    assert_eq!(response.len(), 1024, "Expected 1024 bytes response");

    eprintln!(
        "[TEST] ✓ SUCCESS: Received {} bytes through TUN!",
        response.len()
    );
    Ok(())
}

pub(super) async fn verified_curl() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;

    // Use curl to download 10MB verified via TUN
    let response = fixture
        .test_local_server_via_tun("/bytes_verified/10485760")
        .await?;

    // Response should be 10MB + 32 bytes (digest)
    let expected_size = 10 * 1024 * 1024 + 32;
    assert_eq!(
        response.len(),
        expected_size,
        "Expected {} bytes, got {}",
        expected_size,
        response.len()
    );

    eprintln!("[TEST] ✓ SUCCESS: 10MB+32 verified transfer via curl through TUN!",);
    Ok(())
}

pub(super) async fn verified() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;

    // 10MB verified transfer
    let data_size = 10 * 1024 * 1024;
    let elapsed = fixture
        .test_local_server_streaming_verified_via_tun(data_size, 60)
        .await?;

    let mb_per_sec = (data_size as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    eprintln!(
        "[TEST] ✓ SUCCESS: 10MB verified transfer in {:.2}s ({:.2} MB/s)",
        elapsed.as_secs_f64(),
        mb_per_sec
    );
    Ok(())
}

pub(super) async fn streaming_500mb() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;

    // 500MB streaming transfer using curl
    let elapsed = fixture
        .test_local_server_streaming_via_tun("/bytes/524288000", 120)
        .await?;

    let mb_per_sec = 500.0 / elapsed.as_secs_f64();
    eprintln!(
        "[TEST] ✓ SUCCESS: 500MB streaming transfer in {:.2}s ({:.2} MB/s)",
        elapsed.as_secs_f64(),
        mb_per_sec
    );
    Ok(())
}

pub(super) async fn streaming_1gb_single() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;

    // 1GB in a single transfer
    let elapsed = fixture
        .test_local_server_streaming_via_tun("/bytes/1073741824", 120)
        .await?;

    let mb_per_sec = 1024.0 / elapsed.as_secs_f64();
    eprintln!(
        "[TEST] ✓ SUCCESS: 1GB single streaming transfer in {:.2}s ({:.2} MB/s)",
        elapsed.as_secs_f64(),
        mb_per_sec
    );
    Ok(())
}

pub(super) async fn verified_500mb() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;

    // 500MB verified transfer
    let data_size = 500 * 1024 * 1024;
    let elapsed = fixture
        .test_local_server_streaming_verified_via_tun(data_size, 120)
        .await?;

    let mb_per_sec = (data_size as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    eprintln!(
        "[TEST] ✓ SUCCESS: 500MB verified transfer in {:.2}s ({:.2} MB/s)",
        elapsed.as_secs_f64(),
        mb_per_sec
    );
    Ok(())
}

pub(super) async fn streaming() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;

    // 100MB streaming transfer
    let elapsed = fixture
        .test_local_server_streaming_via_tun("/bytes/104857600", 60)
        .await?;

    let mb_per_sec = 100.0 / elapsed.as_secs_f64();
    eprintln!(
        "[TEST] ✓ SUCCESS: 100MB streaming transfer in {:.2}s ({:.2} MB/s)",
        elapsed.as_secs_f64(),
        mb_per_sec
    );
    Ok(())
}

pub(super) async fn streaming_2gb() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = http_fixture().await?;
    let total_elapsed = transfer_rounds(&fixture).await?;

    let mb_per_sec = 2000.0 / total_elapsed.as_secs_f64();
    eprintln!(
        "[TEST] ✓ SUCCESS: 2GB (20x100MB) streaming transfer in {:.2}s ({:.2} MB/s)",
        total_elapsed.as_secs_f64(),
        mb_per_sec
    );
    Ok(())
}

async fn transfer_rounds(
    fixture: &common::test_fixture::BuiltFixture,
) -> Result<Duration, Box<dyn std::error::Error>> {
    // Do 20 x 100MB transfers
    let mut total_elapsed = std::time::Duration::ZERO;
    for i in 1..=20 {
        let elapsed = fixture
            .test_local_server_streaming_via_tun("/bytes/104857600", 60)
            .await?;
        total_elapsed += elapsed;
        eprintln!(
            "[TEST] Round {}/20: 100MB in {:.2}s",
            i,
            elapsed.as_secs_f64()
        );
    }
    Ok(total_elapsed)
}
