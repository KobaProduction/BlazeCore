use super::*;

pub(super) async fn compare(name: &str, binary: &Path, expects_empty_psk: bool) -> io::Result<()> {
    if expects_empty_psk {
        return compare_cold_psk(name, binary).await;
    }
    if name == "random" {
        return compare_random(binary).await;
    }
    if RANDOMIZED.contains(&name) {
        return compare_randomized(name, binary).await;
    }
    compare_fixed(name, binary).await
}

pub(super) async fn compare_fixed(name: &str, binary: &std::path::Path) -> io::Result<()> {
    let reference = capture(Engine::Xray(binary), name)
        .await
        .map_err(|error| io::Error::other(format!("Xray reference: {error}")))?;
    let actual = capture(Engine::BlazeCore, name).await?;
    let repeat = capture(Engine::Xray(binary), name).await?;
    let mut differences = actual.differences(&reference);
    if !reference.differences(&repeat).is_empty() {
        differences.push("variable profile requires a distribution check");
    }
    check_extension_order(name, &reference, &repeat, &actual, &mut differences).await?;
    if differences.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "wire mismatch ({})",
            differences.join(", ")
        )))
    }
}

pub(super) async fn compare_randomized(name: &str, binary: &Path) -> io::Result<()> {
    for (engine, label) in [
        (Engine::Xray(binary), "Xray"),
        (Engine::BlazeCore, "BlazeCore"),
    ] {
        let samples = capture_many(engine, name, 5).await?;
        for shape in &samples {
            validate_randomized(name, shape)
                .map_err(|error| invalid(&format!("{label}: {error}")))?;
        }
        if profile_unchanged(&samples) == name.starts_with("hello") {
            return Err(invalid(&format!(
                "{label}: profile seed has the wrong lifetime"
            )));
        }
    }
    Ok(())
}
fn profile_unchanged(samples: &[HelloShape]) -> bool {
    let first = &samples[0];
    samples[1..]
        .iter()
        .all(|shape| shape.extensions == first.extensions && shape.differences(first).is_empty())
}

pub(super) async fn compare_cold_psk(name: &str, binary: &Path) -> io::Result<()> {
    for (engine, label) in [
        (Engine::Xray(binary), "Xray"),
        (Engine::BlazeCore, "BlazeCore"),
    ] {
        match capture(engine, name).await {
            Err(error) if error.to_string().contains(EMPTY_PSK) => {}
            Err(error) => return Err(io::Error::new(error.kind(), format!("{label}: {error}"))),
            Ok(_) => {
                return Err(invalid(&format!(
                    "{label} sent a ClientHello without a ticket"
                )));
            }
        }
    }
    Ok(())
}

pub(super) async fn compare_random(binary: &Path) -> io::Result<()> {
    let mut allowed = Vec::new();
    for name in MODERN {
        allowed.push(capture(Engine::Xray(binary), name).await?);
    }
    for engine in [Engine::BlazeCore, Engine::Xray(binary)] {
        let hello = capture(engine, "random").await?;
        if allowed
            .iter()
            .all(|shape| !hello.differences(shape).is_empty())
        {
            return Err(invalid(
                "random ClientHello is outside Xray's modern profiles",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_randomized(name: &str, shape: &HelloShape) -> io::Result<()> {
    let tls13 = shape.versions.starts_with(&[0x0304, 0x0303]);
    let mut valid = base_checks(shape, name, tls13)
        .into_iter()
        .chain(share_checks(shape, tls13));
    valid
        .find(|(ok, _)| !ok)
        .map_or(Ok(()), |(_, key)| Err(invalid(key)))
}

pub(super) fn base_checks(
    shape: &HelloShape,
    name: &str,
    tls13: bool,
) -> [(bool, &'static str); 4] {
    let contains = |id| shape.extensions.contains(&id);
    let alpn = alpn_matches(name, shape);
    [
        (
            [0, 10, 11, 13, 35].into_iter().all(contains),
            "base extensions",
        ),
        (alpn, "ALPN mode"),
        (
            tls13 || name.starts_with("hello"),
            "TLS 1.3 for Xray presets",
        ),
        (
            contains(43) == tls13 && contains(45) == tls13 && contains(51) == tls13,
            "TLS 1.3 extensions",
        ),
    ]
}

pub(super) fn share_checks(shape: &HelloShape, tls13: bool) -> [(bool, &'static str); 4] {
    let contains = |id| shape.extensions.contains(&id);
    [
        (
            !tls13 || shape.key_shares.contains(&(0x001d, 32)),
            "X25519 share",
        ),
        (has_base_groups(shape), "base groups"),
        (cipher_matches(shape, tls13), "first cipher family"),
        (
            !contains(0x4469) || (tls13 && contains(16)),
            "ALPS prerequisites",
        ),
    ]
}

pub(super) async fn check_extension_order(
    name: &str,
    reference: &HelloShape,
    repeat: &HelloShape,
    actual: &HelloShape,
    differences: &mut Vec<&str>,
) -> io::Result<()> {
    if reference.extensions == repeat.extensions {
        if actual.extensions != reference.extensions {
            differences.push("extension order");
        }
    } else if differences.is_empty() {
        let repeat_actual = capture(Engine::BlazeCore, name).await?;
        if actual.extensions == repeat_actual.extensions {
            differences.push("extension permutation");
        }
    }
    Ok(())
}

pub(super) async fn cold_reference(
    name: &str,
    expects_empty_psk: bool,
    binary: &Path,
    failures: &mut Vec<String>,
) {
    match capture(Engine::Xray(binary), name).await {
        Ok(shape) if !expects_empty_psk => {
            eprintln!(
                "{name:?} suites={} extensions={}",
                shape.ciphers.len(),
                shape.extensions.len()
            );
        }
        Err(error) if expects_empty_psk && error.to_string().contains(EMPTY_PSK) => {
            eprintln!("{name:?} empty PSK on cold connection");
        }
        Ok(_) => failures.push(format!("{name:?}: expected cold PSK rejection")),
        Err(error) => failures.push(format!("{name:?}: {error}")),
    }
}

fn alpn_matches(name: &str, shape: &HelloShape) -> bool {
    let contains = |id| shape.extensions.contains(&id);
    match name {
        "randomized" | "hellorandomizedalpn" => contains(16),
        "randomizednoalpn" | "hellorandomizednoalpn" => !contains(16),
        _ => true,
    }
}

fn cipher_matches(shape: &HelloShape, tls13: bool) -> bool {
    shape
        .ciphers
        .first()
        .is_some_and(|suite| matches!(suite, 0x1301..=0x1303) == tls13)
}

fn has_base_groups(shape: &HelloShape) -> bool {
    [0x0017, 0x0018]
        .iter()
        .all(|group| shape.groups.contains(group))
}
