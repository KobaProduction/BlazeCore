use super::*;
use rustls::pki_types::CertificateDer;
use x509_parser::prelude::X509Certificate;
impl Material {
    pub(super) fn parse(cert: &str, key: &str, domains: &[String]) -> io::Result<Self> {
        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("invalid certificate PEM"))?;
        if certs.is_empty() {
            return Err(invalid("empty certificate chain"));
        }
        let (not_before, not_after) = validate_chain(&certs, domains)?;
        let key = certified_key(certs, key)?;
        // Hash the public chain only; a matching private key cannot change independently.
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.as_bytes())
            .as_ref()
            .to_vec();
        Ok(Self {
            key: Arc::new(key),
            not_before,
            not_after,
            digest,
        })
    }
}
fn validate_chain(certs: &[CertificateDer<'_>], domains: &[String]) -> io::Result<(i64, i64)> {
    let mut parsed_certs = Vec::with_capacity(certs.len());
    let mut not_before = i64::MIN;
    let mut not_after = i64::MAX;
    for cert in certs {
        let parsed = parse_x509(cert)?;
        not_before = not_before.max(parsed.validity().not_before.timestamp());
        not_after = not_after.min(parsed.validity().not_after.timestamp());
        parsed_certs.push(parsed);
    }
    for pair in parsed_certs.windows(2) {
        verify_pair(&pair[0], &pair[1])?;
    }
    if !domains.is_empty() {
        validate_domains(&parsed_certs[0], domains)?;
    }
    if now() < not_before || now() >= not_after {
        return Err(invalid("certificate is not currently valid"));
    }
    Ok((not_before, not_after))
}
fn parse_x509(cert: &[u8]) -> io::Result<X509Certificate<'_>> {
    let (rest, parsed) = x509_parser::parse_x509_certificate(cert)
        .map_err(|_| invalid("invalid X.509 certificate"))?;
    if !rest.is_empty() {
        return Err(invalid("trailing X.509 data"));
    }
    Ok(parsed)
}
fn verify_pair(child: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> io::Result<()> {
    let verified = signature_valid(child, issuer);
    if child.issuer() != issuer.subject() || !verified {
        return Err(invalid("invalid certificate chain signature or order"));
    }
    Ok(())
}
fn signature_valid(child: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    let key = issuer.public_key();
    rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .any(|algorithm| {
            algorithm_matches(algorithm.public_key_alg_id(), &key.algorithm)
                && algorithm_matches(algorithm.signature_alg_id(), &child.signature_algorithm)
                && algorithm
                    .verify_signature(
                        &key.subject_public_key.data,
                        child.tbs_certificate.as_ref(),
                        &child.signature_value.data,
                    )
                    .is_ok()
        })
}
fn validate_domains(leaf: &X509Certificate<'_>, domains: &[String]) -> io::Result<()> {
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| invalid("invalid certificate SAN"))?
        .ok_or_else(|| invalid("certificate has no SAN"))?;
    for domain in domains {
        if !san.value.general_names.iter().any(|name| matches!(name,
                    x509_parser::extensions::GeneralName::DNSName(name) if name.eq_ignore_ascii_case(domain))) {
                    return Err(invalid("certificate does not cover every configured ACME domain"));
                }
    }
    Ok(())
}
fn certified_key(certs: Vec<CertificateDer<'static>>, key: &str) -> io::Result<CertifiedKey> {
    let private_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes())
        .map_err(|_| invalid("invalid private key PEM"))?;
    let key = CertifiedKey::from_der(
        certs,
        private_key,
        &rustls::crypto::aws_lc_rs::default_provider(),
    )
    .map_err(|_| invalid("invalid or mismatched certificate/private key"))?;
    Ok(key)
}
fn algorithm_matches(
    supported: rustls::pki_types::AlgorithmIdentifier,
    actual: &x509_parser::x509::AlgorithmIdentifier<'_>,
) -> bool {
    use x509_parser::asn1_rs::{Any, FromDer, Oid};
    // rustls stores the AlgorithmIdentifier contents without the enclosing SEQUENCE.
    let Ok((parameters, oid)) = Oid::from_der(supported.as_ref()) else {
        return false;
    };
    if oid != actual.algorithm {
        return false;
    }
    match &actual.parameters {
        None => parameters.is_empty(),
        Some(actual) => Any::from_der(parameters)
            .is_ok_and(|(rest, expected)| rest.is_empty() && expected == *actual),
    }
}
