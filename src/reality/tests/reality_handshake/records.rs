use super::*;
use aws_lc_rs::{aead, hkdf};
struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}
fn expand(secret: &[u8], label: &[u8], len: usize) -> Vec<u8> {
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret);
    let mut output = vec![0; len];
    prk.expand(&[&info], Length(len))
        .unwrap()
        .fill(&mut output)
        .unwrap();
    output
}
fn material(secret: &[u8], seq: u64) -> (aead::LessSafeKey, [u8; 12]) {
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &expand(secret, b"key", 16)).unwrap(),
    );
    let mut nonce: [u8; 12] = expand(secret, b"iv", 12).try_into().unwrap();
    for (byte, sequence) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *byte ^= sequence;
    }
    (key, nonce)
}
fn open(record: &Bytes, key: &aead::LessSafeKey, nonce: [u8; 12]) -> Vec<u8> {
    let mut plaintext = record[5..].to_vec();
    let len = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&record[..5]),
            &mut plaintext,
        )
        .unwrap()
        .len();
    plaintext.truncate(len);
    plaintext
}
pub(super) fn mutate_record(
    record: &Bytes,
    secret: &[u8],
    seq: u64,
    change: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let (key, nonce) = material(secret, seq);
    let mut plaintext = open(record, &key, nonce);
    let original_len = plaintext.len();
    change(&mut plaintext);
    assert_eq!(plaintext.len(), original_len);
    let mut output = record[..5].to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(&record[..5]),
        &mut plaintext,
    )
    .unwrap();
    output.extend_from_slice(&plaintext);
    output
}
pub(super) fn check_corruption(index: usize, kind: io::ErrorKind) {
    let secrets = Arc::new(Secrets::default());
    let (mut client, _, flight) = pending_pair(secrets.clone(), true);
    for record in &flight[..index] {
        client.feed(record).unwrap();
    }
    let secret = secrets.0.lock()["SERVER_HANDSHAKE_TRAFFIC_SECRET"].clone();
    let bad = mutate_record(&flight[index], &secret, (index - 2) as u64, |plaintext| {
        corrupt(index, plaintext)
    });
    let mutated_flight = [bad, flight[index + 1..].concat()].concat();
    let error = client.feed(&mutated_flight).unwrap_err();
    assert_eq!(error.kind(), kind);
    failed_client(client);
}
fn corrupt(index: usize, plaintext: &mut [u8]) {
    let offset = if index == 3 {
        let len = u32::from_be_bytes([0, plaintext[8], plaintext[9], plaintext[10]]) as usize;
        11 + len - 1
    } else {
        8
    };
    plaintext[offset] ^= 1;
}
fn failed_client(mut client: TlsConnection) {
    assert!(client.is_handshaking());
    assert!(client.reader().fill_buf().is_err());
    assert!(client.writer().write(b"forbidden").is_err());
    let mut output = Vec::new();
    assert_eq!(client.write_tls(&mut output).unwrap(), 0);
    assert!(output.is_empty());
    assert!(client.process_new_packets().is_err());
}
pub(super) fn check_template(case: &str) {
    let (cc, sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let mut client = cc.create_connection().unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let authenticated = sc.authenticate_client_hello(&hello).unwrap();
    let mut target = separate_target_records(
        RealityGroup::X25519,
        CipherSuite::AES_128_GCM_SHA256,
        &hello[44..76],
    );
    change_template(case, &mut target);
    assert_eq!(
        authenticated.into_connection(&target).unwrap_err().kind(),
        io::ErrorKind::Unsupported,
        "{case}"
    );
}

fn change_template(case: &str, target: &mut Vec<Bytes>) {
    let mutation = mutate(case, target);
    if let Some((index, offset)) = mutation {
        let mut bad = target[index].to_vec();
        bad[offset] ^= 1;
        target[index] = bad.into();
    }
}
fn mutate(case: &str, target: &mut Vec<Bytes>) -> Option<(usize, usize)> {
    match case {
        "ccs" => Some((1, 5)),
        "version" => Some((2, 2)),
        "type" => Some((2, 0)),
        "length" => Some((3, 4)),
        "session" => Some((0, 44)),
        _ => shape(case, target),
    }
}
fn shape(case: &str, target: &mut Vec<Bytes>) -> Option<(usize, usize)> {
    match case {
        "unknown-extension" => {
            target[0] = target_with_unknown_extension(&target[0]);
            None
        }
        "short" => {
            target[3] = short_record();
            Some((3, 5))
        }
        "short-extensions" => {
            target[2] = short_extensions();
            None
        }
        "extra" => {
            target.extend([target[5].clone(), target[5].clone()]);
            Some((7, 5))
        }
        _ => unreachable!(),
    }
}
fn short_record() -> Bytes {
    Bytes::from_static(&[
        23, 3, 3, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ])
}
fn short_extensions() -> Bytes {
    let mut record = write_record_header(23, 22);
    record.resize(27, 0);
    record.into()
}
