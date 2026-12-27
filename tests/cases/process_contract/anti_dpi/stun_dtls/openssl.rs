use super::*;

fn openssl_command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    command
}

pub(super) fn start_server(
    executable: &Path,
    listen: SocketAddr,
    cert: &Path,
    key: &Path,
) -> Child {
    assert!(listen.ip().is_loopback() && listen.port() != 0);
    openssl_command(executable)
        .args([
            "s_server", "-dtls1_2", "-ign_eof", "-naccept", "1", "-mtu", "1200", "-accept",
        ])
        .arg(listen.to_string())
        .args(SRTP_OPTIONS)
        .arg("-cert")
        .arg(cert)
        .arg("-key")
        .arg(key)
        .spawn()
        .expect("start the owned OpenSSL DTLS server")
}

pub(super) fn start_client(
    executable: &Path,
    bind: SocketAddr,
    relay: SocketAddr,
    ca: &Path,
) -> Child {
    for address in [bind, relay] {
        assert!(address.ip().is_loopback() && address.port() != 0);
    }
    openssl_command(executable)
        .args(["s_client", "-dtls1_2", "-ign_eof", "-mtu", "1200", "-bind"])
        .arg(bind.to_string())
        .arg("-connect")
        .arg(relay.to_string())
        .args(SRTP_OPTIONS)
        .args(VERIFY_LOCALHOST)
        .arg(ca)
        .spawn()
        .expect("start the owned, certificate-verifying OpenSSL DTLS client")
}

async fn read_openssl_line(output: &mut BufReader<ChildStdout>, line: &mut Vec<u8>) {
    line.fill(0);
    line.clear();
    let read = output
        .take(MAX_OPENSSL_LINE)
        .read_until(b'\n', line)
        .await
        .expect("read owned OpenSSL stdout");
    assert!(
        read > 0 && line.ends_with(b"\n"),
        "invalid OpenSSL output line"
    );
}

fn decode_export(hex: &[u8]) -> Option<[u8; 56]> {
    if hex.len() != 112 {
        return None;
    }
    let mut output = [0; 56];
    for (byte, digits) in output.iter_mut().zip(hex.as_chunks::<2>().0) {
        let high = char::from(digits[0]).to_digit(16)? as u8;
        let low = char::from(digits[1]).to_digit(16)? as u8;
        *byte = (high << 4) | low;
    }
    Some(output)
}

async fn read_export(output: &mut BufReader<ChildStdout>, verify_client: bool) -> [u8; 56] {
    let mut line = Vec::new();
    let mut state = Negotiation::default();
    for _ in 0..MAX_OPENSSL_LINES {
        read_openssl_line(output, &mut line).await;
        let display = line.trim_ascii();
        state.profile |= display == b"SRTP Extension negotiated, profile=SRTP_AEAD_AES_128_GCM";
        state.dtls |= display.starts_with(b"Protocol") && display.ends_with(b": DTLSv1.2");
        state.verified |= display == b"Verify return code: 0 (ok)";
        if let Some(hex) = display.strip_prefix(b"Keying material: ") {
            let export = decode_export(hex);
            line.fill(0);
            state.check(verify_client);
            return export.expect("missing or malformed OpenSSL DTLS-SRTP exporter");
        }
    }
    panic!("OpenSSL did not produce the DTLS-SRTP exporter");
}

async fn read_app_line(output: &mut BufReader<ChildStdout>, expected: &[u8]) {
    let mut line = Vec::new();
    for _ in 0..MAX_OPENSSL_LINES {
        read_openssl_line(output, &mut line).await;
        if line.starts_with(b"owned-dtls-") {
            assert!(line == expected, "DTLS application bytes changed");
            return;
        }
    }
    panic!("missing DTLS application data");
}

async fn send_line(sender: &mut Child, output: &mut BufReader<ChildStdout>, line: &[u8]) {
    let input = sender.stdin.as_mut().unwrap();
    input.write_all(line).await.unwrap();
    input.flush().await.unwrap();
    read_app_line(output, line).await;
}

pub(super) async fn roundtrip(
    client: &mut Child,
    server: &mut Child,
    done: &CancellationToken,
) -> ([u8; 56], [u8; 56]) {
    let mut client_output = BufReader::new(client.stdout.take().unwrap());
    let mut server_output = BufReader::new(server.stdout.take().unwrap());
    let (client_export, server_export) = tokio::join!(
        read_export(&mut client_output, true),
        read_export(&mut server_output, false),
    );
    assert!(
        client_export == server_export,
        "independent DTLS-SRTP exporters disagree"
    );
    send_line(client, &mut server_output, REQUEST).await;
    send_line(server, &mut client_output, RESPONSE).await;
    done.cancel();
    (client_export, server_export)
}

const VERIFY_LOCALHOST: &[&str] = &[
    "-servername",
    "localhost",
    "-verify_hostname",
    "localhost",
    "-verify_return_error",
    "-no-CApath",
    "-no-CAstore",
    "-CAfile",
];

#[derive(Default)]
struct Negotiation {
    profile: bool,
    dtls: bool,
    verified: bool,
}
impl Negotiation {
    fn check(&self, verify_client: bool) {
        assert!(self.profile, "AES-128-GCM SRTP profile was not confirmed");
        assert!(
            !verify_client || (self.dtls && self.verified),
            "DTLS certificate verification missing"
        );
    }
}

const REQUEST: &[u8] = b"owned-dtls-request\n";
const RESPONSE: &[u8] = b"owned-dtls-response\n";

const SRTP_OPTIONS: &[&str] = &[
    "-use_srtp",
    "SRTP_AEAD_AES_128_GCM",
    "-keymatexport",
    "EXTRACTOR-dtls_srtp",
    "-keymatexportlen",
    "56",
];

const MAX_OPENSSL_LINE: u64 = 4096;
const MAX_OPENSSL_LINES: usize = 256;
