use super::{tendns_generator, uuid_util};
use crate::reality::generate_keypair;
use crate::shadowsocks::ShadowsocksCipher;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::{Engine as _, general_purpose::STANDARD};
pub(super) fn run_generator(args: &[String], arg0: &str) -> Option<i32> {
    match args.first()?.as_str() {
        "generate-tendns-txt" => return Some(tendns(args)),
        "generate-vless-encryption" => return Some(vless(args)),
        _ => {}
    }
    credential(args, arg0)
}

fn credential(args: &[String], arg0: &str) -> Option<i32> {
    if args.iter().any(|s| s == "generate-reality-mldsa65-keypair") {
        return Some(mldsa());
    }
    if args.iter().any(|s| s == "generate-reality-keypair") {
        return Some(reality());
    }
    if let Some(pos) = args
        .iter()
        .position(|s| s == "generate-shadowsocks-2022-password")
    {
        let cipher = args.get(pos + 1).map(String::as_str);
        return Some(generate_shadowsocks_password(cipher, arg0));
    }
    args.iter()
        .any(|s| s == "generate-vless-user-id")
        .then(user_id)
}
fn tendns(args: &[String]) -> i32 {
    match tendns_generator::generate(&args[1..]) {
        Ok(txt) => println!("{txt}"),
        Err(error) => {
            eprintln!("Tendns TXT generation failed: {error:#}");
            return 1;
        }
    }
    0
}
fn vless(args: &[String]) -> i32 {
    match crate::vless::encryption::generator::generate(&args[1..]) {
        Ok((encryption, decryption)) => {
            println!("encryption: {encryption}");
            println!("decryption: {}", *decryption);
        }
        Err(error) => {
            eprintln!("VLESS encryption generation failed: {error}");
            return 1;
        }
    }
    0
}
fn mldsa() -> i32 {
    match crate::reality::generate_mldsa65_keypair() {
        Ok((seed, verify)) => {
            println!("mldsa65_seed: {seed}");
            println!("mldsa65_verify: {verify}");
        }
        Err(error) => {
            eprintln!("ML-DSA-65 key generation failed: {error}");
            return 1;
        }
    }
    0
}
fn reality() -> i32 {
    let (private_key, public_key) = generate_keypair().unwrap();
    println!("--------------------------------------------------------------------------------");
    println!("REALITY private key: {}", private_key);
    println!("REALITY public key: {}", public_key);
    println!("--------------------------------------------------------------------------------");
    0
}
fn user_id() -> i32 {
    let uuid = uuid_util::generate_uuid();
    println!("--------------------------------------------------------------------------------");
    println!("VLESS/VMESS User ID: {}", uuid);
    println!("--------------------------------------------------------------------------------");
    0
}
fn generate_shadowsocks_password(cipher: Option<&str>, arg0: &str) -> i32 {
    let Some(cipher) = cipher else {
        eprintln!("Usage: {arg0} generate-shadowsocks-2022-password <cipher>");
        print_shadowsocks_ciphers();
        return 1;
    };
    let Some(base_cipher) = cipher.strip_prefix("2022-blake3-") else {
        eprintln!("Password generation is only necessary for shadowsocks 2022 ciphers.");
        return 1;
    };
    let Ok(settings) = ShadowsocksCipher::try_from(base_cipher) else {
        eprintln!("Unknown cipher: {cipher}");
        print_shadowsocks_ciphers();
        return 1;
    };
    print_password(cipher, settings.key_len());
    0
}
fn print_password(cipher: &str, len: usize) {
    let rng = SystemRandom::new();
    let mut key_bytes = vec![0u8; len];
    rng.fill(&mut key_bytes).expect("RNG failed");
    let password = STANDARD.encode(&key_bytes);
    println!("--------------------------------------------------------------------------------");
    println!("Cipher: {cipher}");
    println!("Password: {password}");
    println!("--------------------------------------------------------------------------------");
}
fn print_shadowsocks_ciphers() {
    eprintln!("Supported shadowsocks 2022 ciphers:");
    eprintln!("  2022-blake3-aes-128-gcm");
    eprintln!("  2022-blake3-aes-256-gcm");
    eprintln!("  2022-blake3-chacha20-poly1305");
}
