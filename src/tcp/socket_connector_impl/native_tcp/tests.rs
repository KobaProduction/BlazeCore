use super::*;

#[test]
fn carrier_attempts_keep_first_occurrence_of_each_ip() {
    let v6 = "[::1]:443".parse().unwrap();
    let v4 = "127.0.0.1:443".parse().unwrap();
    let mapped = "[::ffff:127.0.0.1]:443".parse().unwrap();
    let mut peers = vec![v6, mapped, v4, mapped, v4, v6];
    distinct_peers(&mut peers);
    assert_eq!(peers, [v6, v4]);
}

#[test]
fn carrier_attempts_preserve_port_and_ipv6_scope() {
    let a = "[fe80::1%2]:443".parse().unwrap();
    let b = "[fe80::1%3]:443".parse().unwrap();
    let c = "[fe80::1%2]:444".parse().unwrap();
    let mut peers = vec![a, b, a, c, b];
    distinct_peers(&mut peers);
    assert_eq!(peers, [a, b, c]);
}
