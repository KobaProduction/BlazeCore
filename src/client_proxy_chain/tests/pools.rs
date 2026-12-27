use super::*;

fn port(entry: &InitialHopEntry) -> Option<u16> {
    match entry {
        InitialHopEntry::Direct(_) => None,
        InitialHopEntry::Proxy { proxy, .. } => Some(proxy.proxy_location().port()),
        InitialHopEntry::Wireguard(_) => panic!("unexpected WireGuard entry"),
    }
}
#[test]
fn test_pool_pairing_fix_socket_proxy_always_paired() {
    // Create a mixed pool simulating: vmess@1080, vless@1081, direct
    let chain = ClientProxyChain::new(
        vec![
            proxy_entry(1080, true),
            proxy_entry(1081, true),
            direct_entry(),
        ],
        vec![],
    );

    for iteration in 0..6 {
        let path = chain.select(false).unwrap();
        let expected = [Some(1080), Some(1081), None][iteration % 3];
        assert_eq!(port(&path.initial), expected, "iteration {iteration}");
    }
}
#[test]
fn test_pool_pairing_fix_udp_selection_also_paired() {
    // Create a mixed pool where only some support UDP
    let chain = ClientProxyChain::new(
        vec![
            proxy_entry(1080, false), // No UDP
            proxy_entry(1081, true),  // Has UDP
            direct_entry(),           // Direct always supports UDP
        ],
        vec![],
    );

    for iteration in 0..4 {
        let path = chain.select(true).unwrap();
        assert_eq!(
            port(&path.initial),
            [Some(1081), None][iteration % 2],
            "UDP iteration {iteration}"
        );
    }
}
#[test]
fn test_udp_selection_with_subsequent_hops() {
    let chain = ClientProxyChain::new(
        vec![
            proxy_entry(1080, false), // HTTP - no UDP (but should be usable for UDP!)
            proxy_entry(1081, false), // Another HTTP
        ],
        vec![vec![
            mock_proxy(8080, false), // HTTP - no UDP (index 0)
            mock_proxy(443, true),   // VMess - has UDP (index 1)
            mock_proxy(444, true),   // VLESS - has UDP (index 2)
        ]],
    );

    for i in 0..6 {
        let path = chain.select(true).unwrap();
        assert_eq!(port(&path.initial), Some(1080 + i % 2));
        assert_eq!(path.subsequent[0].proxy_location().port(), 443 + i % 2);
    }
}
