use super::*;
mod group_selection;
use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr};

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::tcp::proxy_connector::ProxyConnector;
use crate::tcp::socket_connector::SocketConnector;

/// Mock SocketConnector that fails on connect (for unit testing structure).
#[derive(Debug)]
struct MockSocketConnector;

#[async_trait]
impl SocketConnector for MockSocketConnector {
    async fn connect(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _address: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        Err(std::io::Error::other(
            "MockSocketConnector::connect not implemented",
        ))
    }

    async fn connect_udp_bidirectional(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        Err(std::io::Error::other(
            "MockSocketConnector::connect_udp_bidirectional not implemented",
        ))
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[derive(Debug)]
struct MockProxyConnector {
    location: NetLocation,
    supports_udp: bool,
}

impl MockProxyConnector {
    fn new(port: u16, supports_udp: bool) -> Self {
        Self {
            location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port),
            supports_udp,
        }
    }
}

mod pools;
mod reuse;
mod rotation;
mod udp_reply;
#[async_trait]
impl ProxyConnector for MockProxyConnector {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        self.supports_udp
    }

    async fn setup_tcp_stream(
        &self,
        _stream: Box<dyn AsyncStream>,
        _target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        Err(std::io::Error::other(
            "MockProxyConnector::setup_tcp_stream not implemented",
        ))
    }

    async fn setup_udp_bidirectional(
        &self,
        _stream: Box<dyn AsyncStream>,
        _target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        Err(std::io::Error::other(
            "MockProxyConnector::setup_udp_bidirectional not implemented",
        ))
    }
}

fn mock_socket() -> Arc<dyn SocketConnector> {
    Arc::new(MockSocketConnector)
}

fn mock_proxy(port: u16, supports_udp: bool) -> Box<dyn ProxyConnector> {
    Box::new(MockProxyConnector::new(port, supports_udp))
}

fn direct_entry() -> InitialHopEntry {
    InitialHopEntry::Direct(mock_socket())
}

fn proxy_entry(port: u16, supports_udp: bool) -> InitialHopEntry {
    InitialHopEntry::Proxy {
        socket: mock_socket(),
        proxy: mock_proxy(port, supports_udp),
    }
}

#[test]
fn test_initial_hop_entry_direct_supports_udp() {
    let entry = direct_entry();
    assert!(entry.supports_udp());
}

#[test]
fn test_initial_hop_entry_proxy_supports_udp() {
    let entry = proxy_entry(1080, true);
    assert!(entry.supports_udp());
}

#[test]
fn test_initial_hop_entry_proxy_no_udp() {
    let entry = proxy_entry(1080, false);
    assert!(!entry.supports_udp());
}

#[test]
fn test_chain_single_direct() {
    let chain = ClientProxyChain::new(vec![direct_entry()], vec![]);
    assert_eq!(chain.num_hops(), 1);
    assert!(chain.supports_udp());
}

#[test]
fn test_chain_single_proxy() {
    let chain = ClientProxyChain::new(vec![proxy_entry(1080, true)], vec![]);
    assert_eq!(chain.num_hops(), 1);
    assert!(chain.supports_udp());
}

#[test]
fn test_chain_single_proxy_no_udp() {
    let chain = ClientProxyChain::new(vec![proxy_entry(1080, false)], vec![]);
    assert_eq!(chain.num_hops(), 1);
    assert!(!chain.supports_udp());
}

#[test]
fn test_chain_direct_with_subsequent() {
    let chain = ClientProxyChain::new(vec![direct_entry()], vec![vec![mock_proxy(1080, true)]]);
    assert_eq!(chain.num_hops(), 2);
    assert!(chain.supports_udp());
}

#[test]
fn test_chain_direct_with_subsequent_no_udp() {
    let chain = ClientProxyChain::new(vec![direct_entry()], vec![vec![mock_proxy(1080, false)]]);
    assert_eq!(chain.num_hops(), 2);
    assert!(!chain.supports_udp()); // Subsequent doesn't support UDP
}

#[test]
fn test_chain_proxy_with_subsequent() {
    let chain = ClientProxyChain::new(
        vec![proxy_entry(1080, true)],
        vec![vec![mock_proxy(1081, true)]],
    );
    assert_eq!(chain.num_hops(), 2);
    assert!(chain.supports_udp());
}

#[test]
fn test_chain_mixed_initial_pool() {
    let chain = ClientProxyChain::new(
        vec![
            proxy_entry(1080, true), // VMess proxy
            proxy_entry(1081, true), // VLESS proxy
            direct_entry(),          // Direct
        ],
        vec![],
    );
    assert_eq!(chain.num_hops(), 1);
    assert!(chain.supports_udp());
    for index in [0, 1, 2, 0] {
        assert_eq!(chain.select_indices(true).unwrap(), [index]);
    }
}

#[test]
fn test_chain_mixed_initial_pool_partial_udp() {
    let chain = ClientProxyChain::new(
        vec![
            proxy_entry(1080, false), // No UDP
            proxy_entry(1081, true),  // Has UDP
            direct_entry(),           // Has UDP
        ],
        vec![],
    );
    assert!(chain.supports_udp());
    for index in [1, 2, 1, 2] {
        assert_eq!(chain.select_indices(true).unwrap(), [index]);
    }
}

#[test]
fn test_chain_two_subsequent_hops() {
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![vec![mock_proxy(1080, true)], vec![mock_proxy(1081, true)]],
    );
    assert_eq!(chain.num_hops(), 3);
    assert!(chain.supports_udp());
}

#[test]
fn test_chain_pool_at_subsequent_hop() {
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![vec![
            mock_proxy(1080, true),
            mock_proxy(1081, false),
            mock_proxy(1082, true),
        ]],
    );
    assert_eq!(chain.num_hops(), 2);
    assert!(chain.supports_udp()); // At least one in pool supports UDP
}

#[test]
#[should_panic(expected = "must have at least one initial hop entry")]
fn test_chain_empty_initial_hop_panics() {
    ClientProxyChain::new(vec![], vec![]);
}

#[cfg(unix)]
#[test]
fn fixed_paths_borrow_connectors_without_selection_state() {
    let mut chain = ClientProxyChain::new(vec![direct_entry()], vec![vec![mock_proxy(1080, true)]]);
    chain.restore_tcp_selection_indices(&[]);
    let first = chain.select(false).unwrap();
    for udp in [true, false, true] {
        let next = chain.select(udp).unwrap();
        assert!(matches!(next, std::borrow::Cow::Borrowed(_)));
        assert!(Arc::ptr_eq(&first.initial, &next.initial));
        assert!(Arc::ptr_eq(&first.subsequent[0], &next.subsequent[0]));
        assert!(chain.tcp_selection_indices().is_empty());
    }
}

#[test]
fn test_group_single_chain() {
    let chain = ClientProxyChain::new(vec![direct_entry()], vec![]);
    let group = ClientChainGroup::new(vec![chain]);
    assert!(group.supports_udp());
}

#[test]
#[should_panic(expected = "must have at least one chain")]
fn test_group_empty_chains_panics() {
    ClientChainGroup::new(vec![]);
}

#[test]
fn test_group_mixed_udp_support() {
    let chain1 = ClientProxyChain::new(vec![proxy_entry(1080, true)], vec![]);
    let chain2 = ClientProxyChain::new(vec![proxy_entry(1081, false)], vec![]);
    let group = ClientChainGroup::new(vec![chain1, chain2]);
    assert!(group.supports_udp());
    assert_eq!(group.plan.udp_indices(), vec![0]);
}

#[test]
fn test_group_all_support_udp() {
    let chain1 = ClientProxyChain::new(vec![proxy_entry(1080, true)], vec![]);
    let chain2 = ClientProxyChain::new(vec![direct_entry()], vec![]);
    let group = ClientChainGroup::new(vec![chain1, chain2]);
    assert!(group.supports_udp());
    assert_eq!(group.plan.udp_indices(), vec![0, 1]);
}

#[test]
fn test_group_none_support_udp() {
    let chain1 = ClientProxyChain::new(vec![proxy_entry(1080, false)], vec![]);
    let chain2 = ClientProxyChain::new(vec![proxy_entry(1081, false)], vec![]);
    let group = ClientChainGroup::new(vec![chain1, chain2]);
    assert!(!group.supports_udp());
    assert!(group.plan.udp_indices().is_empty());
}

#[test]
fn test_chain_with_subsequent_hops_uses_final_hop_indices() {
    let chain = ClientProxyChain::new(
        vec![
            proxy_entry(1080, false), // HTTP - no UDP
            proxy_entry(1081, true),  // SOCKS5 - has UDP (irrelevant!)
        ],
        vec![vec![
            mock_proxy(8080, false), // HTTP - no UDP (index 0)
            mock_proxy(443, true),   // VMess - has UDP (index 1)
            mock_proxy(444, true),   // VLESS - has UDP (index 2)
        ]],
    );

    assert_eq!(chain.num_hops(), 2);
    assert!(chain.supports_udp());

    for indices in [[0, 1], [1, 2], [0, 1], [1, 2]] {
        assert_eq!(chain.select_indices(true).unwrap(), indices);
    }
}

#[test]
fn test_chain_intermediate_hop_no_udp_final_hop_has_udp() {
    // direct -> http (no UDP) -> vmess (has UDP)
    // Should support UDP because only final hop matters
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![
            vec![mock_proxy(8080, false)], // HTTP - no UDP
            vec![mock_proxy(443, true)],   // VMess - has UDP
        ],
    );
    assert_eq!(chain.num_hops(), 3);
    assert!(chain.supports_udp()); // This was the bug - old code returned false
}

#[test]
fn test_chain_all_intermediate_no_udp_final_has_udp() {
    // direct -> http -> socks5 -> vmess
    // Three intermediate hops, none with UDP, but final has UDP
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![
            vec![mock_proxy(8080, false)], // HTTP - no UDP
            vec![mock_proxy(1080, false)], // SOCKS5 - no UDP
            vec![mock_proxy(443, true)],   // VMess - has UDP
        ],
    );
    assert_eq!(chain.num_hops(), 4);
    assert!(chain.supports_udp()); // This was the bug - old code returned false
}

#[test]
fn test_chain_intermediate_has_udp_final_no_udp() {
    // direct -> vmess (has UDP) -> http (no UDP)
    // Should NOT support UDP because final hop doesn't
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![
            vec![mock_proxy(443, true)],   // VMess - has UDP
            vec![mock_proxy(8080, false)], // HTTP - no UDP
        ],
    );
    assert_eq!(chain.num_hops(), 3);
    assert!(!chain.supports_udp());
}

#[test]
fn test_chain_pooled_final_hop_partial_udp() {
    // direct -> [http (no UDP), vmess (has UDP), vless (has UDP)]
    // Should support UDP because final hop pool has UDP-capable connectors
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![vec![
            mock_proxy(8080, false), // HTTP - no UDP
            mock_proxy(443, true),   // VMess - has UDP
            mock_proxy(444, true),   // VLESS - has UDP
        ]],
    );
    assert_eq!(chain.num_hops(), 2);
    assert!(chain.supports_udp());
}

#[test]
fn test_chain_pooled_final_hop_no_udp() {
    // direct -> [http, socks5] (neither has UDP)
    // Should NOT support UDP
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![vec![
            mock_proxy(8080, false), // HTTP - no UDP
            mock_proxy(1080, false), // SOCKS5 - no UDP
        ]],
    );
    assert_eq!(chain.num_hops(), 2);
    assert!(!chain.supports_udp());
}

#[test]
fn test_chain_complex_multi_hop_mixed_udp() {
    // direct -> http (no UDP) -> socks5 (no UDP) -> [http (no), vmess (yes)]
    // Should support UDP: intermediate hops don't matter, final pool has vmess
    let chain = ClientProxyChain::new(
        vec![direct_entry()],
        vec![
            vec![mock_proxy(8080, false)], // HTTP - no UDP
            vec![mock_proxy(1080, false)], // SOCKS5 - no UDP
            vec![
                mock_proxy(8081, false), // HTTP - no UDP
                mock_proxy(443, true),   // VMess - has UDP
            ],
        ],
    );
    assert_eq!(chain.num_hops(), 4);
    assert!(chain.supports_udp()); // This was the bug - old code returned false
}
