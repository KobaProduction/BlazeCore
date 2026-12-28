# Configuration examples

Start with [quickstart_socks.json](quickstart_socks.json), a SOCKS5 listener on
`127.0.0.1:1080` with direct forwarding. Use the same binary to validate and run
the example. The [configuration model](../docs/src/content/docs/start/configuration-model.md)
describes the version 1 document and its named sections.

- [socks_basic.json](socks_basic.json) demonstrates authentication, UDP support,
  local-network bypass, and chaining through another SOCKS5 proxy.
- [multi_hop_chain.json](multi_hop_chain.json) and [chain_groups.json](chain_groups.json)
  show ordered hops, alternatives, and manual selection.
- [udp_protocol_routing.json](udp_protocol_routing.json) sends detected STUN and DTLS
  UDP traffic directly. An HTTP proxy setting by itself cannot capture browser
  WebRTC UDP traffic.
- [rule_sources.json](rule_sources.json) uses repository rule fixtures at paths
  relative to the example file.
- [dns_split.json](dns_split.json) selects separate Direct, Proxy and bootstrap
  resolvers. [dns_split_protected.json](dns_split_protected.json) also routes
  IP-rule lookups through the proxy. Replace the example hostname, TLS name and
  VMess user ID before connecting.
- [dns_tuning.json](dns_tuning.json) covers native resolver cache settings,
  direct resolver timeouts, and DNS through a proxy. The
  [DNS reference](../docs/src/content/docs/dns/configuration.md) explains the
  resolver and cache defaults.
- [shared_port_internal.json](shared_port_internal.json) serves two independent
  REALITY handshakes and two XHTTP paths on `127.0.0.1:8443`. Only `entry`
  listens. Its four internal inbounds receive the client address directly.
  Supply `site.pem` and `site-key.pem` beside the JSON for `site.test`.
- [shared_port.json](shared_port.json) uses the same routes and certificate
  files with four extra loopback listeners on ports 18441–18444. Choose this
  variant to expose separate local TCP endpoints. Restrict access to trusted
  processes because each listener accepts a PROXY header from loopback.
  See the [HTTP router](../docs/src/content/docs/protocols/http-router.md)
  for both configurations and reload behavior.
- [xhttp.json](xhttp.json) demonstrates H1 stream-up, H2 packet-up, and H3
  stream-one. Supply `cert.pem` and `key.pem` for the TLS and QUIC listeners.
  Enable certificate verification for deployed clients. QUIC XHTTP must
  be the first proxy hop.
- [named_certificates.json](named_certificates.json) uses placeholder certificates
  and keys. Substitute valid matching files before validation.
- [wireguard_proxied_server.json](wireguard_proxied_server.json) uses a relay
  instead of a local UDP listener. Its peer keepalive establishes the return
  mapping through the relay.
- [wireguard_sites.json](wireguard_sites.json) demonstrates routing full IPv4 and
  IPv6 packets through a shared hub. Replace the demonstration keys and configure
  each router to send the other site's LAN prefixes through its WireGuard interface.
- [tun_vpn.json](tun_vpn.json) is a direct Linux TUN example. It requires permission
  to create and route through the device. Configure host routes separately or
  use managed routing. On mobile, use the app's descriptor or packet-flow API.
- [tun_desktop.json](tun_desktop.json) uses managed Linux capture and direct
  forwarding. It requires `nft` and uses `systemd-resolved` and `busctl` for DNS.
  The [systemd unit](blazecore-desktop.service) reads `/etc/blazecore/desktop.json`.

Replace demonstration credentials, addresses, keys, and certificate paths
with deployment values before use.
