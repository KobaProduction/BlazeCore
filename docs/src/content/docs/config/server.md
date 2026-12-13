---
title: "Server Config"
description: blazecore server config configuration.
---

WireGuard servers require one literal UDP address with a nonzero port, or omit
the bind location when `peer_client_chain` is configured. They do not support
port ranges, multiple bind addresses, or Unix socket paths. See [WireGuard](/protocols/wireguard/).

The fragment shows one entry under `inbounds`. Its map key is the listener's
stable identity. Use `listen` for an address, port range, or array of addresses.
Use `path` for a Unix socket. Choose an inbound protocol and a named
[routing policy](/routing/rules/). Optional `dns` selects the listener's resolver (see [DNS](/dns/configuration/) and
[Fake DNS](/dns/fake/)); `sniff: true` enables [TCP hostname sniffing](/routing/rules/#tcp-hostname-sniffing).

```json
{
  "listen": [
    "127.0.0.1:22223",
    "172.17.0.1:22223-22225"
  ],
  "protocol": {
    "type": "socks"
  },
  "routing": "main",
  "sniff": false,
  "dns": {
    "servers": "system"
  },
  "transport": "tcp",
  "tcp_settings": {
    "no_delay": true
  }
}
```

Use either `certificate_source` or `cert`/`key`, not both; see
[certificate sources](/security/certificates/). For supported hybrid and
classical groups, see [TLS key exchange](/security/tls-key-exchange/).

TCP uses `tcp_settings`. Set `transport` to `quic` to use `quic_settings`, with
certificate and private key material or a managed certificate source. WireGuard
uses UDP. QUIC also accepts `alpn_protocols`, `client_ca_certs`,
`client_fingerprints`, and `key_exchange_groups`. Set `num_endpoints` to
control endpoint count. A value of zero selects a count based on worker threads.
