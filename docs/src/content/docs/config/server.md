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

Use [SNI passthrough and HTTP routing](/protocols/http-router/) to share
one TCP port. In [shared_port_internal.json](/examples/shared_port_internal/),
`entry.internal_inbounds` defines the handlers under the listening inbound.
They receive the client address directly, even when `entry` accepts a
PROXY header from a trusted load balancer. Omit `send_proxy_protocol`
when selecting an internal inbound.

TCP uses `tcp_settings`. Set `transport` to `quic` to use `quic_settings`, with
certificate and private key material or a managed certificate source. WireGuard
uses UDP. QUIC also accepts `alpn_protocols`, `client_ca_certs`,
`client_fingerprints`, and `key_exchange_groups`. Set `num_endpoints` to
control endpoint count. A value of zero selects a count based on worker threads.

## PROXY protocol

[shared_port.json](/examples/shared_port/) sends a PROXY header before TLS
or plaintext HTTP on each loopback connection. On the sending target, set
`send_proxy_protocol` to `v1` or `v2`. Omit it to send no header.

On the receiving TCP listener set `tcp_settings.proxy_protocol.trusted_peers`
to an array of 1–256 IP addresses or canonical CIDR networks. Omit
`proxy_protocol` to disable reception. When enabled, only those immediate
TCP peers may connect, and each must send a v1 or v2 header within five seconds.
A missing or invalid header closes the connection. Prefix length zero and
IPv4-mapped IPv6 entries are rejected. For a loopback target, trust
`127.0.0.1/32` or `::1/128` to match the sender's IP family.

The reported source applies to the whole connection, including per-IP limits.
An upstream proxy must never pool different clients on that connection.
The `UNKNOWN` command in v1 and `LOCAL` in v2 retain the TCP socket addresses.
The v1 line is limited to 107 bytes including CRLF. The v2 payload is limited
to 4096 bytes. Extra TLVs are checked for length and ignored.

PROXY does not authenticate a sender. Restrict access to trusted hosts or
processes. Other processes with loopback access could also claim a client IP.
On an external listener behind a load balancer, trust only its actual source
addresses. Leave reception off for direct clients.
