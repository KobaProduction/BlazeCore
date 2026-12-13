---
title: "Client Config"
description: blazecore client config configuration.
---

Used in rules to specify upstream proxies.

This is a field sketch, not a complete config. Set `server` on a named outbound to the proxy
endpoint and choose a [client protocol](/protocols/socks5/); reference the
client from a [chain or named group](/routing/chains/). Optional `name`
identifies an inline group member in the controller. `tcp_settings` applies to
TCP; `quic_settings` applies to QUIC. See [TLS key exchange](/security/tls-key-exchange/)
for supported groups and [certificates](/security/certificates/) for identity sources.

```json
{
  "server": "proxy.example.com:1080",
  "protocol": {
    "type": "socks"
  },
  "transport": "tcp",
  "tcp_settings": {
    "no_delay": true
  }
}
```

WireGuard outbounds use `server` for their peer endpoint and reject TCP/QUIC
socket settings. See [WireGuard](/protocols/wireguard/) for their protocol fields.

Named outbounds can set `bind_interface` on Linux, Android, Fuchsia, or Windows.
For QUIC, `quic_settings` can set `verify` (enabled by default),
`server_fingerprints`, `sni_hostname`, `alpn_protocols`, and
`key_exchange_groups`. For mutual TLS, supply a matching `cert` and `key`.

On Windows, `bind_interface` takes the network interface alias shown by
`Get-NetIPInterface`, such as `Wi-Fi`. It selects the outgoing interface
for sockets opened by the client.

For QUIC, an omitted `sni_hostname` sends SNI for a hostname address; explicit
`null` suppresses wire SNI. Certificate verification still uses the proxy
address when no SNI is sent, including literal IPv4 and IPv6 addresses. An
explicit hostname override is used for both SNI and verification.
