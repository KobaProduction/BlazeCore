---
title: "TLS"
description: TLS listeners, client wrappers, and SNI-based targets.
---

**Complete example:** [https.json](/examples/https/). Adapt addresses and secrets before deployment.

REALITY and ShadowTLS server targets are configured inside this TLS listener;
their outbound settings are on the [REALITY](/protocols/reality/) and
[ShadowTLS](/protocols/shadowtls/) pages. See [TLS key exchange](/security/tls-key-exchange/)
for supported groups.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

For independent handshakes, map each SNI in `passthrough_targets` to an
inbound of type `tls`. Define it under the listener's `internal_inbounds`
to give it its own certificate or REALITY key without another TCP port.
For path routing after termination, place `http_router` inside the selected
TLS target. See [sharing a port](/protocols/http-router/).

Standard TLS targets (by SNI)
Default TLS target (for unmatched/no SNI)
... same fields as tls_targets
Reality targets (by SNI)
ShadowTLS v3 targets (by SNI)
Local handshake (with own certificate):
OR Remote handshake (proxy to real server):
Buffer size for TLS (optional, min 16384)

```json
{
  "protocol": {
    "type": "tls",
    "tls_targets": {
      "example.com": {
        "cert": "string",
        "key": "string",
        "alpn_protocols": [
          "string"
        ],
        "client_ca_certs": [
          "string"
        ],
        "client_fingerprints": [
          "string"
        ],
        "vision": false,
        "key_exchange_groups": [
          "X25519MLKEM768"
        ],
        "protocol": "ServerProxyConfig",
        "override_rules": [
          "RuleConfig"
        ]
      }
    },
    "default_tls_target": {
      "cert": "string",
      "key": "string"
    },
    "reality_targets": {
      "www.cloudflare.com": {
        "private_key": "string",
        "mldsa65_seed": "string?",
        "short_ids": [
          "string"
        ],
        "dest": "string",
        "dest_client_chain": "ClientChain?",
        "max_time_diff": 60000,
        "min_client_version": [
          1,
          8,
          0
        ],
        "max_client_version": [
          2,
          0,
          0
        ],
        "cipher_suites": [
          "string"
        ],
        "vision": false,
        "protocol": "ServerProxyConfig",
        "override_rules": [
          "RuleConfig"
        ]
      }
    },
    "shadowtls_targets": {
      "example.com": {
        "password": "string",
        "handshake": {
          "cert": "string",
          "key": "string",
          "alpn_protocols": [
            "string"
          ],
          "client_ca_certs": [
            "string"
          ],
          "client_fingerprints": [
            "string"
          ],
          "address": "string",
          "client_chain": "ClientChain?"
        },
        "protocol": "ServerProxyConfig",
        "override_rules": [
          "RuleConfig"
        ]
      }
    },
    "tls_buffer_size": "int"
  }
}
```


## Client

```json
{
  "protocol": {
    "type": "tls",
    "verify": true,
    "fingerprint": "firefox",
    "server_fingerprints": [
      "string"
    ],
    "sni_hostname": "string",
    "alpn_protocols": [
      "string"
    ],
    "tls_buffer_size": "int",
    "cert": "string",
    "key": "string",
    "vision": false,
    "key_exchange_groups": [
      "X25519MLKEM768"
    ],
    "protocol": "ClientProxyConfig"
  }
}
```

### ClientHello profiles over TCP

`fingerprint: chrome` selects the Xray v26.11.9 default, Chrome 155.
Pin it with `hellochrome_155` or `chrome-155`. The catalog also includes
versioned Firefox, Safari, iOS, Android, Edge, 360 and QQ presets.
`firefox` selects `hellofirefox_148`, and `firefox-120` selects
`hellofirefox_120`. `random` selects a modern preset once per process.
`randomized` and `randomizednoalpn` generate one TLS 1.3 shape per process,
with and without ALPN respectively. The `hellorandomized*` presets
generate a new shape for each connection.
An explicit empty fingerprint selects the Xray default. Omitting the
field uses the native Rustls settings.

The profiles use captured Xray ClientHello layouts and generate real
key shares, random values and GREASE for the connection. Negotiation
still requires algorithms implemented by the Rustls provider, even when
a historical ClientHello advertises a legacy option. Certificate
verification follows the existing TLS settings. The four Chrome PSK
profiles require a cached TLS 1.3 ticket and fail with an empty PSK error
on a cold connection, as in Xray v26.11.9. Profiles disable early data.
Explicit ALPN overrides the profile default when the preset includes ALPN.
[REALITY over TCP](/protocols/reality/#client) requires a profile that
offers a usable X25519-based TLS 1.3 initial share.

`fingerprint: 360` enables legacy ECDHE AES-CBC suites for that outbound.
On a TCP TLS inbound, set `allow_legacy_tls12_cbc: true` in the TLS
target to accept those suites. The inbound defaults to modern suites.
This option requires TLS 1.2 and cannot be combined with Vision or
hybrid-only key exchange.
