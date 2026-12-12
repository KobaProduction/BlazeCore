---
title: "ShadowTLS"
description: blazecore shadowtls configuration.
---

**Complete example:** [shadowtls_v3_local_handshake.json](/examples/shadowtls_v3_local_handshake/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

Configure a `type: tls` server with `shadowtls_targets`. See the
[TLS server reference](/protocols/tls/#server) for handshake targets, passwords,
and inner protocol settings.

## Client

```json
{
  "protocol": {
    "type": "shadowtls",
    "password": "string",
    "sni_hostname": "string?",
    "protocol": "ClientProxyConfig"
  }
}
```
