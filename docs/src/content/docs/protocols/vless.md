---
title: "VLESS"
description: blazecore vless configuration.
---

**Complete example:** [vless_over_tls.json](/examples/vless_over_tls/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```json
{
  "protocol": {
    "type": "vless",
    "user_id": "string",
    "udp_enabled": true,
    "fallback": "string?"
  }
}
```

For live access through the [local management API](/operations/management-api/),
use `managed_users: true` and omit `user_id` and `fallback`. The client still
sets `user_id` to its issued VLESS credential UUID.

## Client

```json
{
  "protocol": {
    "type": "vless",
    "user_id": "string",
    "h2mux": {
      "max_connections": 4,
      "min_streams": 4,
      "max_streams": 0,
      "padding": false
    }
  }
}
```

## Related settings

- [H2MUX](/protocols/h2mux/) describes client connection pooling and multiplexing fields.
- [Vision](/protocols/vision/) describes encryption-disabled VLESS over TLS or REALITY.
- [VLESS Encryption](/protocols/vless-encryption/) describes native client `encryption`, server `decryption`, protocol-level `vision`, and server `encryption_limits`.
