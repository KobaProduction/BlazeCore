---
title: "VMess"
description: blazecore vmess configuration.
---

**Complete example:** [vmess.json](/examples/vmess/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```json
{
  "protocol": {
    "type": "vmess",
    "cipher": "string",
    "user_id": "string",
    "udp_enabled": true
  }
}
```

**Note:** VMess AEAD mode is always enabled. The legacy `force_aead` field is deprecated and non-AEAD mode is no longer supported.

For live access through the [local management API](/operations/management-api/),
use `managed_users: true` in place of `user_id`. The client sets `user_id`
to its issued VMess credential UUID. The process shares the managed VMess
credential limit across listeners.

Replay protection uses a process-wide cache of at most 65,536 Auth-IDs, shared across credentials, listeners, and reloads. Entries remain protected through their timestamp's 120-second validity window; future-dated IDs can occupy a slot for about four minutes. A full cache rejects new authentication rather than evicting live entries. Heavy traffic from one credential can therefore exhaust capacity for other VMess users in the same process. A backward system-clock step also pauses authentication until the clock catches up.


## Client

```json
{
  "protocol": {
    "type": "vmess",
    "cipher": "string",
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

**Note:** VMess AEAD mode is always enabled. The legacy `aead` field is deprecated.
