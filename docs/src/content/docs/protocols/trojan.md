---
title: "Trojan"
description: blazecore trojan configuration.
---

**Complete example:** [trojan_basic.json](/examples/trojan_basic/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```json
{
  "protocol": {
    "type": "trojan",
    "password": "string",
    "shadowsocks": {
      "cipher": "string",
      "password": "string"
    }
  }
}
```

For live access through the [local management API](/operations/management-api/),
use `managed_users: true` in place of the outer `password`. Each client uses
its issued Trojan password. The optional `shadowsocks` layer uses its own settings.

## Client

```json
{
  "protocol": {
    "type": "trojan",
    "password": "string",
    "shadowsocks": {
      "cipher": "string",
      "password": "string"
    },
    "h2mux": {
      "max_connections": 4,
      "min_streams": 4,
      "max_streams": 0,
      "padding": false
    }
  }
}
```
