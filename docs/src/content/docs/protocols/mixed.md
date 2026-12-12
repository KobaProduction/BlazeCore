---
title: "Mixed (HTTP + SOCKS5)"
description: blazecore mixed (http + socks5) configuration.
---

**Complete example:** [mixed.json](/examples/mixed/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```json
{
  "protocol": {
    "type": "mixed",
    "username": "string?",
    "password": "string?",
    "udp_enabled": true
  }
}
```

Auto-detects HTTP (including H2 CONNECT) or SOCKS5.
