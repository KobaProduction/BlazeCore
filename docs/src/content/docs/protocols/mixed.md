---
title: "Mixed (HTTP + SOCKS5)"
description: blazecore mixed (http + socks5) configuration.
---

**Complete example:** [mixed.json](/examples/mixed/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

Replace the single pair with a nonempty `users: [{"username":"alex","password":"replace-me"}]` list or `managed_users: true`. Choose one form. Duplicate usernames are rejected. Omitting all forms permits anonymous access. See [proxy users and accounting](/operations/management-api/#proxy-users-for-waylane-node).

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
