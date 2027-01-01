---
title: "SOCKS5"
description: blazecore socks5 configuration.
---

**Complete example:** [socks_basic.json](/examples/socks_basic/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

Replace the single pair with a nonempty `users: [{"username":"alex","password":"replace-me"}]` list or `managed_users: true`. Choose one form. Duplicate usernames are rejected. Omitting all forms permits anonymous access. See [proxy users and accounting](/operations/management-api/#proxy-users-for-waylane-node).

```json
{
  "protocol": {
    "type": "socks",
    "username": "string?",
    "password": "string?",
    "udp_enabled": true
  }
}
```


## Client

```json
{
  "protocol": {
    "type": "socks",
    "username": "string?",
    "password": "string?",
    "udp_mode": "disabled"
  }
}
```

Use `udp_mode: associate` for standard SOCKS5 UDP ASSOCIATE. The selected
outbound path must carry datagrams to the relay the server returns. Route
selection checks the entire prefix and excludes incompatible automatic or
round-robin alternatives. A manually selected incompatible path cannot carry
UDP. Use `udp_mode: uot_v2` when the upstream supports the SOCKS5 UoT v2 TCP framing.
Both modes can carry encrypted WireGuard datagrams as the final hop of
`peer_client_chain`. On a BlazeCore upstream, enable `udp_enabled`.
