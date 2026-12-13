---
title: "Snell v3"
description: blazecore snell v3 configuration.
---

**Complete example:** [snell.json](/examples/snell/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```json
{
  "protocol": {
    "type": "snell",
    "cipher": "string",
    "password": "string",
    "udp_enabled": true
  }
}
```


## Client

```json
{
  "protocol": {
    "type": "snell",
    "cipher": "string",
    "password": "string"
  }
}
```
