---
title: "H2MUX"
description: blazecore h2mux configuration.
---

**Complete example:** [h2mux_client.json](/examples/h2mux_client/). Adapt addresses and secrets before deployment.

## Client


H2MUX multiplexes multiple proxy streams over a single HTTP/2 connection, reducing connection overhead. Compatible with sing-box. Available for VMess, VLESS, and Trojan client protocols.

```json
{
  "h2mux": {
    "max_connections": 4,
    "min_streams": 4,
    "max_streams": 0,
    "padding": false
  }
}
```

**Server support:** H2MUX is auto-detected on servers. No configuration needed.
