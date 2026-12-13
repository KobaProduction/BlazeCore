---
title: "Vision (XTLS-Vision)"
description: blazecore vision (xtls-vision) configuration.
---

Vision optimizes TLS-in-TLS scenarios by detecting inner TLS traffic and switching to direct mode for zero-copy performance.

**Requirements:**
- Inner protocol MUST be VLESS
- Works with both TLS and Reality

TLS + Vision
Reality + Vision

```json
{
  "protocol": {
    "type": "tls",
    "reality_targets": {
      "www.google.com": {
        "private_key": "...",
        "short_ids": [
          "..."
        ],
        "dest": "www.google.com:443",
        "vision": true,
        "protocol": {
          "type": "vless",
          "user_id": "uuid"
        }
      }
    }
  }
}
```
