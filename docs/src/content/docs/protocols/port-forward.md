---
title: "Port Forward"
description: blazecore port forward configuration.
---

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```json
{
  "protocol": {
    "type": "portforward",
    "targets": "string | [string]"
  }
}
```


## Client

```json
{
  "protocol": {
    "type": "portforward"
  }
}
```

Passes through the raw connection without protocol wrapping. Useful for testing or transparent proxying.
