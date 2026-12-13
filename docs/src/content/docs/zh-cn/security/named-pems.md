---
title: "命名 PEM"
description: "blazecore 命名的 pems 配置。"
---

定义一次证书并在整个配置过程中引用。

From file
Inline data
Reference in config

```json
{
  "version": 1,
  "inbounds": {
    "tls": {
      "listen": "0.0.0.0:443",
      "protocol": {
        "type": "tls",
        "tls_targets": {
          "example.com": {
            "cert": "my-cert",
            "key": "my-key",
            "protocol": {
              "type": "http"
            }
          }
        }
      },
      "routing": "direct"
    }
  },
  "outbounds": {
    "direct": {
      "protocol": {
        "type": "direct"
      }
    }
  },
  "routing": {
    "direct": {
      "rules": [],
      "default": {
        "type": "route",
        "target": "direct"
      }
    }
  },
  "certificates": {
    "my-cert": {
      "type": "pem",
      "path": "/path/to/certificate.pem"
    },
    "my-key": {
      "type": "pem",
      "data": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
    }
  }
}
```
