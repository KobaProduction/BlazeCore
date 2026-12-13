---
title: "mTLS (Mutual TLS)"
description: blazecore mtls (mutual tls) configuration.
---

Require client certificates for authentication:

```json
{
  "inbounds": {
    "server": {
      "listen": "127.0.0.1:443",
      "protocol": {
        "type": "tls",
        "tls_targets": {
          "example.com": {
            "cert": "server.crt",
            "key": "server.key",
            "client_ca_certs": [
              "ca.crt"
            ],
            "client_fingerprints": [
              "sha256:..."
            ],
            "protocol": "..."
          }
        }
      },
      "routing": "main"
    }
  },
  "outbounds": {
    "client": {
      "server": "example.com:443",
      "protocol": {
        "type": "tls",
        "cert": "client.crt",
        "key": "client.key",
        "protocol": "..."
      }
    }
  }
}
```
