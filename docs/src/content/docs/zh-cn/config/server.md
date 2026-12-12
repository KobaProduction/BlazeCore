---
title: "服务端配置"
description: "blazecore 服务端配置参考。"
---

WireGuard 服务器需要一个带有非零端口的文字 UDP 地址，或者在配置 `peer_client_chain` 时省略绑定位置。它们不支持端口范围、多个绑定地址或 Unix 套接字路径。请参阅[WireGuard](/zh-cn/protocols/wireguard/)。

此片段展示 `inbounds` 中的一项。映射键是监听器的稳定标识。`listen` 接受地址、端口范围或地址数组。Unix 套接字使用 `path`。选择入站协议和命名[路由策略](/zh-cn/routing/rules/)。可选的`dns`选择监听器的解析器（参见[DNS](/zh-cn/dns/configuration/)和[Fake DNS](/zh-cn/dns/fake/))； `sniff: true` 启用 [TCP 主机名嗅探](/zh-cn/routing/rules/#tcp-hostname-sniffing)。

```json
{
  "listen": [
    "127.0.0.1:22223",
    "172.17.0.1:22223-22225"
  ],
  "protocol": {
    "type": "socks"
  },
  "routing": "main",
  "sniff": false,
  "dns": {
    "servers": "system"
  },
  "transport": "tcp",
  "tcp_settings": {
    "no_delay": true
  }
}
```

使用 `certificate_source` 或 `cert`/`key`，而不是同时使用；参见[证书来源](/zh-cn/security/certificates/)。有关支持的混合组和经典组，请参阅[TLS 密钥交换](/zh-cn/security/tls-key-exchange/)。

TCP 使用 `tcp_settings`。将 `transport` 设为 `quic` 时，使用 `quic_settings` 配置证书与私钥或指定受管理的证书来源。WireGuard 使用 UDP。QUIC 还接受 `alpn_protocols`、`client_ca_certs`、`client_fingerprints` 和 `key_exchange_groups`。`num_endpoints` 可指定端点数量，设为 0 时按工作线程数自动选择。
