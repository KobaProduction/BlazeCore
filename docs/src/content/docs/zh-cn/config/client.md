---
title: "客户端配置"
description: "blazecore 客户端配置参考。"
---

客户端配置用于在规则中指定上游代理。

下面是字段示意，而不是完整配置。将命名出站的 `server` 设为代理端点，选择[客户端协议](/zh-cn/protocols/socks5/)，再从[代理链或命名组](/zh-cn/routing/chains/)引用客户端。可选的 `name` 用于在控制器中标识内联组成员。`tcp_settings` 适用于 TCP，`quic_settings` 适用于 QUIC。受支持的组参见 [TLS 密钥交换](/zh-cn/security/tls-key-exchange/)；身份来源参见[证书](/zh-cn/security/certificates/)。

```json
{
  "server": "proxy.example.com:1080",
  "protocol": {
    "type": "socks"
  },
  "transport": "tcp",
  "tcp_settings": {
    "no_delay": true
  }
}
```

WireGuard 出站使用 `server` 作为其对等端点，并拒绝 TCP/QUIC 套接字设置。有关其协议字段，请参阅 [WireGuard](/zh-cn/protocols/wireguard/)。

Linux、Android、Fuchsia 和 Windows 上的命名出站可设置 `bind_interface`。QUIC 的 `quic_settings` 可设置 `verify`（默认开启）、`server_fingerprints`、`sni_hostname`、`alpn_protocols` 和 `key_exchange_groups`。双向 TLS 使用匹配的 `cert` 和 `key`。

在 Windows 上，`bind_interface` 使用 `Get-NetIPInterface` 显示的网络接口别名（例如 `Wi-Fi`），用于选择客户端套接字的出站接口。

对于 QUIC，如果省略 `sni_hostname`，当 `address` 为主机名时会发送该主机名作为 SNI；显式设置为 `null` 则不发送 SNI。即使不发送 SNI，证书验证仍使用代理地址，包括 IPv4 和 IPv6 字面地址。显式设置的主机名覆盖值同时用于 SNI 和证书验证。
