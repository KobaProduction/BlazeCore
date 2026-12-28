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

使用 [SNI 透传和 HTTP 路由](/zh-cn/protocols/http-router/) 可让多个入站共享一个 TCP 端口。
[shared_port_internal.json](/zh-cn/examples/shared_port_internal/) 在监听入站下的
`entry.internal_inbounds` 中定义处理器。即使 `entry` 从可信负载均衡器接收 PROXY 头，
内部入站仍可直接获得客户端地址。选择内部入站时禁止设置 `send_proxy_protocol`。

TCP 使用 `tcp_settings`。将 `transport` 设为 `quic` 时，使用 `quic_settings` 配置证书与私钥或指定受管理的证书来源。WireGuard 使用 UDP。QUIC 还接受 `alpn_protocols`、`client_ca_certs`、`client_fingerprints` 和 `key_exchange_groups`。`num_endpoints` 可指定端点数量，设为 0 时按工作线程数自动选择。

<a id="proxy-protocol"></a>
## PROXY 协议

[shared_port.json](/zh-cn/examples/shared_port/) 在每条回环连接的 TLS 或明文 HTTP 数据前发送 PROXY 头。
在发送端的目标配置中，将 `send_proxy_protocol` 设置为 `v1` 或 `v2`。省略时不发送。

在接收端的 TCP 监听器中，将 `tcp_settings.proxy_protocol.trusted_peers` 设为由 1 到 256 个
IP 地址或规范 CIDR 网段组成的数组。省略 `proxy_protocol` 即关闭接收。启用后只允许这些
直接 TCP 对端连接，每条连接都必须在五秒内发送 v1 或 v2 头。缺失或格式无效时关闭连接。
不接受前缀长度为零的网络或 IPv4 映射的 IPv6 地址。回环目标应按发送端的地址族信任
`127.0.0.1/32` 或 `::1/128`。

声明的源地址适用于整条连接，包括每个 IP 的连接数限制。上游代理不得在同一连接上混用不同客户端。
v1 的 `UNKNOWN` 和 v2 的 `LOCAL` 保留 TCP 套接字地址。v1 行最长 107 字节（含 CRLF）。
v2 载荷最大 4096 字节。仅检查附加 TLV 的长度，然后忽略其内容。

PROXY 不会验证发送者的身份。仅允许受信任的主机或进程访问。
其他可以访问回环端口的进程也能声称自己来自某个客户端 IP。
如果外部监听器位于负载均衡器之后，应仅信任该设备的实际来源地址。
客户端直连时请关闭接收。
