---
title: HTTP 路由器
description: 按 TLS 服务器名称、HTTP 主机名和路径在一个 TCP 端口上分发流量。
---

[shared_port_internal.json](/zh-cn/examples/shared_port_internal/) 只监听
`127.0.0.1:8443`。`alpha.example.org` 和 `beta.example.org` 分别选择独立的
[REALITY](/zh-cn/protocols/reality/) 入站完成握手。对于 `site.test`，监听器终止 TLS，
并将 `/one` 和 `/two` 分别交给两个 [XHTTP](/zh-cn/protocols/xhttp/) 入站。
请求 `/` 时返回 302 重定向，其他未匹配的请求返回 404。

在 JSON 文件旁放置 `site.test` 的 `site.pem` 和 `site-key.pem`。
部署前请替换示例中的所有名称、目标地址、密钥和用户 ID。

## 选择目标

如果只有 `entry` 需要访问这些处理器，请在 `inbounds.entry.internal_inbounds` 中
定义内部入站。每个内部入站都需要全局唯一的入站名称、`protocol` 和 `routing`，
可按需设置 `dns` 和 `sniff`，并保留自己的管理标签。只有所属监听器可以引用它。
内部入站不能继续转发到其他入站。

- 对于 SNI 透传，将目标设为 `{"inbound": "alpha"}`。内部 `tls` 处理器接收原始字节流。
- 对于 HTTP，使用 `{"type": "forward", "inbound": "one"}` 这样的动作。
  内部 `xhttp` 处理器直接接收已解析的 HTTP/1.1 请求或 HTTP/2 流，无需再次序列化。

两种方式都不会建立第二条 TCP 连接。内部入站直接获得监听器确定的客户端地址，
包括可信 [PROXY 协议](/zh-cn/config/server/#proxy-protocol) 对端报告的来源地址。
此类目标禁止设置 `send_proxy_protocol`。内部入站不能设置 `listen`、`path`、
`transport`、`tcp_settings` 或 `quic_settings`。XHTTP 路径设在 `protocol` 内。

如果其他本地进程也需要通过 TCP 访问目标，请使用
[shared_port.json](/zh-cn/examples/shared_port/)。该示例在回环地址上额外监听
18441–18444 四个端口。

## 在哪里终止 TLS

- 如果各入站需要独立握手，在 TCP `tls` 入站的 `passthrough_targets` 中将精确的
  SNI 映射到类型为 `tls` 的 `inbound`。路由器在五秒内读取 ClientHello，
  再将原始字节转发给目标。目标独立管理证书或 REALITY 密钥、用户认证和路由策略。
  透传时匹配名称不区分大小写，转发时保留原始 SNI 字节。目标端的普通
  `tls_targets` 和 `reality_targets` 匹配区分大小写，请按配置发送完全相同的名称。
  末尾不能有点，且各 TLS 目标表中的名称不得重复。
- 要检查路径，请在 `tls_targets` 条目或 `default_tls_target` 中将 `protocol.type`
  设为 `http_router`，并提供[证书](/zh-cn/security/certificates/)。
  ALPN 支持 `h2` 和 `http/1.1`。TLS 上的 HTTP/2 必须协商出 `h2`。协议不匹配时关闭连接。客户端必须先完成 TLS 握手才能收到 HTTP 错误或重定向。
  即使 SNI 未匹配，默认证书也必须覆盖客户端验证的名称。省略默认目标即可拒绝未匹配的握手。
- 如果可信 CDN 终止 TLS 后使用明文 HTTP 连接，请直接在私有 TCP 监听器上使用
  `http_router`。仅允许 CDN 访问，并确保双向流式传输。此时无法获取原始 TLS SNI。

## 匹配请求

每个请求（包括每条 HTTP/2 流）都使用 `routes`（最多 256 条）中的首条匹配规则。
每条规则至少需要一个条件，指定的所有条件都必须匹配。

| 条件 | 匹配方式 |
| --- | --- |
| `host` | 不带端口，精确匹配主机名，不区分大小写。取 HTTP/1 Host 或 HTTP/2 authority。 |
| `path` | 区分大小写，精确匹配路径，包括末尾的斜杠。 |
| `path_prefix` | 按路径段匹配前缀。`/one` 匹配 `/one`、`/one/` 和 `/one/id/3`，不匹配 `/onetwo`。 |

`path` 和 `path_prefix` 二选一。匹配时忽略查询串，将路径按 UTF-8 解码一次。
拒绝无效转义、编码的斜杠、连续斜杠、点路径段、反斜杠、控制字符以及解码后的百分号、
问号和井号。转发时保留原始路径和查询串。对于 XHTTP，应将同一会话的上传和下载
路由到同一入站。使用路径段前缀来匹配包含会话 ID 和包序号的路径。

必填的 `action.type` 决定处理方式。

- `forward` 要求 `inbound` 指定内部 `xhttp` 入站，或在回环地址上监听明文 TCP 的
  `xhttp` 或 `http_router` 入站。请求体和响应体双向流式传输。路由器会移除逐跳标头、
  尾部标头，以及 `Forwarded` 和 `X-Forwarded-For` 等客户端地址提示。
- `error` 要求 `status` 为 400 到 599，响应体为空。
- `redirect` 要求 `location` 为绝对 HTTP(S) URL，`status` 为 301、302、303、307 或 308。
  URL 不能包含凭据或片段。

没有匹配规则时，`default` 选择错误或重定向。省略规则和默认动作时，所有有效请求都返回 404。
路由器拒绝重复或冲突的主机字段、CONNECT、Upgrade 和绝对形式的 HTTP/1 请求，
也不会连接到客户端指定的主机。

<a id="request-limits"></a>
## 请求限制

路由器的标头上限为 64 KiB，每条 HTTP/2 连接最多允许 64 条并发流。
如果 `settings.max_streams_per_connection` 更小，则采用该上限。全局流配额耗尽时返回 503。

内部 XHTTP 目标支持 HTTP/1.1 和 HTTP/2。配置检查会拒绝此类目标的 HTTP/3 和
`h2_params` 设置。超过所选 XHTTP 处理器自身的标头上限时返回 431，
HTTP 版本不兼容时返回 505。路由器从所有兼容 HTTP/2 的内部 XHTTP 目标中，
分别取最小的有效流接收窗口和连接接收窗口。同一条客户端 HTTP/2 连接上，
指向同一入站的所有规则共享该入站的 `limits.max_requests_per_connection` 配额。
超出的流会收到 `REFUSED_STREAM`。

## 回环连接与重新加载

每个网络目标都需要一个固定回环 IP 和非零 TCP 端口。配置检查会拒绝循环、
监听地址有歧义的目标以及不兼容的协议。在两端配置 [PROXY 协议](/zh-cn/config/server/#proxy-protocol)
以保留客户端地址。否则，目标看到的是回环对端。能访问受信任回环端口的任何进程
都可以冒用客户端地址。请在操作系统中限制访问，或使用内部入站。

设置全局限制时要计入额外的连接。每个转发的 HTTP 请求都建立独立的回环连接，
按客户端使用的版本选择 HTTP/1.1 或明文 HTTP/2（h2c）。
建立本地连接并发送可选 PROXY 头的总时限为五秒。上游连接失败时返回 502。
收到响应头前，上传连续 30 秒没有进展时返回 504。

重新加载使旧监听器退出服务后，其现有连接上的新 `forward` 动作对两类目标均返回 503。
已开始的传输可在宽限期内完成。路由器不会重试。复用监听套接字时，队列中可能仍有
重新加载前建立的连接。改变回环端口用途前，请停止流量并释放套接字。
内部目标没有独立的 TCP 连接等待队列。
