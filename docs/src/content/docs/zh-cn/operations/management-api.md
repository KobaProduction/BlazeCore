---
title: "本地管理 API"
description: 管理入站访问权限和运行中的 BlazeCore 配置。
---

独立进程可以在专用 Unix 套接字或本地 Windows 命名管道上启用此版本化 API。BlazeCore 负责访问控制、撤销和流量统计。
调用方确定哪些主体有权访问，并提供对应的授权。更换协议凭据时，主体标识和累计流量保持不变。

```json
{
  "version": 1,
  "inbounds": {
    "managed-vless": {
      "listen": "127.0.0.1:8443",
      "protocol": {
        "type": "vless",
        "managed_users": true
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
  "management": {
    "listeners": {
      "controller": {
        "path": "/run/blazecore/admin.sock",
        "secret": "replace-with-a-long-random-secret",
        "management_api": true
      }
    }
  }
}
```

Unix 套接字目录必须仅允许所有者访问，套接字权限为 `0600`。
Windows 的控制器路径使用 `\\.\pipe\blazecore-<id>`，每个会话都应生成新的 32 位十六进制 ID。
请在 JSON 中转义反斜杠。启用 `management_api`，不配置 CORS 来源，并生成至少 32 字节的随机密钥。
命名管道仅接受本机客户端；通过管道发送 HTTP 请求，路径和身份验证方式与 Unix 相同。

每个请求都使用
`Authorization: Bearer <secret>`。管理接口只对启用了 `management_api: true` 且未配置 CORS 来源的
监听器开放。套接字设置和请求限制见 [Clash 控制器](/zh-cn/routing/clash-controller/)。
同一实例的受管 VLESS、VMess、Trojan、AnyTLS、NaiveProxy、Hysteria2 和 TUIC 入站共用一份授权目录。VLESS 和 VMess 入站应选择
`managed_users: true` 或 `user_id`，Trojan 和 Hysteria2 入站应选择 `managed_users: true` 或 `password`。
AnyTLS 和 NaiveProxy 入站应选择 `managed_users: true` 或 `users`。受管 VLESS 和 AnyTLS 禁用协议身份验证失败后的回退。
TUIC 入站应选择 `managed_users: true` 或一组静态的 `uuid` 和 `password`。

OCI 镜像使用 UID 和 GID `65532` 运行。若将套接字放在卷中，请在容器内将套接字目录的所有权授予该 UID，并将权限设为 `0700`。共享套接字的控制器需要对应的用户身份，并且必须提供 bearer 令牌。使用 rootless Docker 时，请在容器内检查所有权，因为宿主机会将这些 ID 映射为其他值。

访问授权由内层代理协议决定。TLS、REALITY 和 XHTTP 承载已认证的会话。基于 QUIC 的 XHTTP 与基于 TCP 的 XHTTP 使用同一授权目录。[WireGuard 和 AmneziaWG](/zh-cn/protocols/wireguard/) 使用独立的动态对等端目录。跨目录查询请使用下文的统一流量统计。

## WayLane Node 的 WireGuard 和 AmneziaWG 对等端

直接监听 UDP 的用户态 WireGuard 和 AmneziaWG 服务器支持 `tcp_udp` 和 `raw_ip`。启用管理接口后可用 `peers: []` 启动。为每个服务器提供不同的 `wireguard_name`。原生接口、客户端、代理承载的隧道、受保护传输以及与原生 WireGuard 共用系统路由的原始 IP 服务器不支持动态管理。

1. 通过 `GET /v1/runtime/capabilities` 检查 `wireguard_peers: 1`。若不存在，请保持待同步状态并检查服务器配置及就绪状态。
2. 调用 `GET /v1/wireguard-peers`。按 WayLane 的 `inbound` 精确匹配唯一的 `tag`，然后将返回的 `server_id` 原样作为一个 URL 路径段使用。列表包括 `protocol`（`wireguard` 或 `amneziawg`）以及各服务器的 `revision`（离线时为 null）。缺少标签或匹配不唯一时需要管理员明确指定映射。
3. 调用 `GET /v1/wireguard-peers/{server_id}`，计算与期望状态的差异。保留同一快照中的进程 `epoch`、运行时 `generation`、服务器 ID 和目录 `revision`。
4. 对每台服务器分别调用 `POST /v1/wireguard-peers/{server_id}`。以下示例在轮换密钥时将 IP 转给新密钥。仅添加或更新时省略 `revoke`，仅撤销时省略 `upsert`。

```json
{
  "epoch": "c1369869-878f-4835-91ae-7ca430616cbb",
  "generation": 7,
  "server_id": "server:name:ZWRnZQ",
  "revision": 12,
  "upsert": [{
    "subject_id": "family", "device_id": "phone", "peer_id": "mobile-1",
    "public_key": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=",
    "allowed_ips": ["10.77.0.2/32", "fd77::2/128"]
  }],
  "revoke": ["3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08="]
}
```

POST 成功后返回 HTTP 200，响应结构与单台服务器的 GET 相同。

```json
{
  "epoch": "c1369869-878f-4835-91ae-7ca430616cbb",
  "generation": 7,
  "server_id": "server:name:ZWRnZQ",
  "revision": 13,
  "traffic": "tcp_udp",
  "peers": [{
    "subject_id": "family", "device_id": "phone", "peer_id": "mobile-1",
    "public_key": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=",
    "allowed_ips": ["10.77.0.2/32", "fd77::2/128"],
    "has_pre_shared_key": false,
    "persistent_keepalive": 0,
    "endpoint": null
  }]
}
```

每次更新必须按公钥提交完整的对等端配置。密钥为 32 字节，采用带填充的标准 base64 编码。可选字段包括 `pre_shared_key`（省略将清除预共享密钥）、`endpoint`（字面 IP 和端口，漫游时省略）及 `persistent_keepalive`（秒，默认为零）。快照仅显示配置的端点，不返回预共享密钥。请安全保存预共享密钥，并在更新时重新提交。一个公钥在两个数组中合计只能出现一次。使用规范的 IPv4 或 IPv6 网络前缀。不同对等端的网段不得重叠，也不得包含服务器的本地地址。各服务器可复用密钥。共享原始 IP 路由表时，站点网段不得冲突。每批共 1–8192 项，每个提交的对等端最多 256 个前缀，每台服务器最多 65536 个前缀。请求上限为 4 MiB。

每个成功批次仅将指定服务器的版本加一，即使提交的内容与当前相同。未变更的对等端保留现有会话。已修改的对等端可能需要重新握手。提供程序在确认前移除已撤销会话的索引和路由。已交付的字节无法收回。接口不会重启，运行时配置代次也不会改变。每次 POST 的原子性仅覆盖一台服务器。

| HTTP | Node 应采取的操作 |
| --- | --- |
| 400 | 检查请求、密钥、重复操作、端点和前缀。 |
| 401 / 403 | 检查令牌和本地监听器，省略 Origin。 |
| 404 / 405 | 重新发现服务器，核对 API 版本和方法。 |
| 409 | 读取新快照，检查进程、代次、ID、版本、未知撤销和 IP 冲突。重算差异后再试。 |
| 413 | 减小请求，保持同一次地址转移的原子性。 |
| 503 | 等待就绪或释放写入容量，重新读取状态。 |

### 原始 IP 站点

检查 `wireguard_peers_raw_ip: 1`，再读取服务器列表和快照中的 `traffic` 字段。该字段的值为 `tcp_udp` 或 `raw_ip`。

一次提交站点对等端的全部地址和网段，例如 `"allowed_ips": ["10.77.0.2/32", "192.168.10.0/24", "fd20:10::/64"]`、`"endpoint": "203.0.113.8:51820"` 和 `"persistent_keepalive": 25`。轮换密钥时保留原有的身份标识，并在同一次请求的 `revoke` 中提交旧公钥。

每次更新都会同步检查来源、出口和转发表。路由器最多支持 256 个端口和 4096 个前缀，包括静态客户端和 TUN。网段冲突或路由超限返回 409，统计容量不足返回 503。远端回程路由、系统路由和防火墙需单独配置。

不同对等端的网段不能重叠，同一对等端可同时声明网段及其中的主机地址。网段不得覆盖其他服务器或 TUN 的本地地址。链路本地地址仅在所属端口内有效。端点地址必须与监听套接字的地址族兼容，且不能落入当前或继承的 Fake-IP 地址池，否则返回 400。若重新加载配置将使保留的对等端失效，则拒绝加载。

若 A 的数据包正在等待 B 完成握手，此时撤销或替换 A，已接收的上行字节仍计入 A。排队的数据包在封装前丢弃，不计入 B 的下行字节。

从 A 向 B 转发 1000 字节的内层 IP 包，A 上行与 B 下行各计 1000 字节。即使两个对等端属于同一订阅，也会分别统计这两次传输，转发本身不再额外计数。查询 `/v1/traffic` 时指定 `group_by: "detail"`，按每条 `detail` 记录计算增量，不要再累加汇总结果。

### Node 状态同步

使用 Node 驱动程序的私有 Unix 套接字 HTTP 客户端，分别为列表（`epoch`、`generation`、`servers`）和快照定义严格的响应类型。代次和版本按无符号 64 位 JSON 数字解析。WayLane 的 `profile_revision`、`sync_id` 和租约 `expires_at` 由 Node 管理。对等端版本与配置版本独立。按入站分组，保留基础文档中管理员的密钥，仅提交 Node 管理的变更。Node 继续检查地址池和租约，到期时明确撤销。所有目标服务器均确认后才能标记同步完成。Node 的地址池验证器应允许 BlazeCore 的空初始列表。

目录仅在内存中生效。仅更新路由且监听器被复用时保留动态配置。新监听器或进程从配置中的对等端启动。订阅者初始列表应为空，在重启、替换或响应丢失后重新核对。运行时文档中只保留管理员的基础配置。POST 超时后变更仍可能已提交，重试前先读取服务器状态，检查是否已撤销目标密钥。仅修改对等端时无需发送完整运行时文档。

<a id="inbound-grants-and-traffic-totals"></a>
## 入站授权和累计流量

`GET /v1/inbound-access` 返回进程 `epoch`、授权 `revision` 和 `subjects` 数组。每个主体包含
`subject`、`expires_at`、`active_sessions`、`upload` 和 `download`。
字节计数累计当前及已关闭的流量，采用与 Clash 控制器相同的统计位置。计数达到无符号 64 位上限后停止增加，
以十进制字符串表示，便于精确解析。快照省略协议凭据。`subjects` 数组按主体 UUID 排序。对于 H2Mux、AnyTLS、Hysteria2 和 TUIC，已认证的承载连接计为一个会话，其子流量计入累计字节。NaiveProxy 独立验证每个 HTTP/2 CONNECT，会话数表示已准入的 CONNECT 隧道数。撤销会影响该主体的隧道，即使其他主体共用该 HTTP/2 连接。生成快照时，刚被取消的转发仍可能正在收尾。

此处只统计所选目录的受管代理会话。活跃流视图仅包含当前连接。

`POST /v1/inbound-access` 按给定的进程代和修订号应用一次原子变更：

```json
{
  "epoch": "dbb1e58a-38f7-4e29-bcf9-b81a206c7e9e",
  "revision": 0,
  "change": {
    "op": "upsert",
    "grant": {
      "subject": "5b9726bc-f1b4-411f-b5ab-be64d13e599f",
      "subject_id": "family",
      "credentials": [
        {"protocol": "vless", "device_id": "phone", "uuid": "b7ffbaab-0f38-47c7-bbe3-3be37facbf1b"}
      ],
      "expires_at": 1800000000
    }
  }
}
```

主体、VLESS、VMess 和 TUIC 凭据需要各自生成不同的随机 UUIDv4。`credentials` 数组包含一至四项。
VLESS 和 VMess 凭据使用 `protocol: vless` 或 `protocol: vmess`，以及 `uuid`。Trojan、AnyTLS 和 Hysteria2 凭据使用 `protocol: trojan`、`protocol: anytls` 或 `protocol: hysteria2`，以及 `password`。TUIC 凭据使用 `protocol: tuic`、`uuid` 和 `password`。每个 TUIC 凭据 UUID 在目录内必须唯一。轮换密码会撤销由旧授权验证的会话。TUIC 需要使用密码作为当前会话 TLS 导出器的输入。目录将密码保存在进程内存中，并在释放凭据时清除存储的副本。NaiveProxy 凭据使用 `protocol: naiveproxy`、`username` 和 `password`。用户名接受 1 至 32 个无填充的 base64url 字符，密码接受 1 至 128 个该字符集中的字符。为协议生成随机凭据，并将每个凭据分配给单个主体。
`expires_at` 是以秒表示的绝对 Unix 时间戳，
最多可超过服务器当前时间 3600 秒。发送请求时，请将示例时间戳替换为实际到期时间。

| `op` | 字段 | 效果 |
| --- | --- | --- |
| `upsert` | `grant` | 新增或替换一条授权。使用新的凭据会撤销旧凭据。 |
| `revoke` | `subject` | 按主体 UUID 删除授权。 |
| `replace` | `grants` | 验证并原子替换全部授权。空数组将撤销全部访问权限。 |

替换操作拒绝重复的主体或凭据。撤销、改变主体的凭据集合或到期会取消相应会话。
原授权仍有效且凭据集合及标识不变时，续期会保留现有会话。
服务器将接受的到期时间转换为单调时钟上的截止时间，用于检查新连接和现有会话。
系统时钟的校正不会改变该截止时间。

写入成功后返回 `epoch`、已应用的 `revision` 和 `replay`。对最近 64 次成功写入原样重试时，
会返回原修订号及 `replay: true`。其他过时请求返回 HTTP 409。同步之前请先获取当前快照。
入站授权写入接受最多 4 MiB 的请求体，可使用紧凑 JSON 一次替换 4096 个主体。
每个进程代最多追踪 4096 个主体，每个主体最多同时打开 64 个已认证会话。
VMess 在身份验证时会用候选密钥检查 Auth ID，因此每个实例最多同时接受 256 个 VMess 凭据。
过期的 VMess 凭据仍占用目录条目，直到撤销或替换请求将其删除。

重新加载配置会保留授权和累计流量。重启会创建新的进程代及空目录。在调用方恢复有效授权之前，
受管入站拒绝访问。调用方不可用时，现有授权仍会到期。撤销或过期的主体在重启前仍可查询。
需要持久保存累计流量的调用方须采集快照并检测进程代变化。进程崩溃可能丢失上次采集后的统计记录。

协议凭据以主体的身份认证会话。注册设备需要另外证明设备持有自己的密钥。为每台设备分配独立的凭据可以分别轮换，但复制的凭据仍可用同等权限打开另一个会话。

<a id="proxy-users-for-waylane-node"></a>
## WayLane Node 代理用户

部署前通过管理套接字查询 `GET /v1/runtime/capabilities`。必须有 `proxy_users: 1`，
否则停止部署。统计需要 `traffic_stats: 1`，按入站管理还需 `scoped_inbound_access: 1`。
请使用可信网络或加密传输保护 HTTP Basic 和 SOCKS5 凭据。

<a id="static-configuration"></a>
### 静态配置

以下示例在同一端口提供 HTTP 和 SOCKS5 服务。

```json
{
  "inbounds": {
    "edge": {
      "listen": "127.0.0.1:1080",
      "protocol": {
        "type": "mixed",
        "users": [
          {"username":"alex","password":"replace-with-secret-a"},
          {"username":"sam","password":"replace-with-secret-b"}
        ]
      }
    }
  }
}
```

协议可选 `socks`（别名 `socks5`）、`http` 或 `mixed`。非空 `users` 列表、
单组 `username` 和 `password`、`managed_users: true` 三种形式互斥。全部省略才允许匿名访问。
拒绝空值、重复用户名、空密码及列表中的空用户名。用户名区分大小写。
仅旧版 HTTP 单组凭据允许在提供密码时省略用户名或使用空用户名。
HTTP 和 Mixed 用户名不能包含冒号 `:`。SOCKS5 和 Mixed 的每个字段为 1–255 个 UTF-8 字节。
Mixed 在同一端口共享凭据。HTTP 用 407 请求身份验证，并对每个 HTTP/2 CONNECT 流独立验证。
SOCKS5 要求使用方法 0x02，包括 UDP ASSOCIATE。

在独立进程中，通过 `PATCH /v1/runtime/config` 的 `set` 操作整体更新
`/inbounds/edge/protocol/users`。请求需包含当前运行时的进程代和配置代。

```json
{
  "epoch":"epoch-from-runtime",
  "generation":4,
  "changes":[{"op":"set","path":"/inbounds/edge/protocol/users",
              "value":[{"username":"sam","password":"replace-with-secret-b"}]}]
}
```

成功时返回新的配置代。删除该字段或传入空列表会返回 422，并保留原配置。
重新激活监听器可能断开会话。重启前请另行保存配置。
如需单独撤销用户或撤销最后一名用户，请使用受管授权。

<a id="managed-credentials"></a>
### 受管凭据

在根设置 `"managed_access":"tagged"`，在入站 `edge` 设置
`"protocol":{"type":"mixed","managed_users":true}`。
空目录拒绝所有访问。先读取 `GET /v1/inbound-access/edge`，再将当前
`epoch`、`generation` 和 `revision` 连同变更提交到 `POST /v1/inbound-access/edge`。
每次写入时重新计算 `expires_at`。
示例中的到期时间应替换为当前时间加 900 秒。

```json
{
  "epoch":"epoch-from-access","generation":4,"revision":0,
  "change":{"op":"upsert","grant":{
    "subject":"963aad48-3783-43c0-947a-a30c81733cfc",
    "subject_id":"family","expires_at":1800000000,
    "credentials":[{"protocol":"mixed","username":"alex",
      "password":"replace-with-secret-a","device_id":"phone"}]
  }}
}
```

HTTP 200 响应示例

```json
{"tag":"edge","epoch":"epoch-from-access","generation":4,"revision":1,"replay":false}
```

凭据协议必须匹配入站（`mixed`、`http` 或 `socks5`）。受管用户名和密码各为 1–255 个 UTF-8 字节。
同一目录内每个协议的用户名唯一。协议不匹配返回 400，凭据冲突或版本过期返回 409。
请重新读取状态再进行同步。未启用标签模式时，使用 `/v1/inbound-access` 并省略
`generation`，相同协议的监听器共享目录。

每个可独立撤销的授权使用不同的 UUIDv4 作为 `subject`。同一订阅的多个设备共享
`subject_id`，使用不同的 `device_id`。续期或轮换时提交完整的 `upsert`。
将当前版本字段和 `"change":{"op":"revoke","subject":"963aad48-3783-43c0-947a-a30c81733cfc"}`
一同提交即可关闭该用户的会话。使用 `"change":{"op":"replace","grants":[]}` 撤销全部用户。
租期、到期和幂等规则同上。

通过 `POST /v1/traffic` 提交 `{"group_by":"detail","filter":{"inbound_tag":"edge"}}`。
Mixed 按实际协议 `protocol: "socks5"` 或 `"http"` 统计。静态用户的 `subject_id`
为 `proxy-` 加 SHA-256 的前 32 个小写十六进制字符。
哈希输入依次为 `blazecore:inbound:v1:proxy-subject`、一个零字节和用户名的 UTF-8 字节。
同名用户应结合入站标签区分。请勿将授权统计与流量统计相加。

<a id="configuration-and-readiness"></a>
## 统一流量统计

通过同一个受保护的本地管理连接调用 `GET /v1/runtime/capabilities`。
`traffic_stats: 1` 表示支持流量查询和授权中的外部标识。
`traffic_max_page` 为 1024，`traffic_max_series` 为 262144。
`shared_inbound_subject: 1` 表示支持下述 Shadowsocks 绑定。
根据当前配置，`wireguard_peers: 1` 表示可管理隧道服务器，
`scoped_inbound_access: 1` 表示可按入站标签管理授权目录。
请求使用 JSON，不带 Origin 头。流量响应带有 `Cache-Control: no-store`。

### 分配标识

标识应使用 1–128 个 ASCII 字母、数字、点、下划线或连字符。标识和入站名中禁止放入凭据、密钥、个人信息或端点地址。完整替换时重新提交所有标识。

* 授权可以用 `subject_id` 表示订阅。`subject` 是用于准入和撤销的 UUIDv4。只提供 `subject` 时，统计使用其规范化的 UUID。只提供 `subject_id` 时，该值必须是 UUIDv4。多个授权可以指向同一订阅。每条凭据可附带 `device_id`。共用凭据时请省略它，服务器无法识别使用副本的设备。修改标识会取消旧会话。按标签管理 VLESS 时使用 `POST /v1/inbound-access/{tag}`，附上 `epoch`、`generation`、该目录的 `revision`，并选择 `replace` 或 `revoke`。
* 更新对等端时可提供 `subject_id`、`device_id` 和 `peer_id`。指定设备必须同时指定订阅。每台服务器内的对等端 ID 必须唯一，允许同一设备拥有多个对等端。省略 ID 时将从服务器 ID 和公钥生成匿名标识，轮换密钥会改变它。为保持连续性，请在同一批次撤销旧公钥并为新公钥提供相同的显式标识。可在服务器快照中核对。保持服务器名和入站标签稳定。
* 对于单个订阅独占的具名直连 Shadowsocks 入站，调用 `PUT /v1/inbound-access/{tag}/subject`，请求体为 `{"epoch":"c1369869-878f-4835-91ae-7ca430616cbb","generation":7,"subject_id":"family"}`。HTTP 200 返回绑定。将 `subject_id` 显式设为 `null` 可以解除绑定。仅影响当前配置代中新注册的流，重载后需重新绑定。准入和密码保持不变，撤销密码需要修改配置。多个订阅共用密码时不要绑定，订阅和设备维度将为空。历史数据不会重新分配。

### 查询和响应格式

[流量 v1 的 JSON Schema](/schemas/traffic-v1.schema.json) 定义了查询、响应页及共用入站绑定。

不带请求体的 `GET /v1/traffic` 和以 `{}` 为请求体的只读 `POST /v1/traffic` 都返回一个总计。POST 可使用以下可选字段。未知字段会被拒绝，读取不会清零。

| 字段 | JSON 类型及含义 |
| --- | --- |
| `group_by` | 字符串，默认为 `total`。还支持 `detail`、`subject`、`device`、`peer`、`protocol`、`inbound`、`server`。 |
| `filter` | 对象，可包含 `subject_id`、`device_id`、`peer_id`、`inbound_tag`、`protocol`、`server_id`。分组前对全部条件做区分大小写的字符串精确匹配。缺失或为空表示不限。 |
| `limit` | 1–1024 的整数，默认 256。 |
| `after` | 非负整数，默认 0。后续页使用 `next_after` 并提供两个版本字段。 |
| `epoch`、`generation` | 实例 UUID 字符串和无符号 64 位配置代号。提供的值必须与运行中实例一致。 |

以下示例查询某订阅的第一页明细。

```json
{"group_by":"detail","filter":{"subject_id":"family"},"limit":1}
```

```json
{
  "epoch": "c1369869-878f-4835-91ae-7ca430616cbb",
  "generation": 7,
  "group_by": "detail",
  "complete": true,
  "next_after": 15,
  "rows": [{
    "id": 15,
    "subject_id": "family",
    "device_id": "phone",
    "peer_id": "mobile-1",
    "inbound_tag": "edge",
    "protocol": "wireguard",
    "server_id": "server:name:ZWRnZQ",
    "byte_basis": "inner_ip",
    "uplink_bytes": "1300",
    "downlink_bytes": "6192",
    "active_connections": null,
    "last_activity_ms": 1800000000123,
    "rate": {"uplink_bytes_per_second":"120","downlink_bytes_per_second":"320"}
  }]
}
```

保持分组和筛选条件不变，直到 `next_after` 为空。

```json
{
  "epoch":"c1369869-878f-4835-91ae-7ca430616cbb","generation":7,
  "group_by":"detail","filter":{"subject_id":"family"},"limit":1,"after":15
}
```

每条明细有正整数 `id` 及上述六个可空字符串维度，一个实例内每种组合对应一行。代理建立流时登记，隧道对等端首次传送内部数据时登记。空闲身份清单请查看授权或对等端目录。`device` 按订阅和设备分组，`peer` 按服务器和对等端分组。其余分组仅保留指定维度。缺失标识及被合并的维度为空，未归属流量也计入总数。分组 ID 只表示第一个匹配行的位置。空总计字节数为零。每个视图内每行仅计一次，请勿叠加多个视图或另外加上 Clash 和授权计数。

### 计数含义和可用性

* `uplink_bytes` 为收到的客户端明文，`downlink_bytes` 为发往客户端的明文。两者都是以十进制字符串表示的无符号 64 位累计值，达到上限后停止增长。计量点位于协议边界，排除外层加密、封装、握手和保活，无法证明应用已收到数据。
* 代理的 `byte_basis` 为 `relay_payload`，沿用 TCP 和 UDP 转发计数，包括受管 VLESS、VMess、Trojan、Hysteria2、AnyTLS、NaiveProxy、TUIC 以及静态 Shadowsocks。受管 WireGuard 和 AmneziaWG 的计量方式是 `inner_ip`。使用对等端内部计数，接收方向统计解封装后通过检查的包，发送方向统计封装时填充前的包，包括内部 IP 和传输层头部、确认及重传。隧道内的转发流不会重复计数。`mixed` 表示合并两种口径。总量覆盖已接入计数的入站，范围以外的原始 IP 转发、管理请求、出站接口和外层开销均不在内。
* `active_connections` 为已登记的活跃转发流数，包括子流和 UDP 流。对等端及包含对等端的分组返回空值。`last_activity_ms` 是最近非零流量的 Unix 毫秒时间戳，未知时为空。空闲和撤销后的记录仍可读取。
* `rate` 要求所有成员都具备两次近期采样，否则为空。每秒速率为十进制字符串。读取时用单调时钟采样，一秒内使用缓存，超过 30 秒则放弃该间隔。聚合速率相加的各采样窗口可能不同。需要精确区间时请使用累计值之差。

### WayLane Node 采集建议

1. 分页查询 `detail`，从游标向后扫描。汇总请求会扫描整个集合。最多同时进行两个查询。分页不是原子快照，每轮从零开始读取已有行的变化。
2. 以 Node 本地实例引用、`epoch` 和明细 `id` 为键，原子保存两个精确整数及其增量。串行采集或拒绝过期更新，相同读数重复提交的增量为零。Node 标识、配置引用、订阅策略、配额和计费由 WayLane 管理。
3. `generation` 表示读取时的配置代。重载、重连、保持维度不变的密钥轮换和对等端目录修订均保留累计值。重新加载文件可能重启隧道提供程序。即使目录和累计值保留，客户端也可能需要重新握手。维度变化时另建记录。撤销后请再次读取收尾流量。重启会改变 `epoch` 并清空内存记录，需重新建立检查点并同步授权、对等端和绑定。停机前请采集一次。崩溃可能造成上次采集后的数据丢失。
4. `complete` 表示统计覆盖情况，与分页无关。超过实例上限时已有行继续计数，`complete` 保持为 false 直到重启。请报警并标记缺口。不要将缺失行当作零或跨实例相减。遇到计数下降或饱和时请检查。
5. HTTP 409 时刷新运行状态并重新分页。503 时退避重试。其余错误请检查请求格式（400）、认证或 Origin（401/403）、路径和标签（404）、方法（405）及请求大小（413）。

## 实时诊断频道

通过 `GET /v1/runtime/capabilities` 检查 `log_channels: 1`。通过管理套接字或命名管道连接，并在 Authorization 请求头中发送 Bearer 令牌。支持 HTTP（每行一个 JSON 对象）和 WebSocket（每个事件一个文本帧）。

```http
GET /logs?channel=core&level=warning HTTP/1.1
GET /logs?channel=traffic&subject_id=family&level=info HTTP/1.1
GET /logs?channel=traffic&device_id=phone&level=trace&details=destination HTTP/1.1
```

不指定频道时，已有的 `/logs` 格式保持不变。频道拒绝 TCP 控制器、Origin、查询令牌和未知过滤条件。过滤值属于隐私元数据，请避免记录请求 URI。

- **核心**首先发送 `runtime_state` 帧（就绪状态和配置代次）。记录包含 UTC 时间、组件、可选行号、消息、级别和 severity_number。使用 `component` 按模块前缀过滤。进程的日志过滤规则仍然有效。发布版保留部分进程调试和追踪记录（如重载来源和结果），可通过 `RUST_LOG=error,blazecore::process=trace` 启用。普通调试和追踪宏在发布版编译时移除。请单独收集标准错误输出以查看启动和退出情况。无法保证送达 `runtime.stopped` 和 `runtime.failed`。常规日志可能包含网络地址。
- **流量**支持精确匹配 `subject_id`、`device_id`、`peer_id`、`inbound_tag`、`server_id`、`protocol` 和 `trace_id`。未知身份为 null。仅 `details=destination` 会在路由和失败事件中添加已知的 IP、端口、host、sniff_host 和进程，包括警告。可通过 detected_protocol 和主机名推测服务，无法推断远端可执行文件。路由元数据最多包含八个链路标签，每个上限为 255 字节。标识符和标签中请勿包含秘密。不会附带数据包内容或规则文本。
- 按详细程度排列的级别为 `critical`、`error`、`warning`、`info`（默认）、`debug`、`trace`。前两个仅适用于核心。严重性编号遵循 OpenTelemetry（21、17、13、9、5、1）。不会启动导出器。

每个流量帧包含 time、identity、generation、trace_id、span_id、parent_span_id、从追踪开始计算的 elapsed_ms 和 data 对象。删除 Connections 中 UUID 的连字符即可关联连接。示例如下。

```json
{"channel":"traffic","time":"2026-01-01T00:00:00Z","elapsed_ms":4,"generation":2,"level":"info","severity_number":9,"trace_id":"415e79c12bf744d88f90120cd7abcdee","span_id":"8f90120cd7abcdee","parent_span_id":null,"identity":{"subject_id":"family","device_id":"phone","peer_id":null,"inbound_tag":"entry","protocol":"vless","server_id":null},"data":{"event":"flow_closed","uplink_bytes":5,"downlink_bytes":3,"cancelled":false,"close_reason":"closed"}}
```

- `dial_failed` 以警告级别报告 TCP 或 UDP 建立失败的阶段 phase、错误类型 error_kind 和已知链路。识别出协议时，即使路由被拒绝，`detected_protocol` 也会显示检测到的协议。即使进程日志过滤了警告，允许此类消息的核心订阅仍会收到对应的 `blazecore::routing` 警告。通过 trace_id 和 span_id 关联。注册后，TCP 最终确认或初始写入失败仍会产生 `dial_failed`，随后是带有 `setup_failed` 的 `flow_closed`。成功注册时，`route_selected` 提供网络、识别的协议、DNS 模式和链路。`flow_closed` 提供中继总字节数、取消标志和关闭原因 close_reason（例如 `access_revoked`，或隧道绑定移除或替换时的 `peer_retired`）。
- 启用连接注释且存在记录时，调试级别提供 `setup_timings`，以微秒表示从建立过程开始经过的时间。追踪级别采样 `transfer` 操作和 `peer_transfer` 内部 IP 流量，方向与统计一致。每个活动跨度采样前四次非空操作、此后的二次幂和每第 1024 次操作。WireGuard 和 AmneziaWG 内层路由携带已认证的对等端身份。通过 peer_id 和 server_id 匹配。对等端计量器使用独立追踪，配置代次为 null。
- 请先订阅再建立连接。没有历史回放。每个订阅可缓冲 512 条匹配的流量事件或 1024 条匹配的核心记录。路由警告另有 512 条缓冲。`lagged` 帧中的 `skipped` 表示丢弃的匹配事件数。兼容字段 `skipped_before_filter` 数值相同。计量使用 `/v1/traffic`。请勿累加采样值或将内层中继与隧道总量相加。

## 配置和就绪状态

`GET /v1/runtime` 返回进程代 `epoch`，以及包含已发布配置代 `generation` 和就绪状态 `ready` 的一致快照。运行时在启动、激活配置或停止期间会返回 HTTP 503。首次发布配置前，配置代为 `null`。就绪表示运行时的服务图已经激活。路由健康状态需单独观测。

`POST /v1/runtime/reload` 接受 JSON 格式的 `epoch` 和 `generation`。请由调用方先写入候选文件。
进程使用与文件触发的重新加载相同的验证、激活和回滚流程，重新读取已配置的文件。
使用 `--no-reload` 时仍可调用该接口。启用文件监视时，文件变更可能在请求到达之前已生效。
配置代检查可识别这种并发情况。

成功时返回已应用的 `epoch` 和 `generation`。过时请求返回 HTTP 409。
无效候选配置或已回滚的配置返回 HTTP 422。若请求超时或响应中断，请调用 `GET /v1/runtime` 确认当前配置代。
修改管理监听器需要重启。

### 编辑运行中的配置

`PATCH /v1/runtime/config` 接受从 `GET /v1/runtime` 取得的当前 `epoch` 和
`generation`，以及有序的 `changes` 数组。通过私有管理套接字发送请求，
使用与重载相同的 Bearer 身份验证。每项变更使用带 `value` 的 `set`，
或使用 `remove`。路径遵循 JSON Pointer 的转义规则，用 `~0` 表示 `~`，
用 `~1` 表示 `/`。设置操作可插入或替换对象字段、替换现有数组项，
或使用 `-` 追加数组项。移除操作删除现有字段或数组项。
单次请求最多包含 256 项变更，大小上限为 64 KiB。

可编辑的路径包括路由、DNS、组、链、探测、规则集、命名入站和出站、嵌套协议目标的
`override_rules`、WireGuard 协议字段，以及 Direct Anti-DPI 绑定和命名 Anti-DPI 配置。
例如，可将 WebSocket 目标的 `/inbounds/entry/protocol/targets/0/override_rules` 设为已有策略的名称。
如果改用另一个显式策略，监听器保持不变；添加或删除覆盖项会在继承与显式选择器之间切换绑定，
独立进程会重新激活监听器，而嵌入式宿主需要重启。管理监听器、原生 WireGuard 设置和 TUN 参数的变更也需要重启。

此请求将现有规则切换到另一个已定义的配置：

```json
{
  "epoch": "epoch-from-runtime",
  "generation": 4,
  "changes": [
    {
      "op": "set",
      "path": "/routing/egress/rules/0/anti_dpi",
      "value": "alternate"
    }
  ]
}
```

所有变更作为一个候选配置，经过常规验证和激活。成功响应包含同一 `epoch`
和新的 `generation`。过时请求返回 HTTP 409，无效变更或被拒绝的激活返回
HTTP 422。响应不包含配置值。若响应超时，请先调用 `GET /v1/runtime`
确认当前配置代，再提交变更。

通过同一个私有管理端点执行以下操作。

| 请求 | 请求体（除进程代和配置代外） | 结果 |
| --- | --- | --- |
| `GET /v1/runtime/config` | 无请求体 | 返回配置分区名称、未保存状态，以及能否回滚 |
| `PUT /v1/runtime/config` | 包含第 1 版 JSON 文档的 `config` | 替换生效的文档，保留未指定的管理设置 |
| `POST /v1/runtime/config/validate` 或 `/preview` | `config` 或 `changes` | 编译候选配置并报告发生变更的分区，不执行激活 |
| `POST /v1/runtime/config/rollback` | 无额外字段 | 应用上一次成功的配置 |
| `POST /v1/runtime/config/revert` | 无额外字段 | 恢复最近一次接受的文件配置 |
| `POST /v1/runtime/config/save` | 无额外字段 | 将生效的配置写入原文件 |

保存要求源文件是单个可写的普通文件，且与上一次接受的源文件匹配。
无法在原始预设文档中准确表示的变更会被拒绝。保存前变更只存在于内存中；显式重载文件或重启进程会丢弃未保存的变更。

### 自动检查组的健康状态

对于启用自动检查的组，`GET /proxies/{group}` 返回 `strategy`、`fallback`、
`testUrl` 和生效的 `expectedStatus`。`members` 按配置顺序列出每个成员的
`name` 和 `health`。`least-load` 还通过 `activeLoad` 返回活跃连接和正在建立的连接总数。
`now` 和 `udpNow` 分别表示 TCP 和 UDP 的选择结果。
如果没有可选的 TCP 成员，仍可查询该组，此时 `now: null`、
`health: "unavailable"`、`alive: false`，`history` 为空数组。

自动检查默认接受 HTTP 200–299。可将 `expected_status` 设置为
`"200-204,301"` 等状态码列表，或用 `"*"` 接受任意响应。
对同一成员和 URL 执行手动延迟检查时，如果未指定状态码范围，
每个组都按自己的状态码规则判断结果。指定范围的手动检查只更新延迟记录。
本地资源错误和已取消的检查不会改变自动检查的健康状态。

### 切换已配置的出口

运行中的 TUN 使用手动选择器时，通过 `PUT /proxies/{group}` 发送 `{"name":"west"}`，
可切换到该组的已有成员。嵌入式会话使用当前会话句柄调用 `blazecore_select_outbound` 或 Android
的 `selectOutbound`。选择操作不会替换 TUN 工作线程，也不会改变当前配置代。
如果配置了选择器缓存，显式选择可独立于配置保存而持久化。

启用管理监听器的进程和嵌入式会话会取消经过原成员的已跟踪 TCP 和 UDP 流，包括嵌套选择器。
选择失败或未改变结果时，现有流保持打开。只有 Clash 监听器的会话会保留已建立的流。
配置编辑成功后，管理进程也会取消较早经过已替换或删除的命名出站、组及链的已跟踪流。
路由变更会用原始目的地址与记录的嗅探输入对已跟踪流进行二次评估。被阻止或改分配至其他出口的流将关闭。
嵌套协议目标使用各自的入站和规则作用域；无法确定处理结果的流保留当前连接。
评估限时两秒。请先检查 `selective_flow_close`，不要假定所有流均受此机制覆盖。

当支持 `preserves_tun` 时，兼容的策略变更会发布新路由表，不替换流式 TUN，也不会重新绑定未变更的监听器。
更改接口或使用不兼容的协议栈会返回 HTTP 422，并附带 `restart_required` 和字段路径。
未变更的独立 WireGuard 客户端会保留工作线程；有变更的客户端在提交前完成准备。
进程会保留未变更的 WireGuard 绑定。若更改已绑定的设备，对应工作线程及会话会被替换；绑定失败则恢复之前的配置。
嵌入式宿主不接受绑定变更。此更新不支持数据包路由器。

嵌入式宿主通过会话句柄和 JSON 请求调用 `blazecore_runtime_config`。先发送 `{"op":"status"}`，
再用返回的 `generation` 提交 `patch` 和 `changes`，或提交 `replace` 和 `config`。
`validate`、`preview`、`rollback` 和 `revert` 使用同一会话。用 `blazecore_free_runtime_json` 释放返回的字符串。
持久化由宿主负责。Android 将此操作公开为 `runtimeConfig`。
