---
title: "DNS配置"
description: "选择解析器、可重用组、引导程序和代理路由。"
---

服务器、WireGuard 监听器或 TUN 条目可以选择内联解析器或命名的 `dns.groups`。省略 `dns` 或将其设为 null 时，若设置了 `dns.default` 则继承它，否则使用本机系统解析器；请参阅[本机 DNS 新鲜度](/zh-cn/dns/native/) 了解其缓存行为。仅当需要合成地址映射时才使用[Fake DNS](/zh-cn/dns/fake/)。

显式的 `dns` 对象（包括 `dns: {}`）会替换默认值；优先级和适用范围参见[全局设置](/zh-cn/config/global-settings/#default-dns)。

**完整示例：** [dns_tuning.json](/zh-cn/examples/dns_tuning/)。其代理地址和凭据需要特定于部署的值。

```json
{
  "version": 1,
  "inbounds": {
    "socks": {
      "listen": "127.0.0.1:1080",
      "protocol": {
        "type": "socks"
      },
      "dns": {
        "servers": "secure-dns"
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
  "dns": {
    "groups": {
      "secure-dns": {
        "servers": [
          {
            "url": "tls://1.1.1.1",
            "server_name": "cloudflare-dns.com",
            "timeout_secs": 5
          }
        ]
      }
    }
  }
}
```

`dns.servers` 和组的 `servers` 各自接受一个服务器或一个列表。纯字符串可以是命名组引用，也可以是解析器 URL。解析器 URL 支持 `system`、`udp://`、`tcp://`、`tls://`（DNS-over-TLS）、`https://`（DNS-over-HTTPS）和 `h3://` （DNS-over-HTTP/3）。默认端口分别为 53、53、853、443 和 443。 URL 对象接受以下选项：

| 字段 | 默认 | 含义 |
| --- | --- | --- |
| `url` | 必填 | 解析器端点或 `system` |
| `server_name` | 网址主机名 | TLS/HTTPS/H3 的 TLS 名称覆盖 |
| `bootstrap_url` | 系统解析器 | IP-文字 DNS URL、`system` 或用于解析端点/代理主机名的命名 DNS 组 |
| `client_chain` / `client_chains` | 直接 | 用于到达此 DNS 上游的代理链 |
| `ip_strategy` | `ipv4_and_ipv6` | 地址族查询顺序 |
| `timeout_secs` | 5 | 整个查找超时； `0` 禁用它 |
| `connect_timeout_secs` | 5 | 连接设置超时 |
| `attempts` | 1 | 查询重试次数 |
| `native_cache_secs` | 0 | 仅限系统应用程序记忆窗口；参见[原生DNS](/zh-cn/dns/native/) |

`ip_strategy` 还接受 `ipv4_only`、`ipv6_only`、`ipv4_then_ipv6` 和 `ipv6_then_ipv4`。选项对象拒绝未知字段。非系统上游无法设置 `native_cache_secs`，甚至为零。 `bootstrap_url` 本身不得包含主机名；命名组可用于多步引导，但循环被拒绝。

要求套接字保护的 Android 和 iOS 会话使用 IP 字面量作为监听地址，并禁用系统主机名查询。
需要解析主机名时，请配置使用 IP 字面量作为上游地址的解析器。如果 DNS 上游或其代理使用
主机名，请将 `bootstrap_url` 设为使用 IP 字面量的 DNS URL，或设为无需系统查询即可解析该
主机名的命名 DNS 组。静态 `hosts` 条目仍会返回配置的地址。

TCP 和 TLS 丢弃已失效查询的响应后，会继续处理缓冲区中的其他响应。这不会增加重试次数或延长配置的超时时间。

TCP、TLS和HTTPS上游可以使用代理链。 UDP 和 H3 上游仅是直接的，但直接链可以设置接口绑定； `system` 不支持客户端链。 WireGuard 路由的 DNS 需要字面上的上游 IP，而不需要 `bootstrap_url`。请参阅[远程规则源](/zh-cn/routing/remote-sources/) 了解更严格的启动引导规则。

`client_chain` 和 `client_chains` 是完全等价的别名，使用[路由链语法](/zh-cn/routing/rules/#client-chains)：`[a, b]` 表示顺序跃点，而 `[{chain: [a]}, {chain: [b]}]` 表示备选路径。命名客户端组保留其完整路径选项和选择策略。

**迁移：** DNS 以前将普通列表解释为备选路径，现在将其解释为顺序跃点，不提供兼容模式或警告。要保留备选路由，请使用显式链包装或命名组。

<a id="dns-by-route"></a>
## 按路由选择 DNS

[dns_split.json](/zh-cn/examples/dns_split/) 分开配置直连、代理和引导解析。
[dns_split_protected.json](/zh-cn/examples/dns_split_protected/) 还通过代理查询选路所需的 IP。
连接前请替换服务器主机名、TLS 名称和 VMess 用户 ID。

以下可选字段的值是 `dns.groups` 中的组名。省略 `direct`、`proxy` 或 `routing`
时，使用该入站当前的解析器。

| 字段 | 解析对象 | 组限制 |
| --- | --- | --- |
| `dns.direct` | 直连目标 | 只允许直连 |
| `dns.proxy` | 客户端需要解析的代理目标 | 每台服务器都必须通过代理链访问，不能包含直连备选路径 |
| `dns.routing` | IP 规则或路由尚未确定的截获查询 | 与 `dns.proxy` 相同 |
| `dns.proxy_bootstrap` | 代理服务器本身 | 仅限 IP 字面量直连上游，不能使用 `system` 或 `bootstrap_url` |

DNS 服务器的主机名由该服务器的 `bootstrap_url` 解析。解析其代理链中的代理主机名时，
`dns.proxy_bootstrap` 优先于此 URL。未配置专用引导时，平台可使用受管解析器或在允许时使用系统解析。
`dns.bootstrap` 仅用于 WireGuard 对端。

只有选中某个上游处理查询时，BlazeCore 才会解析它的主机名。引导查询遇到网络错误时，
该上游本次不可用，组内其他符合条件的服务器仍可应答。此类错误不会阻止启动或重载。
即使是备用服务器，配置无效时也会被拒绝。

如果 `dns.direct`、`dns.proxy` 和 `dns.routing` 均已配置，且所有可用路径及其引导
都不依赖 `system`，则 TUN 在启动和重载时无需探测系统 DNS 服务器。

路由策略的 `domain_strategy` 决定何时允许查询 IP。`AsIs`（默认）仅使用已有信息。
`IPIfNonMatch` 在显式规则全部未命中后才允许第二轮查询，匹配所有目标的规则会阻止第二轮。
`IPOnDemand` 遇到需要 IP 的规则即可查询，即使后续规则拒绝该域名。
所有轮次结束后才应用 `default`。将无条件拒绝域名的规则放在最前面，以避免泄露名称。

若 IP 规则需要解析，显式配置的 `dns.routing` 组必须返回至少一个地址。
解析出错或结果为空时，即使存在默认路由，也会终止本次连接的选路。
若未配置 `dns.routing`，解析器不可用时 IP 仍为未知，路由器可以继续检查其他规则。
遇到 `Interrupted`、`InvalidData` 或 `PermissionDenied` 错误时始终终止选路。

出站的 `target_strategy` 控制发送给代理的目标。`AsIs`（默认）保留域名。
`UseIP` 仅在解析失败时保留域名。`ForceIP` 在解析失败时终止请求。
两个前缀均支持 `IP`、`IPv4`、`IPv6`、`IPv4v6` 和 `IPv6v4`。
指定两个地址族时，只有第一个地址族未能解析出可用地址才查询第二个。
对于原始 IP 已知的 UDP 流，`UseIP` 和 `ForceIP` 优先使用该地址族。
选路时匹配的 IP 不会固定连接目标。连接代理服务器时可以独立尝试其他地址。

截获 TCP 和 UDP 端口 53 查询时，如果已能确定拒绝，直接返回 REFUSED，不查询上游。
此时尚不知道后续连接的目标端口和协议。本地应答后，A 和 AAAA 可以继续查询上游。
若所有候选服务器的 `ip_strategy` 都禁用了所查询的地址族，内核会直接返回
NOERROR/NODATA，不向上游发送查询。
其他记录类型默认返回空的 NOERROR。显式指定 `fake_ip.https_records: forward`
会通过选定的 DNS 角色转发 HTTPS/SVCB 查询。拒绝规则仍然优先。

<a id="server-order"></a>
### 服务器顺序

服务器的 `domains` 是字符串数组。`full:` 精确匹配名称，`domain:` 匹配域名及其子域名，
`keyword:` 或纯文本匹配子串，`regexp:` 使用正则表达式。
按配置顺序优先选择匹配的服务器，然后追加未设置 `skip_fallback` 的其他服务器。
列表在包含 `final_query` 的服务器处结束。列表为空时使用第一台已配置的服务器。

所有开关默认关闭。`dns.disable_fallback` 禁止追加备用服务器，
`dns.disable_fallback_if_match` 仅在命中时禁止追加。
顺序查询即使收到 NXDOMAIN 也可能尝试下一台服务器。
`dns.enable_parallel_query` 同时向全部候选服务器发起请求，包括备用服务器，
此时每个组展开后最多允许 128 台服务器。混合组中的直连服务器可能在代理成功应答前就已收到域名。
敏感查询请使用仅含代理路径的组。

<a id="static-hosts"></a>
## 静态 Hosts

在命名的 DNS 组或内联 `dns` 对象中添加 `hosts`，也可用于
`dns.default`。映射仅属于所选解析器，不是进程全局设置，
也不局限于某个出站代理。

**完整示例：** [dns_static_hosts.json](/zh-cn/examples/dns_static_hosts/)。

```json
{
  "version": 1,
  "inbounds": {
    "socks": {
      "listen": "0.0.0.0:1080",
      "protocol": {
        "type": "socks"
      },
      "dns": {
        "servers": "alibaba-dns"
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
  "dns": {
    "groups": {
      "alibaba-dns": {
        "hosts": {
          "ga-bp1v2ogcl3ajd13hmjzrn.aliyunga0018.com": [
            "47.238.137.75",
            "47.238.193.242"
          ]
        },
        "servers": "https://1.1.1.1/dns-query"
      }
    }
  }
}
```

每个值可以是单个 IP 或非空 IP 列表。主机名精确匹配，忽略大小写及末尾的一个点。
使用 ASCII 或 punycode 名称；不支持通配符或主机名别名。空列表、规范化后重复的名称、
未指定地址（`0.0.0.0`、`::`）以及与活动或保留的 Fake DNS 地址池、受保护 TUN
端点重叠的地址会被拒绝。重复 IP 会被删除，其余地址保持原顺序。
启用 `dns_hijack` 或 `auto_route` 时，即使未启用 Fake DNS，TUN 端点也受保护；
`check` 和 `--dry-run` 同样会拒绝这些冲突。

映射用于该解析器负责的上游代理端点、本地目标及路由查找，以及截获的 DNS 查询。
以主机名发送给远程代理的目标仍由远端解析。代理主机名、TLS SNI、XHTTP Host、
证书校验和凭据保持不变。

静态条目优先于系统 hosts、上游缓存和 Fake DNS。连接查找按配置顺序返回全部地址；
上游的 `ip_strategy` 不过滤显式 hosts 条目。各传输保留原有候选地址选择及重试行为，
多个 IP 不意味着所有协议都有相同的故障切换机制。IP 条件可匹配返回的任一地址。

命中条目的 A/AAAA 查询仅返回对应地址族；缺少该地址族时返回空的成功响应
（NOERROR/NODATA），不查询上游、不分配假 IP。响应 TTL 为 60 秒，不声明 DNSSEC
认证。其他查询请参阅[按路由选择 DNS](/zh-cn/dns/configuration/#dns-by-route)。

内联 hosts 可覆盖命名组：`dns: {servers: alibaba-dns, hosts: {...}}`。
组组合继承 hosts；本组条目优先，多个引用之间较早引用的条目优先。
覆盖 Fake DNS 组时仍须遵守现有组合规则，显式指定 `fake_ip` 策略，并创建独立上下文。
若要共享地址池，应将 `hosts` 放在被引用的组上，并直接引用该组，不添加内联覆盖。

内联 hosts 未指定 `servers` 时，未命中的名称使用带缓存的本机解析器。
显式 `dns` 对象仍会替换而非合并 `dns.default`。
如需为 DNS 上游指定静态地址，请在 `bootstrap_url` 中选择带有 hosts 的命名组。
解析其代理链中的代理主机名时，`dns.proxy_bootstrap` 优先。hosts 不绕过依赖循环或上游配置校验。

重新加载配置后，新请求使用新映射；已有连接及应用 DNS 缓存可能继续使用旧地址。
删除 `hosts` 并重新加载即可恢复正常解析，无需修改系统 hosts 文件或 Hickory 依赖。
