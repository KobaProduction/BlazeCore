---
title: "SOCKS5"
description: "blazecore socks5 配置。"
---

**完整示例：** [socks_basic.json](/zh-cn/examples/socks_basic/)。在部署之前调整地址和机密。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

也可以用非空的 `users: [{"username":"alex","password":"replace-me"}]` 或 `managed_users: true` 替代单组用户名和密码。三种方式互斥。禁止重复用户名。全部省略才允许匿名访问。详见[用户管理和流量统计](/zh-cn/operations/management-api/#proxy-users-for-waylane-node)。

```json
{
  "protocol": {
    "type": "socks",
    "username": "string?",
    "password": "string?",
    "udp_enabled": true
  }
}
```


<a id="client"></a>
## 客户端

```json
{
  "protocol": {
    "type": "socks",
    "username": "string?",
    "password": "string?",
    "udp_mode": "disabled"
  }
}
```

标准 SOCKS5 UDP ASSOCIATE 使用 `udp_mode: associate`，选定的出站路径必须能向服务器返回的中继发送数据报。路由选择会检查此前的完整链路，并在自动和轮询组中排除无法传递数据报的路径。手动选中的不兼容路径无法转发 UDP。上游支持 SOCKS5 UoT v2 TCP 封装时使用 `udp_mode: uot_v2`。两种模式都可以在 `peer_client_chain` 的最后一跳传输加密的 WireGuard 数据报。在 BlazeCore 上游启用 `udp_enabled`.
