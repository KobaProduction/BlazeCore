---
title: "混合（HTTP + SOCKS5）"
description: "blazecore混合（http + socks5）配置。"
---

**完整示例：** [mixed.json](/zh-cn/examples/mixed/)。在部署之前调整地址和机密。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

也可以用非空的 `users: [{"username":"alex","password":"replace-me"}]` 或 `managed_users: true` 替代单组用户名和密码。三种方式互斥。禁止重复用户名。全部省略才允许匿名访问。详见[用户管理和流量统计](/zh-cn/operations/management-api/#proxy-users-for-waylane-node)。

```json
{
  "protocol": {
    "type": "mixed",
    "username": "string?",
    "password": "string?",
    "udp_enabled": true
  }
}
```

自动检测HTTP（包括H2 CONNECT）或SOCKS5。
