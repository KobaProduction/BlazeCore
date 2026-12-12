---
title: "配置模型"
description: "第 1 版 JSON 文档及其命名配置节。"
---

BlazeCore 读取带有 `"version": 1` 的 UTF-8 JSON 对象。命令行、配置重载和原生嵌入使用同一种文档格式。

| 配置节 | 内容 |
| --- | --- |
| `inbounds` | 命名的 TCP、UDP、Unix 套接字监听器和 TUN 接入。每项入站均指定命名 `routing` 策略。套接字监听器指定协议及 `listen` 或 `path`。TUN 接入使用 `tun`。 |
| `outbounds` | 命名的远端连接，使用 `server` 和 `protocol`。`direct` 协议无需指定服务器。 |
| `routing` | 命名的路由策略，包含有序的 `rules` 和显式的 `default` 动作。路由动作可引用出站、代理链或组。 |
| `chains`、`groups`、`probes` | 有序代理链、可选路由组及共享的 URL 探测。 |
| `dns`、`rule_sets` | 默认 DNS、引导 DNS、命名 DNS 组，以及命名规则与规则来源。 |
| `certificates`、`settings`、`management` | 命名证书、全局设置和管理监听器。 |
| `presets` | 类型化参数和可复用的 JSON 表达式。 |

## 示例

```json
{
  "version": 1,
  "inbounds": {
    "local": {
      "listen": "127.0.0.1:1080",
      "protocol": { "type": "socks" },
      "routing": "main"
    }
  },
  "outbounds": { "direct": { "protocol": { "type": "direct" } } },
  "routing": {
    "main": { "rules": [], "default": { "type": "route", "target": "direct" } }
  }
}
```

策略采用第一条匹配的规则。每条规则均含有 `match` 表达式和 `action`。`routing.*.rules` 中的字符串引用 `rule_sets` 中类型为 `rules` 的命名规则。由平台或对端中继提供接入的 WireGuard 入站可省略绑定地址，仍须指定路由策略。`reject` 动作拒绝请求，`route` 动作选择其 `target`。没有规则匹配时，使用 `default`。出站、代理链和组共用一个命名空间。

预设定义 `params` 和 JSON `body`。使用 `{"$use":"name","args":{}}` 调用预设，使用 `{"$param":"name"}` 替换类型化参数，使用 `$select` 选择分支。BlazeCore 展开预设，再验证和准备配置。

## 验证和重载

使用计划部署的二进制文件运行 `blazecore check --config config.json`。JSON 对象中的重复键会被拒绝。加载多个文档时，每个命名配置节在所有文件中应保持名称唯一。相对路径以定义该值的文件为基准，包括通过预设展开的值。重载失败时，当前配置继续生效。

含有凭据、API 令牌或私钥的生成文件应存放在仅所有者可访问的位置。完整示例和操作说明参见[命令行参考](/zh-cn/operations/cli/)和[示例目录](/zh-cn/start/examples/)。
