---
title: "命名组"
description: "blazecore 命名组配置。"
---

<a id="client-group"></a>
### 客户端组

**完整示例：** [chain_groups.json](/zh-cn/examples/chain_groups/) 演示完整路径备选项和手动选择。部署前请调整其中的地址和凭据。

`client_chain` 和 `client_chains` 接受与路由相同的顺序路径和备选路径语法。普通的 `[a, b]` 定义一条顺序路径；显式链包装的列表定义由组策略选择的独立备选路径。路径中的组引用会贡献其完整选定路径，因此备选路径可以有不同的跳数。每个阶段可使用组引用、内联客户端或 `{pool: [...]}`。组的链包装不接受未知字段。旧版组字段 `client_proxy` / `client_proxies` 的列表仍表示备选成员，但会产生弃用警告；请参阅[迁移示例](/zh-cn/routing/rules/#legacy-proxy-fields)。

以下片段引用了在其他位置定义的组：

```json
{
  "version": 1,
  "groups": {
    "a1-selected-nl": {
      "client_chains": [
        {
          "chain": [
            "a1-selected",
            "nl-hop"
          ]
        }
      ]
    },
    "geo-reddit-selected": {
      "type": "selector",
      "default": "a1-selected-nl",
      "client_chains": [
        {
          "chain": [
            "a1-selected"
          ]
        },
        {
          "chain": [
            "a1-selected-nl"
          ]
        },
        {
          "name": "via-us",
          "chain": [
            "a1-selected",
            "us-hop"
          ]
        },
        {
          "chain": [
            "direct"
          ]
        }
      ]
    }
  }
}
```

未命名的单跳包装保留其引用组或内联客户端的身份。选择器成员若为内联客户端、池包装或多跳路径，必须显式命名。其他策略会按定义位置为未命名路径生成标签；需要稳定的控制器身份时应显式命名。标签不会引入新的路由引用命名空间。控制器将命名路径公开为 `Relay` 节点，支持完整路径延迟探测，并按末跳判断 UDP 能力。

普通轮询先选择直接备选项，再选择其后代。每处引用都有独立的 TCP 和 UDP 计数器，包括非末尾的选择节点。普通轮询的重复条目增加被选中的次数。选择器和[启用健康检查的组](/zh-cn/routing/clash-controller/)的成员必须互不相同。包含十个成员的嵌套组在外层的权重与一个内联客户端相同，而不是其十倍。每个新流只获取一次手动选择快照，并固定完整的选定路径。如果为 UDP 选中了仅支持 TCP 的路径，流会失败，而不会改选其他选择器成员。现有流、UDP 关联和承载层重拨保留各自固定的路径。

相同的组合可用于路由、DNS、WireGuard 对等端链、ShadowTLS 握手链和 REALITY 目标链。Direct、WireGuard 和 XHTTP H3 客户端只能位于物理第零跳。UDP/H3 DNS 仍要求仅含直连的路由。解析会拒绝循环、超过 16,384 个展开节点、超过 64 层嵌套选择或超过 64 跳的路径。固定的单跳轮询别名不增加选择深度。健康状态的规模由声明的组和成员数量决定，而不是由路由组合数量决定。

Reference in rules

```json
{
  "version": 1,
  "inbounds": {
    "http": {
      "listen": "0.0.0.0:8080",
      "protocol": {
        "type": "http"
      },
      "routing": "http"
    }
  },
  "routing": {
    "http": {
      "rules": [
        {
          "match": "0.0.0.0/0",
          "action": {
            "type": "route",
            "target": "my-upstream"
          }
        }
      ],
      "default": {
        "type": "reject"
      }
    }
  },
  "groups": {
    "my-upstream": {
      "client_chains": [
        {
          "chain": [
            {
              "address": "proxy1.example.com:1080",
              "protocol": {
                "type": "socks"
              }
            }
          ]
        },
        {
          "chain": [
            {
              "address": "proxy2.example.com:1080",
              "protocol": {
                "type": "socks"
              }
            }
          ]
        }
      ]
    }
  }
}
```

<a id="rule-group"></a>
### 规则组

`rule_sets` 中 `type: rules` 的定义包含有序策略，可按名称放入路由策略的 `rules`。
`type: sources` 的定义包含匹配表达式及本地或远程来源，通过 `match` 中的 `{"rule_source_group": "name"}` 引用。

```json
{
  "version": 1,
  "inbounds": {
    "http": {
      "listen": "0.0.0.0:8080",
      "protocol": {
        "type": "http"
      },
      "routing": "http"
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
    "http": {
      "rules": [
        "standard-rules"
      ],
      "default": {
        "type": "reject"
      }
    }
  },
  "rule_sets": {
    "standard-rules": {
      "type": "rules",
      "rules": [
        {
          "match": [
            "192.168.0.0/16"
          ],
          "action": {
            "type": "route",
            "target": "direct"
          }
        },
        {
          "match": "0.0.0.0/0",
          "action": {
            "type": "route",
            "target": "my-upstream"
          }
        }
      ]
    }
  }
}
```

<a id="rule-source-group"></a>
### 规则源组

源组在策略的 `conditions` 或 `masks` 内部引用，因此策略提供操作。它们可能引用其他源组，但不引用策略组。有关格式、刷新和缓存的信息，请参阅[本地规则源](/zh-cn/routing/rules/#local-rule-sources) 和[远程规则源](/zh-cn/routing/remote-sources/)。
