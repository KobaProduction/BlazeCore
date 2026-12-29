---
title: "Named Groups"
description: blazecore named groups configuration.
---

### Client Group

**Complete example:** [chain_groups.json](/examples/chain_groups/) demonstrates
whole-path alternatives and manual selection. Adapt its addresses and credentials
before deployment.

`client_chain` and `client_chains` accept the same sequence and alternative-path
syntax as routing. A bare `[a, b]` defines one sequential path; a list of explicit
chain wrappers defines separate alternatives selected by the group's policy.
Group references inside a path contribute their entire selected path, so
alternatives may have different hop counts. Stages accept group references,
inline clients, and `{pool: [...]}`. Unknown group chain-wrapper fields are rejected.
Legacy group `client_proxy` / `client_proxies` lists retain their alternative-member
behavior with a deprecation warning; see [migration examples](/routing/rules/#legacy-proxy-fields).

The following fragments reference groups defined elsewhere:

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

An unnamed one-hop wrapper retains its referenced group or inline client's identity.
Selector members that are inline clients, pool wrappers, or multi-hop paths require
explicit names. Other policies generate
definition-site labels for unnamed paths; use explicit names for stable controller
identities. Labels do not introduce another routing-reference namespace.
The controller exposes named paths as `Relay` nodes, with whole-path delay probes
and final-hop UDP capability.

Plain round-robin selects immediate alternatives before their descendants, with independent
TCP and UDP counters per occurrence, including nonterminal choices.
Duplicate entries provide extra tickets in plain round-robin.
Selectors and [health-checked groups](/routing/clash-controller/) require distinct members. A nested group with ten
members has the same outer weight as one inline client, not ten times its weight.
Each new flow snapshots manual choices once and pins the complete selected path.
Selecting a TCP-only path for UDP fails rather than choosing another selector member.
Existing streams, UDP associations and carrier redials retain their pinned paths.

The same composition works in routing, DNS, WireGuard peer chains, ShadowTLS
handshake chains and REALITY destination chains. Direct, WireGuard and XHTTP H3
clients are valid only at physical hop zero. UDP/H3 DNS still requires a direct-only
route. Resolution rejects cycles, more than 16,384 expanded nodes, more than 64
nested choices, or paths longer than 64 hops. Fixed one-hop round-robin aliases
do not add choice depth. Health state is bounded by declared groups and members,
not the number of route combinations.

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

### Rule Group

A `rule_sets` entry with `type: rules` contains ordered policies. Reference it by name in a routing policy's `rules` array. Use `type: sources` for action-free matching expressions or local and remote rule sources, and reference it through a `{"rule_source_group": "name"}` predicate inside `match`.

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

### Rule source group

Source groups are referenced inside a policy's `conditions` or `masks`, so the policy supplies
the action. They may reference other source groups, but not policy groups.
See [local rule sources](/routing/rules/#local-rule-sources) and
[remote rule sources](/routing/remote-sources/) for formats, refresh, and caching.
