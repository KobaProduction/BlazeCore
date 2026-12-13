---
title: "Configuration model"
description: "The version 1 JSON document and named configuration sections."
---

BlazeCore reads a UTF-8 JSON object with `"version": 1`. The same document
format applies to the CLI, configuration reloads, and native embedding.

| Section | Contents |
| --- | --- |
| `inbounds` | Named TCP, UDP and Unix socket listeners and TUN attachments. Each inbound names a `routing` policy. Socket listeners specify a protocol and use `listen` or `path`. TUN attachments use `tun`. |
| `outbounds` | Named remote endpoints using `server` and `protocol`. A `direct` protocol requires no server. |
| `routing` | Named policies with ordered `rules` and an explicit `default` action. A route action points at a named outbound, chain, or group. |
| `chains`, `groups`, `probes` | Ordered chains, groups that select alternative routes, and shared URL probes. |
| `dns`, `rule_sets` | DNS defaults, bootstrap DNS and named DNS groups, plus named policies and rule sources. |
| `certificates`, `settings`, `management` | Named certificate material, global settings, and management controllers. |
| `presets` | Typed parameters and reusable JSON expressions. |

A WireGuard inbound whose attachment comes from the platform or a peer relay
can omit the bind address. It still names a routing policy.

## Example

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

A policy uses the first matching rule. Each rule has a `match` expression
and an `action`. A string in `routing.*.rules` includes a named `rule_sets`
entry of type `rules`. An action of type `reject` blocks the request. An action
of type `route` selects its `target`. If no rule matches, the policy uses
`default`. The names of outbounds, chains, and groups share one namespace.

A preset declares `params` and a JSON `body`. Use `{"$use":"name","args":{}}`
to instantiate it, `{"$param":"name"}` to substitute a typed value, and
`$select` to choose among branches. Presets expand before the resulting
configuration is validated and prepared.

## Validation and reload

Run `blazecore check --config config.json` with the binary you intend to deploy.
JSON parsing rejects duplicate object keys. When you load multiple documents,
give each named entry a unique name across the files. Relative paths resolve
against their defining file, including for values expanded from presets.
A rejected reload leaves the current configuration active.

Keep generated files containing credentials, API tokens, or private keys in
a location accessible only to their owner. See the [CLI reference](/operations/cli/)
and [example catalog](/start/examples/) for operational details and full files.
