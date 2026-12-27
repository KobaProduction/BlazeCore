---
title: DNS configuration
description: Choose resolvers, reusable groups, bootstrap, and proxy routing.
---

A server, WireGuard listener, or TUN entry can select an inline resolver or a
named `dns.groups`. Omitted or null `dns` inherits `dns.default`
when set, otherwise it uses the native system resolver; see
[native DNS freshness](/dns/native/) for its cache behavior. Use
[Fake DNS](/dns/fake/) only when synthetic address mapping is needed.

An explicit `dns` object, including `dns: {}`, replaces the default; see
[global settings](/config/global-settings/#default-dns) for precedence and scope.

**Complete example:** [dns_tuning.json](/examples/dns_tuning/). Its proxy
addresses and credentials need deployment-specific values.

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

`dns.servers` and a group's `servers` each accept one server or a list. A plain string is either a
named group reference or a resolver URL. Resolver URLs support `system`,
`udp://`, `tcp://`, `tls://` (DNS-over-TLS), `https://` (DNS-over-HTTPS), and
`h3://` (DNS-over-HTTP/3). Default ports are 53, 53, 853, 443, and 443,
respectively. A URL object accepts these options:

| Field | Default | Meaning |
| --- | --- | --- |
| `url` | Required | Resolver endpoint or `system` |
| `server_name` | URL hostname | TLS name override for TLS/HTTPS/H3 |
| `bootstrap_url` | System resolver | IP-literal DNS URL, `system`, or named DNS group for resolving endpoint/proxy hostnames |
| `client_chain` / `client_chains` | Direct | Proxy chain(s) used to reach this DNS upstream |
| `ip_strategy` | `ipv4_and_ipv6` | Address-family query order |
| `timeout_secs` | 5 | Whole lookup timeout; `0` disables it |
| `connect_timeout_secs` | 5 | Connection setup timeout |
| `attempts` | 1 | Query retry attempts |
| `native_cache_secs` | 0 | System-only application memoization window; see [native DNS](/dns/native/) |

`ip_strategy` also accepts `ipv4_only`, `ipv6_only`, `ipv4_then_ipv6`, and
`ipv6_then_ipv4`. Option objects reject unknown fields. A non-system upstream
cannot set `native_cache_secs`, even to zero. `bootstrap_url` must not itself
contain a hostname; named groups may be used for multi-step bootstrap, but
cycles are rejected.

Android and iOS sessions with required socket protection use literal listener
addresses and disable native hostname lookup. For hostname resolution, configure
a resolver with a literal-IP upstream. If a DNS upstream or its proxy uses a
hostname, set `bootstrap_url` to a literal-IP DNS URL or a named DNS group that
can resolve the hostname without native lookup. Static `hosts` entries still
supply their configured addresses.

TCP and TLS keep processing buffered replies after discarding responses for
inactive queries. This does not add retries or extend configured deadlines.

TCP, TLS, and HTTPS upstreams can use proxy chains. UDP and H3 upstreams are
direct-only, except a direct chain can set an interface binding; `system` does
not support a client chain. WireGuard-routed DNS requires a literal upstream
IP and no `bootstrap_url`. See [remote rule sources](/routing/remote-sources/)
for their stricter startup-bootstrap rules.

`client_chain` and `client_chains` are exact aliases and use the
[routing chain syntax](/routing/rules/#client-chains): `[a, b]` means sequential
hops, while `[{chain: [a]}, {chain: [b]}]` means alternatives. Named client groups
retain their whole-path choices and selection policies.

**Migration:** DNS previously interpreted a bare list as alternatives. It now
uses sequential hops, without a compatibility mode or warning. Use explicit
chain wrappers or a named group to preserve alternative routes.

## DNS by route

Use [dns_split.json](/examples/dns_split/) for separate Direct, Proxy and
bootstrap lookups. [dns_split_protected.json](/examples/dns_split_protected/)
also protects lookups made before routing. Replace the server hostname, TLS
name and VMess user ID before connecting.

Each optional role below holds the **name** of a group in `dns.groups`.
Omitting `direct`, `proxy` or `routing` uses the inbound's effective resolver.

| Field | Lookup | Group restriction |
| --- | --- | --- |
| `dns.direct` | Direct destination | Direct paths only |
| `dns.proxy` | Proxied destination resolved by the client | Every server needs a proxy chain without direct alternatives |
| `dns.routing` | IP rule or intercepted question whose route is still unknown | Same restrictions as `dns.proxy` |
| `dns.proxy_bootstrap` | Address of the proxy itself | Direct, literal-IP upstreams only. No `system` or `bootstrap_url` |

For a DNS server's hostname, use its own `bootstrap_url`. For the proxy in
its chain, `dns.proxy_bootstrap` takes precedence over that URL. Without
a dedicated bootstrap, the platform may use its managed resolver or native
lookup where permitted. `dns.bootstrap` applies only to WireGuard peers.

BlazeCore resolves an upstream hostname only when it selects that server
for a query. A network failure during bootstrap affects just that candidate.
Other eligible servers in the group can still answer. This failure does
not prevent startup or reload. Invalid configurations still fail validation,
including invalid backup servers.

When `dns.direct`, `dns.proxy` and `dns.routing` are all set and no reachable
path or bootstrap depends on `system`, TUN startup and reload skip system
DNS server discovery.

The routing policy's `domain_strategy` controls when a hostname may trigger DNS.
`AsIs` (default) uses available facts. `IPIfNonMatch` permits lookup on a second
pass only if no explicit rule matched. A catch-all rule prevents this pass.
`IPOnDemand` allows lookup at the first rule that needs an IP, even before a
later reject. The policy's `default` follows all passes. Put unconditional
domain rejects first to avoid disclosing the name.

When an IP rule needs a lookup, an explicit `dns.routing` group must return
at least one address. Any lookup error or empty result stops routing for that
connection, even if a default route exists. Without `dns.routing`, an
unavailable resolver leaves the IP unknown and the router can continue with
other rules. `Interrupted`, `InvalidData` and `PermissionDenied` errors always
stop routing.

The outbound's `target_strategy` controls the destination sent to the proxy.
`AsIs` (default) keeps the name. `UseIP` keeps it only if lookup fails.
`ForceIP` fails the request on lookup failure. Both prefixes accept `IP`,
`IPv4`, `IPv6`, `IPv4v6` and `IPv6v4`. Two families mean retry DNS in the
second family if the first yields no usable address. For UDP with a known
original IP, `UseIP` and `ForceIP` prefer its family. An IP selected for
routing does not pin the target. Proxy connection attempts can try other
server addresses independently.

For intercepted TCP and UDP port 53 queries, an unambiguous reject returns
REFUSED before any upstream query. The future connection's port and protocol
are still unknown. After local answers, A and AAAA queries can proceed to
upstream DNS. If every candidate's `ip_strategy` excludes the requested
address family, BlazeCore returns NOERROR/NODATA without sending the query.
Other types receive an empty NOERROR response by default.
Explicit `fake_ip.https_records: forward` sends HTTPS/SVCB questions through
the selected DNS role. A reject still takes priority.

### Server order

Set `domains` on a server to an array of strings. Use `full:` for an exact name,
`domain:` for a name and descendants, `keyword:` or plain text for a substring,
and `regexp:` for a regular expression. Matching servers come first in
configuration order. Other servers follow unless marked `skip_fallback`.
`final_query` ends the list at that server. An empty selection uses the first
configured server.

All switches default to false. `dns.disable_fallback` skips the reserve list.
`dns.disable_fallback_if_match` skips it only when a server matches.
Sequential queries may try the next server even after NXDOMAIN.
`dns.enable_parallel_query` starts all candidates, including reserves, and
limits each expanded group to 128 servers. A direct server in a mixed group
can see the name even if a proxy answers first. Keep sensitive queries in a
proxy-only group.

## Static Hosts

Add `hosts` to a named DNS group or an inline `dns` object, including
`dns.default`. The map belongs to that resolver, not to the
process or a particular outbound proxy.

**Complete example:** [dns_static_hosts.json](/examples/dns_static_hosts/).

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

Each value accepts one IP or a nonempty IP list. Names are exact matches,
case-insensitive, with an optional trailing dot. Use ASCII names or punycode;
wildcards, aliases to other hostnames, empty lists, duplicate normalized names,
and unspecified addresses (`0.0.0.0`, `::`) are rejected. Duplicate IPs are removed
without changing their order. Addresses inside active or retained Fake DNS ranges
or protected TUN endpoints are also rejected.
TUN endpoints are protected when `dns_hijack` or `auto_route` is enabled, even
without Fake DNS; `check` and `--dry-run` reject these collisions too.

The map applies to upstream proxy endpoints, locally resolved destinations and
routing lookups, and intercepted DNS queries using this resolver. Destinations
sent as hostnames to a remote proxy are still resolved remotely. Configured proxy
hostnames, TLS SNI, XHTTP Host, certificate checks, and credentials are unchanged.

Static entries take precedence over system hosts, cached upstream results, and
Fake DNS. Connection lookups return all configured IPs in order; upstream
`ip_strategy` does not filter explicit hosts entries. Transports retain their
existing candidate-selection and retry behavior, so multiple IPs do not imply
uniform failover across all protocols. IP predicates can match any returned address.

For a mapped name, DNS A/AAAA queries return only the matching address family.
A missing family returns an empty successful response (NOERROR/NODATA), without
querying an upstream or allocating a fake IP. Replies use a 60-second TTL and
do not claim DNSSEC authentication. For other questions, see
[DNS by route](/dns/configuration/#dns-by-route).

Inline hosts can overlay a group (`dns: {servers: alibaba-dns, hosts: {...}}`).
Group composition inherits hosts: local entries override referenced groups, and
earlier references win among inherited entries. Adding an overlay to a Fake DNS
group follows the existing composition requirement for an explicit `fake_ip`
policy and creates a separate context. To share its pool, put `hosts` on the
referenced group and reference it without an inline overlay.

With no `servers`, an inline hosts map uses the cached native resolver for misses.
An explicit `dns` object still replaces, rather than merges with,
`dns.default`. To provide static addresses for the DNS server, select
a group with hosts in `bootstrap_url`. For proxies in its chain,
`dns.proxy_bootstrap` takes precedence. Hosts do not replace bootstrap cycle checks
or make an invalid upstream configuration valid.

Reloading installs the new map for new work. Existing connections and application
DNS caches may retain old addresses. Remove `hosts` and reload to restore normal
resolution; no system hosts file or Hickory dependency changes are required.
