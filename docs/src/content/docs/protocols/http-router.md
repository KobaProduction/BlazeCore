---
title: HTTP router
description: Share a TCP port by TLS server name, HTTP host and path.
---

[shared_port_internal.json](/examples/shared_port_internal/) opens one listener
on `127.0.0.1:8443`. The names `alpha.example.org` and `beta.example.org`
select independent [REALITY](/protocols/reality/) handshakes. For `site.test`,
the listener terminates TLS and routes `/one` and `/two` to separate
[XHTTP](/protocols/xhttp/) inbounds. A request to `/` redirects with 302.
Other unmatched requests get 404.

Supply `site.pem` and `site-key.pem` beside the JSON file for `site.test`.
Replace all example names, destinations, keys and user IDs before deployment.

## Choose the destination

Use `inbounds.entry.internal_inbounds` when only `entry` needs access to
the handlers. Give each child a globally unique inbound name, a `protocol`
and a `routing` policy. Optional `dns` and `sniff` apply to that child.
Each keeps its own management tag. Only the owning listener can reference
the child, and the child cannot forward to another inbound.

- For SNI passthrough, set the target to `{"inbound": "alpha"}`. The internal
  `tls` handler receives the original stream.
- For HTTP, use an action such as `{"type": "forward", "inbound": "one"}`.
  The internal `xhttp` handler receives the parsed HTTP/1.1 request or HTTP/2
  stream without serializing it again.

Neither path opens a second TCP connection. The child receives the client
address from the listener, including the source reported by a trusted
[PROXY protocol](/config/server/#proxy-protocol) peer. Omit
`send_proxy_protocol` on these targets. A child cannot set `listen`, `path`,
`transport`, `tcp_settings` or `quic_settings`. Set the XHTTP path inside
`protocol`.

Choose [shared_port.json](/examples/shared_port/) if other local processes
also need TCP access to the targets. It uses four additional loopback
listeners on ports 18441–18444.

## Where to terminate TLS

- Keep TLS intact for independent handshakes. On a TCP `tls` inbound, map
  an exact SNI under `passthrough_targets` to an `inbound` of type `tls`.
  The router reads the ClientHello with a five-second deadline and passes on
  the original bytes. The destination owns its certificate or REALITY key,
  user authentication and routing policy. The passthrough lookup ignores case.
  It preserves the original SNI bytes. At the destination, ordinary
  `tls_targets` and `reality_targets` lookups are case-sensitive, so send
  the exact configured spelling. Omit trailing dots and avoid duplicate
  names across TLS target maps.
- To inspect paths, set `protocol.type` to `http_router` inside a
  `tls_targets` entry or `default_tls_target` and supply a
  [certificate](/security/certificates/). ALPN supports `h2` and `http/1.1`.
  HTTP/2 over TLS requires negotiated `h2`. A protocol mismatch closes the connection.
  A client must complete TLS before it can receive an HTTP error or redirect.
  For an unknown SNI, a default certificate still needs to cover the name
  the client verifies. Omit the default target to reject unmatched handshakes.
- If a trusted CDN terminates TLS and connects over plaintext HTTP, use
  `http_router` directly on a private TCP listener. Restrict access to the CDN
  and ensure it streams both directions. The original TLS SNI is unavailable.

## Select a request

Every request, including each HTTP/2 stream, uses the first matching entry
in `routes` (up to 256). Supply at least one selector. All supplied selectors
must match.

| Selector | Match |
| --- | --- |
| `host` | Exact hostname without port, case-insensitive. Uses HTTP/1 Host or HTTP/2 authority. |
| `path` | Exact case-sensitive path, including any final slash. |
| `path_prefix` | Segment prefix. `/one` matches `/one`, `/one/` and `/one/id/3` but excludes `/onetwo`. |

Use either `path` or `path_prefix`. Matching excludes the query and decodes
the path once as UTF-8. Invalid escapes, encoded slashes, repeated slashes,
dot segments, backslashes, controls and decoded percent, question or hash
characters are rejected. The forwarded URI keeps the original path and query.
For XHTTP, route both legs of a session to the same inbound. Use a segment
prefix to include the session ID and packet number.

The required `action.type` chooses a result.

- `forward` requires `inbound`, the name of an internal `xhttp` handler or a
  plaintext loopback `xhttp` or `http_router` listener. Bodies stream in both
  directions. The router removes hop-by-hop headers, trailers and client
  address hints such as `Forwarded` and `X-Forwarded-For`.
- `error` requires a `status` from 400 to 599 and sends an empty body.
- `redirect` requires an absolute HTTP(S) URL in `location` and a `status`
  of 301, 302, 303, 307 or 308. No credentials or fragments are accepted.

If no rule matches, `default` selects an error or redirect. Omitting both
the routes and default produces a 404 for every valid request. Duplicate
or conflicting host fields, CONNECT, Upgrade and absolute-form HTTP/1
requests are rejected. The router never dials a host supplied by a client.

## Request limits

The router allows 64 KiB of headers and up to 64 concurrent HTTP/2 streams
per connection. A lower `settings.max_streams_per_connection` takes precedence.
Exhausting the global stream budget yields 503.

Internal XHTTP targets support HTTP/1.1 and HTTP/2. Configuration validation
rejects HTTP/3 and `h2_params` for these targets. A selected handler returns
431 if its own header limit is exceeded or 505 if the HTTP version is
unsupported. The router uses the smallest effective HTTP/2 stream window
and the smallest connection window across its HTTP/2-compatible internal
XHTTP targets. On each client HTTP/2 connection, routes to the same inbound
share its `limits.max_requests_per_connection` allowance. Excess streams
receive `REFUSED_STREAM`.

## Loopback and reloads

A network target requires one fixed loopback IP and a nonzero TCP port.
Validation rejects cycles, ambiguous target sockets and incompatible
protocols. Configure [PROXY protocol](/config/server/#proxy-protocol) on both
sides to preserve the client address. Otherwise the target sees the loopback
peer. Any process able to reach a trusted loopback port can claim a client
address. Restrict access at the OS level or use internal inbounds.

Allow for the extra connections in the global limits. Each forwarded HTTP
request opens its own loopback connection using HTTP/1.1 or cleartext
HTTP/2 (h2c) to match the client. The connection and optional PROXY header
have a combined five-second deadline. A connection failure yields 502.
Before response headers arrive, 30 seconds without upload progress yields 504.

After a reload retires a listener, new `forward` actions on its existing
connections return 503 for either kind of target. Transfers already in
progress can drain during the grace period. The router does not retry.
A reused listening socket can still have connections queued before the
reload. Stop traffic and release the socket before repurposing a loopback
port. Internal targets have no separate TCP accept queue.
