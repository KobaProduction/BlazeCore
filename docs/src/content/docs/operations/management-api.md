---
title: "Local Management API"
description: Administer managed inbound access and the running BlazeCore configuration.
---

The standalone process exposes this versioned API on a private Unix socket or local Windows named pipe when enabled.
BlazeCore owns the access, revocation, and accounting rules. The caller decides which
subjects are entitled to access and supplies the corresponding grants. A subject keeps
its identity and traffic totals when its protocol credential changes.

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

On Unix the socket requires an owner-only directory and has mode `0600`.
On Windows set the controller path to `\\.\pipe\blazecore-<id>` with a fresh
32-digit hexadecimal ID for each session. Escape backslashes in JSON.
Enable `management_api`, omit CORS origins and generate a random secret of at
least 32 bytes. The pipe accepts local clients only. Use HTTP over the pipe with
the same request paths and authentication as on Unix.

Every request uses
`Authorization: Bearer <secret>`. The management routes require a listener with
`management_api: true` and no CORS origins. See the [Clash controller](/routing/clash-controller/)
for socket setup and request limits. Managed VLESS, VMess, Trojan, AnyTLS, NaiveProxy,
Hysteria2, and TUIC inbounds in an instance share the same directory. Use either
`managed_users: true` or `user_id` on a VLESS or VMess inbound. Trojan and Hysteria2
inbounds use either `managed_users: true` or `password`.
AnyTLS and NaiveProxy inbounds use either `managed_users: true` or `users`.
TUIC accepts `managed_users: true` or a static `uuid` and `password` pair.
Managed VLESS and AnyTLS disallow protocol authentication fallback.

The OCI image runs as UID and GID `65532`. To place the socket on a volume,
give the socket directory to that UID in the container and set its mode to
`0700`. A controller sharing the socket needs the corresponding user identity
and must supply the bearer token. With rootless Docker, check ownership from
inside the container because the host maps these IDs to different values.

Admission belongs to the inner proxy protocol. TLS, REALITY, and XHTTP carry its
authenticated session. XHTTP over QUIC uses the same grants as XHTTP over TCP.
[WireGuard and AmneziaWG](/protocols/wireguard/) use a separate live peer
directory. Use [unified traffic statistics](#unified-traffic-statistics) across
both directories.

## WireGuard and AmneziaWG peers for WayLane Node

Use the authenticated local listener described above. A direct userspace
WireGuard or AmneziaWG inbound listening on UDP can start with `peers: []`
in `tcp_udp` (default) or `raw_ip` mode. Give every server a distinct
`wireguard_name`. Empty raw IP servers require management. Native interfaces,
clients, proxy-carried tunnels, protected transports and raw IP servers
using system routes alongside native WireGuard are outside live management.

1. Check `GET /v1/runtime/capabilities` for `wireguard_peers: 1`. When absent,
   keep the peer sync pending and check server configuration and readiness.
2. Call `GET /v1/wireguard-peers`. Match the WayLane `inbound` to an exact,
   unique `tag`. Use the returned opaque `server_id` as one URL path segment.
   For raw IP require `wireguard_peers_raw_ip: 1` and check `traffic` on
   the server entry and snapshot. Its value is `tcp_udp` or `raw_ip`.
   The list includes `protocol` (`wireguard` or `amneziawg`) and a per-server
   `revision` (null if offline). A missing or ambiguous tag requires explicit
   operator mapping.
3. Read `GET /v1/wireguard-peers/{server_id}` and calculate a diff against
   the desired state. Keep the process `epoch`, runtime `generation`, server
   ID and directory `revision` from that snapshot together.
4. Send one `POST /v1/wireguard-peers/{server_id}` per server. The following
   illustrative request rotates a key while transferring its IPs. For a new
   peer or an update omit `revoke`. For revocation alone omit `upsert`.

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

A successful POST returns HTTP 200 with the same shape as the scoped GET.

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

Each upsert supplies the complete peer configuration for its public key.
Keys use standard padded base64 for 32 bytes. Optional fields are
`pre_shared_key` (omission clears the PSK), `endpoint` (literal socket
address, omitted for roaming) and `persistent_keepalive` (seconds, default
zero). Snapshots show configured endpoints only and never return PSKs. Keep
PSKs in a secret store and resupply them on updates. Each key may occur once
across both arrays. Provide canonical IPv4 or IPv6 networks. The final set
must exclude local addresses. Networks belonging to different peers must be
disjoint. A more specific prefix can repeat the same owner. Servers may reuse keys. Only independent
flow servers can freely reuse networks. Each batch accepts 1–8192 combined entries,
up to 256 prefixes per submitted peer and 65536 total prefixes per server.
The request limit is 4 MiB.

An accepted batch increments just this server's revision once, even for an
identical upsert. Identical and untouched peers retain their live sessions.
Changes to a peer can require that peer to handshake again. The provider
removes revoked session indices and routes before acknowledging the change.
Previously delivered bytes cannot be recalled. No interface restart or
runtime generation change is involved. Atomicity covers one server per POST.

| HTTP | Action for Node |
| --- | --- |
| 400 | Correct the request, invalid key, duplicate operation, endpoint or prefix. |
| 401 / 403 | Check the bearer secret and local listener. Omit Origin. |
| 404 / 405 | Rediscover servers and check the API version and method. |
| 409 | Fetch a fresh snapshot. Check epoch, generation, ID, revision, unknown revocations and IP conflicts. Recompute the diff before retrying. |
| 413 | Reduce the request size without splitting an atomic transfer. |
| 503 | Wait for readiness or write capacity, then read the current state. |

### Raw IP sites

For a site router send all its prefixes in one upsert, for example
`"allowed_ips": ["10.77.0.2/32", "192.168.10.0/24", "fd20:10::/64"]`,
`"endpoint": "203.0.113.8:51820"` and `"persistent_keepalive": 25`.
Use the same labels on a key rotation and send the old key in `revoke`.
Keep the return route on the remote site. Packet rules, OS routes and
firewall settings remain operator configuration.

A site prefix cannot cover a router port's local address, including addresses
on other servers and TUNs. Link-local addresses are scoped to their port.
Use an endpoint reachable from the listening socket's address family and
outside the active and inherited Fake-IP pools. An incompatible endpoint
returns 400. A reload that would invalidate the retained peers is rejected.

Each batch updates source checks, egress permissions and the shared forwarding
table together. The router supports 256 ports and 4096 prefixes across all
ports, including static clients and TUNs. Conflicting site ownership or a
routing capacity violation returns 409. Releasing a subnet on one server and
claiming it on another requires two requests. Reconcile both after failure.
A 503 can also mean the traffic registry has no room for another identity.
Repeated retries cannot free historical rows. Collect final totals before
planning a restart.

Read `/v1/traffic` with `group_by: "detail"`. A 1000-byte inner IP packet
forwarded from A to B contributes 1000 uplink bytes on A and 1000 downlink
bytes on B. No third copy is added by forwarding. The sum measures both
peer boundaries, including when both peers belong to one subscription.
If A is revoked or replaced while its packet waits for B's handshake, the
accepted uplink remains on A. The queued packet is discarded before
encapsulation and contributes no downlink on B.
Track deltas once per detail row. Never add grouped results to the same rows.

### Node reconciliation

Use the Node driver's private Unix-socket HTTP client and define separate
strict response types for the list (`epoch`, `generation`, `servers`) and
snapshot. Decode generation and revision as unsigned 64-bit JSON numbers.
Keep WayLane's `profile_revision`, `sync_id` and lease `expires_at` in Node.
The peer revision is independent of the profile revision. Group by inbound,
preserve operator keys from the confirmed base document and send only
Node-owned changes. Continue checking subscriber address pools and lease
expiry in Node. Expiry requires an explicit revoke. Record sync completion
only after all targeted servers have acknowledged their diffs. An empty
base peer list is valid in BlazeCore and should be accepted by the Node
pool validator.

The directory is volatile. An unchanged retained listener keeps its overlay
on route-only reload. A new listener or process starts from the configured
peers. Start with an empty subscriber overlay and reconcile after restart,
replacement or a lost response. Persist only the operator base configuration
in the runtime document. A timed-out POST may have committed. Read back the
server state before retrying, including when a previous revoke already
removed the key. Never send a complete runtime document to apply a peer-only
change.

## Inbound grants and traffic totals

`GET /v1/inbound-access` returns the process `epoch`, access `revision`, and a `subjects`
array. A subject reports `subject`, `expires_at`, `active_sessions`, `upload`, and
`download`. Byte counts are cumulative across live and closed flows. They use the
Clash controller relay accounting points, saturate at the unsigned 64-bit maximum,
and are encoded as decimal strings for exact parsing. The snapshot omits credentials.
These totals cover managed proxy sessions in the selected directory only. The active-flow view contains current connections only.
The `subjects` array is sorted by subject UUID. For H2Mux, AnyTLS, Hysteria2, and TUIC,
the authenticated carrier counts as one session and its child flows contribute
to the byte totals.
NaiveProxy authenticates each HTTP/2 CONNECT independently. Its session count
is the number of admitted CONNECT tunnels. Revocation affects the subject's
tunnels even when other subjects share the HTTP/2 connection.
An already-cancelled relay may still be winding down when a snapshot is taken.

`POST /v1/inbound-access` applies one JSON change against the given epoch and revision:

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

Generate distinct random UUIDv4 values for subjects and VLESS, VMess, or TUIC credentials.
The `credentials` array accepts one to four entries. VLESS and VMess entries use
`protocol: vless` or `protocol: vmess`, and `uuid`. Trojan, AnyTLS, and Hysteria2
entries use `protocol: trojan`, `protocol: anytls`, or `protocol: hysteria2`, and
`password`. TUIC entries use `protocol: tuic`, `uuid`, and `password`. Each
TUIC credential UUID must be unique within the directory. Rotating its password
revokes the sessions authenticated by the previous grant. TUIC needs the
password for its session's TLS exporter. The directory keeps the password in
process memory and clears its stored copy when the credential is dropped.
NaiveProxy entries use
`protocol: naiveproxy`, `username`, and `password`. Usernames accept 1–32 unpadded
base64url characters. Passwords accept 1–128 characters from that alphabet.
Generate random protocol credentials and assign each one to a single subject.
`expires_at` is an absolute Unix timestamp in seconds, up to 3600 seconds ahead
of the server clock. Replace the illustrative timestamp with an expiry calculated
at request time.

| `op` | Field | Effect |
| --- | --- | --- |
| `upsert` | `grant` | Add or replace one grant. A different credential revokes the old one. |
| `revoke` | `subject` | Remove the grant by subject UUID. |
| `replace` | `grants` | Validate and replace all grants atomically. An empty array revokes all access. |

Duplicate subjects or credentials within a replacement are rejected. Revoking,
changes to a subject's credential set, and expiry cancel its sessions.
Renewing a still-valid lease with the same credential set and labels preserves its sessions.
The server converts an accepted expiry into a monotonic deadline for new logins
and live sessions. Wall-clock corrections do not change that deadline.

Successful writes return `epoch`, applied `revision`, and `replay`. A byte-for-byte
retry of any of the last 64 accepted writes returns its original revision with
`replay: true`. Other stale writes return HTTP 409. Fetch the current snapshot before
reconciling. Inbound-grant writes accept up to 4 MiB, enough to replace 4096 subjects
in compact JSON. Each epoch can track up to 4096 subject identities, and each
subject may open up to 64 concurrent authenticated sessions. The instance accepts
up to 256 VMess credentials at once because VMess tests candidate keys against
the Auth ID during authentication.
Expired VMess credentials still occupy directory entries until removed by a
revoke or replacement request.

Reload preserves grants and totals. Restart creates an empty admission directory
and a new epoch. Until the caller restores valid grants, managed inbounds deny
access. Active leases expire even when the caller is unavailable. Revoked or expired
subjects remain queryable until restart. A consumer requiring durable totals must
collect them and detect epoch changes. A crash can lose bytes observed after the
last collection.

Credentials authenticate protocol sessions as a subject. Device enrollment
requires separate proof that a device controls its own key. Issuing distinct
credentials per device allows rotation, but a copied credential can open another
session with the same authority.

## Proxy users for WayLane Node

Read `GET /v1/runtime/capabilities` over the authenticated management socket.
Require `proxy_users: 1` before sending lists or proxy grants. Older cores may
ignore fields. If the flag is missing, refuse deployment. Require
`traffic_stats: 1` for accounting and `scoped_inbound_access: 1` for tagged
directories. Protect HTTP Basic and SOCKS5 username/password exchanges with
a trusted network or an encrypted transport.

### Static configuration

Example fragment for a single port serving both HTTP and SOCKS5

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

Use `http` or `socks` (alias `socks5`) for a single protocol. Choose exactly
one of a nonempty `users` list, a single `username` and `password` pair, or
`managed_users: true`. Omitting all three retains anonymous operation.
Nulls, empty passwords, duplicate case-sensitive login names, conflicting
formats and empty list entries are rejected. Only legacy HTTP permits an
empty or omitted username with a password. HTTP and Mixed names exclude
`:`. SOCKS5 and Mixed fields are 1–255 UTF-8 bytes each. Mixed shares the
same credentials across methods. HTTP challenges with 407 and checks each
HTTP/2 CONNECT stream. SOCKS5 requires method 0x02, including UDP ASSOCIATE.

Replace a top-level static list in the standalone process with
`PATCH /v1/runtime/config`, using the current runtime epoch and generation.

```json
{
  "epoch":"epoch-from-runtime",
  "generation":4,
  "changes":[{"op":"set","path":"/inbounds/edge/protocol/users",
              "value":[{"username":"sam","password":"replace-with-secret-b"}]}]
}
```

The response includes the new generation. Invalid edits (including removal
of this field) return 422 and keep the old configuration. This operation
reactivates the listener and can close existing sessions. Persist the desired
configuration separately for restart. Use managed grants for selective
revocation, including revocation of the final user.

### Managed credentials

Set `"managed_access":"tagged"` at the document root and configure
`"protocol":{"type":"mixed","managed_users":true}` on `edge`. A new
directory denies everyone. Read `GET /v1/inbound-access/edge` and copy
`epoch`, `generation` and `revision` into `POST /v1/inbound-access/edge`.
Compute `expires_at` on each write, for example server time plus 900 seconds.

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

Example HTTP 200 response

```json
{"tag":"edge","epoch":"epoch-from-access","generation":4,"revision":1,"replay":false}
```

Match credential protocol to the listener (`mixed`, `http` or `socks5`).
Managed names and passwords each accept 1–255 UTF-8 bytes. Keep login names
unique within a protocol and directory. A mismatched protocol returns 400.
Conflicting credentials or stale revisions return 409. Re-read state before
reconciling. Without tagged mode, use `/v1/inbound-access` without `generation`
and expect a shared directory across listeners of the same protocol.

Assign a distinct UUIDv4 `subject` per independently revocable grant. For
multiple devices on one subscription reuse `subject_id` and vary `device_id`.
Renew or rotate using a complete upsert. Send
`"change":{"op":"revoke","subject":"963aad48-3783-43c0-947a-a30c81733cfc"}`
with current version fields to close this user's sessions, or
`"change":{"op":"replace","grants":[]}` to deny all. Lease, expiry and
idempotency rules above apply.

Query `POST /v1/traffic` with
`{"group_by":"detail","filter":{"inbound_tag":"edge"}}`.
Mixed emits `protocol: "socks5"` or `"http"` per flow. For static users
`subject_id` is `proxy-` followed by the first 32 lowercase hexadecimal
digits of SHA-256 over `blazecore:inbound:v1:proxy-subject`, one zero byte
and the exact UTF-8 username. This pseudonym is stable across password
changes and shared by identical names. Include the inbound tag when matching
it. Static users have no device ID. Prefer managed opaque labels for
subscriptions. Use the traffic counter rules below. Never add grant totals
to traffic totals or log credentials.

## Unified traffic statistics

Use `GET /v1/runtime/capabilities` on the same protected management connection.
`traffic_stats: 1` advertises the query contract and external labels on grants.
`traffic_max_page` is 1024 and `traffic_max_series` is 262144.
`shared_inbound_subject: 1` enables the Shadowsocks binding below. Check
`wireguard_peers: 1` for live tunnel servers and `scoped_inbound_access: 1`
for tagged grant directories. These last two depend on the running configuration.
Send JSON without an Origin header. Traffic responses carry `Cache-Control: no-store`.

### Provisioning identities

Use opaque, non-secret labels of 1–128 ASCII letters, digits, dots, underscores or
hyphens. Keep credentials, keys, personal information and endpoint addresses out
of labels and inbound names. Supply all labels again on each complete replacement.

* A grant accepts optional `subject_id` for the subscription. The admission
  identifier `subject` remains a UUIDv4 and is used for revocation. When only
  `subject` is supplied, its canonical UUID becomes the traffic subject. When
  only `subject_id` is supplied, it must itself be a UUIDv4. Node can map several
  grants to one subscription. Each credential accepts optional `device_id`.
  Omit it for a shared credential. The server cannot tell which device used a
  copy. Changing labels cancels sessions under the old grant. A renewal with
  unchanged credentials and labels preserves them. For scoped VLESS directories
  use `POST /v1/inbound-access/{tag}` with the same grant fields, the current
  `epoch`, `generation` and scope `revision`, and `replace` or `revoke`.
* Each peer upsert accepts optional `subject_id`, `device_id` and `peer_id`.
  A device requires a subject. Use one stable peer ID per logical peer, unique
  within the server. One device may have many peers. Without an explicit ID,
  BlazeCore derives a pseudonym from the server ID and public key. It changes
  on key rotation. To retain continuity, send the same explicit ID and labels on
  the new key and revoke the previous key in the same batch. Read the labels
  back in the server snapshot. Pin server names and inbound tags across reloads.
* For a named direct Shadowsocks inbound dedicated to one subscription, send
  `PUT /v1/inbound-access/{tag}/subject` with
  `{"epoch":"c1369869-878f-4835-91ae-7ca430616cbb","generation":7,"subject_id":"family"}`.
  HTTP 200 echoes the binding. Send explicit `null` for `subject_id` to clear it.
  This labels newly registered flows for the current generation. Reapply after
  reload. It leaves access and the shared password unchanged. Use configuration
  changes to revoke that password. When several subscriptions share the same
  password, leave the inbound unbound. Unattributed traffic stays visible with
  null subject and device. Traffic before binding cannot be reassigned.

### Query and response schema

The [JSON Schema for traffic v1](/schemas/traffic-v1.schema.json) defines the
query, result page and shared inbound binding.

`GET /v1/traffic` with no body and read-only `POST /v1/traffic` with `{}`
both return one total. POST accepts the following optional fields. Unknown
fields are rejected. Reading never clears counters.

| Field | JSON type and meaning |
| --- | --- |
| `group_by` | String. Default `total`. Also accepts `detail`, `subject`, `device`, `peer`, `protocol`, `inbound`, `server`. |
| `filter` | Object with any subset of `subject_id`, `device_id`, `peer_id`, `inbound_tag`, `protocol`, `server_id`. Exact case-sensitive strings combined with AND before grouping. Omitted or null dimensions impose no condition. |
| `limit` | Integer 1–1024. Default 256. |
| `after` | Nonnegative integer cursor. Default 0. For later pages copy `next_after` and include both version fields. |
| `epoch`, `generation` | Instance UUID string and unsigned 64-bit configuration number. Each supplied value must match the running instance. |

For example, fetch the first page of a subscription's counters.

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

Continue with the same grouping and filter until `next_after` is null.

```json
{
  "epoch":"c1369869-878f-4835-91ae-7ca430616cbb","generation":7,
  "group_by":"detail","filter":{"subject_id":"family"},"limit":1,"after":15
}
```

Each detail row has a positive integer `id` and the six nullable string dimensions
above. One row represents one distinct combination within the epoch. An observed
proxy flow registers a row at open. A peer first appears when it transfers inner
data. Use the access or peer directories for the inventory of idle identities.
`device` groups by subject and device, `peer` by server and peer. Other groupings
retain only the named dimension. Null includes missing labels and dimensions
omitted by grouping. An unlabelled bucket preserves the sum. Group IDs indicate
the first matching row and serve only for paging. An empty total has zero bytes.
Each view counts each matching row once. Never add views together or add the
Clash or grant counters to this API.

### Counters and availability

* `uplink_bytes` counts plaintext received from the inbound client. `downlink_bytes`
  counts plaintext sent toward it. Both are cumulative, saturating unsigned 64-bit
  values encoded as decimal strings. They measure traffic at the protocol boundary.
  They exclude transport encryption, outer framing, handshakes and keepalives.
  They do not prove delivery to an application.
* `byte_basis` is `relay_payload` for the existing TCP and UDP relay counters
  (including managed VLESS, VMess, Trojan, Hysteria2, AnyTLS, NaiveProxy and TUIC,
  and static Shadowsocks). For live WireGuard and AmneziaWG servers it is
  `inner_ip`. Provider peer counters measure accepted decapsulated packets and
  encapsulated packets before padding, including inner IP and transport headers,
  ACKs and retransmissions. Relays inside those tunnels contribute no second copy.
  `mixed` marks a sum across both bases. Core totals cover instrumented inbound
  traffic. Raw-IP forwarding outside managed servers, transport overhead,
  management requests and outbound interface totals are outside this scope.
* `active_connections` counts currently registered relay flows (including child
  streams and UDP flows). It is null for peers and groups containing peers.
  `last_activity_ms` is the maximum observed Unix millisecond timestamp for
  nonzero bytes, or null until known. Idle and revoked rows remain readable.
* `rate` is null until two recent samples are available for every included row.
  Both fields are decimal strings in bytes per second. Reads sample cumulative
  counters using a monotonic clock, reuse the previous estimate within one
  second and discard intervals over 30 seconds. Aggregates sum the most recent
  estimates, whose windows may differ. Use counter deltas for precise intervals.

### WayLane Node collection

1. Poll `detail` in pages. It scans forward from the cursor. Grouped requests
   scan all matching data and are intended for summaries. Up to two queries
   can collect concurrently. Each page observes live counters. A full walk is
   not an atomic snapshot. Start subsequent walks at zero to see older rows grow.
2. Persist each pair of byte totals and the corresponding delta atomically,
   keyed by Node's local instance reference, `epoch` and detail `id`. Parse
   counters as exact integers. Serialize pollers or reject stale updates.
   Retrying a page with the same totals contributes zero. Keep Node IDs,
   configuration references, subscription policy, quotas and billing in WayLane.
3. `generation` identifies the configuration at read time. Reload, reconnect,
   key rotation with identical dimensions and peer directory revisions preserve
   cumulative counters. A file reload can restart a tunnel provider. Clients
   may need a fresh handshake even when the directory and counters survive.
   Changed dimensions create a distinct row. After revoke
   or removal, reread to include flows finishing cancellation. A restart changes
   `epoch` and discards all in-memory rows. Start fresh checkpoints and reconcile
   grants, peers and bindings. Collect before shutdown. A crash can lose the
   interval after the last poll.
4. `complete` indicates coverage independently of pagination. Once a new series
   exceeds the epoch limit, existing rows continue and `complete` stays false
   until restart. Alert and flag a collection gap. Never assume a missing row
   means zero or subtract across epochs. Treat unexpected decreases or saturation
   as accounting anomalies.
5. On HTTP 409 refresh runtime state and restart the walk. On 503 back off and
   retry. Correct invalid queries (400), authentication or Origin (401/403),
   missing routes or tags (404), unsupported methods (405) and large bodies (413).

## Live diagnostic channels

Check `log_channels: 1` in `GET /v1/runtime/capabilities`. Use the management socket or named pipe and send the bearer token in the Authorization header. Both HTTP (one JSON object per line) and WebSocket (one text frame per event) support these requests.

```http
GET /logs?channel=core&level=warning HTTP/1.1
GET /logs?channel=traffic&subject_id=family&level=info HTTP/1.1
GET /logs?channel=traffic&device_id=phone&level=trace&details=destination HTTP/1.1
```

The existing `/logs` formats stay unchanged without a channel. Channels reject a TCP controller, Origin, query tokens and unknown filters. Treat filter values as private metadata and avoid logging the request URI.

- **Core** opens with a `runtime_state` frame (ready flag and generation). Records include UTC time, component, optional source line, message, level and severity_number. Filter by module prefix with `component`. The process log filter applies to logger records. Release builds retain selected process debug and trace records such as reload source and outcome when enabled, for example with `RUST_LOG=error,blazecore::process=trace`. Ordinary debug and trace macros are compiled out in release. Capture stderr separately for early startup and shutdown. Delivery of `runtime.stopped` and `runtime.failed` is best effort. General logs may contain network addresses.
- **Traffic** accepts exact `subject_id`, `device_id`, `peer_id`, `inbound_tag`, `server_id`, `protocol` and `trace_id` filters. Missing identities stay null. Only `details=destination` adds available IP, port, host, sniff_host and process to route and failure events, including warnings. Use detected_protocol and hostnames as service hints. A remote executable cannot be inferred. Route metadata contains up to eight chain labels of at most 255 bytes each. Keep identifiers and labels free of secrets. No packet payloads or rule text are attached.
- Levels in increasing verbosity are `critical`, `error`, `warning`, `info` (default), `debug`, `trace`. The first two apply to core only. Severity numbers follow OpenTelemetry (21, 17, 13, 9, 5, 1). The stream does not start an exporter.

Each traffic frame includes time, identity, generation, trace_id, span_id, parent_span_id, elapsed_ms since trace start and a data object. Match a flow to Connections by removing dashes from its UUID. A sample frame looks like this.

```json
{"channel":"traffic","time":"2026-01-01T00:00:00Z","elapsed_ms":4,"generation":2,"level":"info","severity_number":9,"trace_id":"415e79c12bf744d88f90120cd7abcdee","span_id":"8f90120cd7abcdee","parent_span_id":null,"identity":{"subject_id":"family","device_id":"phone","peer_id":null,"inbound_tag":"entry","protocol":"vless","server_id":null},"data":{"event":"flow_closed","uplink_bytes":5,"downlink_bytes":3,"cancelled":false,"close_reason":"closed"}}
```

- `dial_failed` reports a TCP or UDP setup failure at warning level with phase, error_kind and available chain. When classification succeeds, `detected_protocol` identifies the observed protocol even on a rejected route. The core channel independently emits a matching `blazecore::routing` warning when its subscription allows it, even if the process logger filters warnings. Join by trace_id and span_id. After registration, a failed TCP final acknowledgement or initial write can still produce `dial_failed` followed by `flow_closed` with `setup_failed`. A successful registration emits `route_selected` with network, detected protocol, DNS mode and chain. `flow_closed` provides final relay totals, cancelled and close_reason (for example `access_revoked` or `peer_retired` when a tunnel binding is removed or replaced).
- Debug adds `setup_timings` when connection notes are enabled and available. Elapsed microseconds are relative to setup start. Trace samples `transfer` operations and `peer_transfer` inner IP traffic in the same directions as statistics. Sampling covers the first four nonempty operations, then powers of two and every 1024th per active span. WireGuard and AmneziaWG inner routes carry the authenticated peer identity. Match by peer_id and server_id. The peer meter has a separate trace with null generation.
- Subscribe before setup. No replay is available. Each subscription queues up to 512 matching traffic events or 1024 matching core records, with a separate 512-event queue for routing warnings. A `lagged` frame reports dropped matching events as `skipped`. The compatibility field `skipped_before_filter` carries the same count. Use `/v1/traffic` for accounting. Never sum samples or combine inner relays with tunnel totals.

## Configuration and readiness

`GET /v1/runtime` returns the process `epoch` and a consistent snapshot of the
published configuration `generation` and `ready`. It returns HTTP 503 while the
runtime is starting, activating a configuration, or stopping. The generation is
`null` before the first publication. A ready runtime has activated its service graph.
Monitor route health separately.

`POST /v1/runtime/reload` accepts `epoch` and `generation` as JSON. Write the candidate
files out of band. The process reloads its configured files using the same validation,
activation and rollback as file-triggered reload. The endpoint works with
`--no-reload`. With watches enabled, a file change may already be applied before
the request arrives. The generation check detects that race.

A successful response carries the applied `epoch` and `generation`. Stale requests
return HTTP 409. Invalid or rolled-back candidates return HTTP 422. After a timeout
or interrupted response, read `GET /v1/runtime` to determine the applied generation.
Changes to the management listener require a restart.

### Edit the running configuration

`PATCH /v1/runtime/config` accepts the current `epoch` and `generation`
from `GET /v1/runtime`, plus an ordered `changes` array. Use the private
management socket and the same bearer authentication as for reload. Each change
uses `set` with a `value`, or `remove`. Paths use JSON Pointer escaping
(`~0` for `~` and `~1` for `/`). A set inserts or replaces an object field,
replaces an existing array entry, or appends with `-`. A remove deletes an
existing field or array entry. A request can contain up to 256 changes in 64 KiB.

Editable paths include routing, DNS, groups, chains, probes, rule sets,
named inbound and outbound entries, nested protocol target `override_rules`,
WireGuard protocol fields, Direct Anti-DPI bindings and named Anti-DPI profiles.
For example, set `/inbounds/entry/protocol/targets/0/override_rules` on a
WebSocket target to an existing policy name. Replacing an explicit override
with another explicit policy keeps the listener. Adding or removing an override
changes the binding between inherited and explicit selectors; the standalone
process reactivates the listeners and embedded hosts require a restart.
Changes to the management
listener, native WireGuard settings and TUN parameters require a restart.

This request switches an existing routing rule to another configured profile:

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

All changes pass through normal configuration validation and activation as one
candidate. A successful response contains the same `epoch` and the new
`generation`. Stale requests return HTTP 409. Invalid edits and rejected
activations return HTTP 422. Responses contain no configuration values. If the
response times out, query `GET /v1/runtime` before submitting another edit.

Use the same private management endpoint for these operations.

| Request | Body in addition to epoch and generation | Result |
| --- | --- | --- |
| `GET /v1/runtime/config` | No body | Section names, dirty flag and rollback availability |
| `PUT /v1/runtime/config` | `config` containing a JSON v1 document | Replaces the active document, preserving omitted management settings |
| `POST /v1/runtime/config/validate` or `/preview` | Either `config` or `changes` | Compiles a candidate and reports changed sections without activation |
| `POST /v1/runtime/config/rollback` | None | Applies the previous successful configuration |
| `POST /v1/runtime/config/revert` | None | Restores the last accepted file configuration |
| `POST /v1/runtime/config/save` | None | Writes the active configuration to its source |

Save requires one writable regular file matching the accepted source.
It rejects changes that cannot be represented faithfully in the original
preset document. Edits remain in memory until save. An explicit file reload
or process restart discards unsaved edits.

### Automatic group health

`GET /proxies/{group}` returns the configured `strategy`, `fallback`,
`testUrl` and effective `expectedStatus` for groups with automatic checks.
`members` lists each member's `name` and `health` in configuration order.
For `least-load`, `activeLoad` counts active flows and pending dials.
`now` and `udpNow` show the TCP and UDP choices independently.
If there is no eligible TCP choice, the group remains visible with
`now: null`, `health: "unavailable"`, `alive: false` and an empty `history`.

Automatic checks accept HTTP 200–299 by default. A group can specify
`expected_status` as a list such as `"200-204,301"` or use `"*"` for any response.
An unfiltered manual delay check for the same member and URL applies each
group's own status policy. A manual check with an explicit status range
updates delay history only. Local resource errors and cancelled checks
leave automatic health unchanged.

### Switching between configured exits

For a running TUN with a manual selector, use `PUT /proxies/{group}`
with `{"name":"west"}` to choose an existing member. Embedded sessions
use `blazecore_select_outbound` or Android `selectOutbound` with the
active session handle. The selection keeps the TUN worker and current
configuration generation. A configured selector cache still persists
explicit choices independently of configuration saves.

Processes with a management listener and embedded sessions cancel tracked
TCP and UDP streams that used the displaced member, including nested
selectors. A failed or unchanged selection leaves them open. A session
with only Clash listeners retains established streams. For an accepted
configuration edit, the management process also cancels tracked older
flows through replaced or removed named outbounds, groups and chains.
Changes to routing trigger a second evaluation of tracked flows
using their original destination and recorded sniffing inputs. Blocked
flows and those assigned a different output close. Nested protocol targets
use their own inbound and rule scope. Decisions that cannot be resolved
keep their current connection. Evaluation
has a two-second budget. Check `selective_flow_close` before assuming
coverage of every flow.

With `preserves_tun`, compatible policy changes publish a new route table
without replacing the flow TUN or rebinding unchanged listeners. Changing
the interface or using an incompatible stack returns HTTP 422 with
`restart_required` and field paths. Independent unchanged WireGuard
clients retain their workers. Changed clients are prepared before commit.
The process retains unchanged WireGuard bindings. Changing a bound
device replaces that worker, including its sessions. A failed bind
restores the previous configuration. Embedded hosts reject changed
bindings. Packet routers are unsupported for this update.

Embedded hosts use `blazecore_runtime_config` with the session handle and
a JSON request. Start with `{"op":"status"}`, then send the returned
`generation` with `patch` and `changes` or `replace` and `config`.
`validate`, `preview`, `rollback` and `revert` share the session.
Free returned strings with `blazecore_free_runtime_json`. The host owns
persistence. Android exposes this operation as `runtimeConfig`.
