# Logging

[Guide index](configuration.md) | [Overview](overview.md) | [Listeners](listeners.md) | [Routing](routing.md) | [Blocklists](blocklists.md) | [Caching and Performance](caching.md) | [Failover and Load Balancing](groups.md) | [Modifiers](modifiers.md) | [Responders](responders.md) | [Lua Scripting](scripting.md) | [DNSSEC and Rate Limiting](security.md) | **Logging** | [Resolvers](resolvers.md) | [Templates](templates.md)

## Syslog

`type = "syslog"`

The `syslog` element can be used to log requests and/or responses to local or remote syslog servers. It forwards queries un-modified to the configured resolver. It is possible to configure multiple syslog loggers in different places. For example a logger could be configured to log and forward queries for domains on a blocklist, or behind a router.

### Configuration

To enable syslog, add an element with `type = "syslog"` in the groups section of the configuration.

Options:

- `resolvers` - Array of upstream resolvers, only one is supported.
- `network` - Network protocol. `udp`, `tcp` or `unix`. Defaults to `unix`.
- `address` - Remote syslog server address and port. For example `192.168.0.1:514`
- `priority` - Syslog priority. Possible values: `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug`
- `tag` - Syslog tag. Defaults to the program name.
- `log-request` - Enable logging of requests. Default `false`.
- `log-response` - Enable logging of responses. Default `false`.
- `verbose` - Log all answers, not just the types that match the query. Default `false`.

Lines are sent in the background, so queries don't wait for the syslog server. If the server is too slow and 1000 lines are waiting, further ones are dropped. The number of lines that couldn't be sent is in the `routedns.syslog.<id>.dropped` metric. Lines that are still waiting when RouteDNS stops are lost too.

Only the first 100 records of a response are logged, and lines are cut off after 8 KB.

### Examples

```toml
[groups.cloudflare-logged]
type = "syslog"
resolvers = ["cloudflare-dot"]
network = "udp"
address = "192.168.0.1:514"
priority = "info"
tag = "routedns"
log-request = true
log-response = true
```

Example config files: [syslog.toml](../cmd/routedns/example-config/syslog.toml)

## Query Log

`type = "query-log"`

The `query-log` element logs all DNS query details, including time, client IP, DNS question name, class and type. Logs can be written to a file or STDOUT.

### Configuration

To enable query-logging, add an element with `type = "query-log"` in the groups section of the configuration.

Options:

- `output-file` - Name of the file to write logs to, leave blank for STDOUT. Logs are appended to the file and there is no rotation. A new file can only be read by the user running RouteDNS. Permissions of an existing file are not changed. When running under the systemd unit shipped with the packages, use a path under `/var/log/routedns`; see [Writable Paths](overview.md#writable-paths).
- `output-format` - Output format. Defaults to "text".

### Examples

```toml
[groups.query-log]
type   = "query-log"
resolvers = ["cloudflare-dot"]
output-file = "/var/log/routedns/query.log"
output-format = "text"
```

Example config files: [syslog.toml](../cmd/routedns/example-config/query-log.toml)

### BlahDNS fork upstream and cache integrity metrics

`routedns.lua.<id>.upstream` counts fixed outcomes: `timeout` (Lua or context deadline), `canceled` (caller cancellation), `provider_timeout`, `malformed_opt`, `malformed_wire`, `trailing_data`, `upstream_error`, `nil_response`, and `ede_unregistered`. `routedns.lua.<id>.ede_codes` counts IANA codes 0–35 and an `other` bucket. These are group-level observations (including cache-backed votes), not policy verdicts or provider-level failure rates. `routedns.cache.<id>.reject` counts decoded OPT layout rejections; `routedns.cache.backend.wire_reject` counts corrupt wire data rejected by memory, Redis or raw file backends. No queried names or client identifiers appear in these labels.

### Provider exchange and policy metrics (below caches and Lua policy)

Provider metrics are recorded at the leaf Pipeline used by UDP, TCP, DoT and DTLS resolvers, below caches, truncate-retry guards and Lua groups, so cache hits and cache-backed policy votes do not look like provider latency.

- `routedns.provider.<id>.exchange_duration_us` and `routedns.provider.<id>.exchanges` record completed provider exchanges as total microseconds and count. Duration covers queueing, dial, connection replay, response decode and question validation. The average from counter rates is success-only: a response is recorded only after `validateResponseQuestion` succeeds, so wrong-question rejects, malformed/unpack errors, timeouts, abandonments and other failures are excluded. With `request-dedup`, only the shared upstream flight reaches Pipeline, so duplicate waiters add no exchange. DoH, DoQ and ODoH clients keep their existing client metrics and do not record provider exchanges here.
- `routedns.provider.<id>.abandoned` counts provider Pipeline calls ended by caller context cancellation or deadline, keyed by fixed reasons `canceled` and `deadline`. It may include requests abandoned before or while queued, before send, or already in flight; pre-cancelled calls that never enter Pipeline are not attempts. Pipeline's own `querytimeout` is absent from this counter and remains only in `routedns.client.<id>.error.querytimeout` and the Lua `provider_timeout` outcome. This is separate from the group-level Lua `timeout`/`canceled` outcome: one Lua deadline can abandon several provider attempts in a parallel batch.
- `routedns.provider.<id>.policy_repeat_calls` counts additional Lua policy calls to the same leaf provider within one Lua evaluation, including a repeat through an uncached guard after a cache-backed first call. It is a policy-level repeat count, not purely a network retry, and is registered against the configured leaf client resolved through known wrappers; opaque groups without a known leaf client are not attributed. When `request-dedup` is in the chain, duplicate waiters share one upstream flight: only the shared flight reaches Pipeline, and its cancellation happens only when the last waiter leaves, so per-caller deadlines and repeat attempts are masked in provider metrics.

`<id>` is the configured leaf resolver ID (for example `abw-cloudflare`, `abw-quad9`, `abw-knot-reference` in production), so the label set is bounded by configuration, not by query names or clients. This is the same configured-ID metric path convention as `routedns.client.<id>`; no query names, client addresses or error text are added.

### Native Prometheus endpoint (BlahDNS fork R8)

The existing HTTPS admin listener also serves `GET /metrics` in Prometheus text format. It shares the listener's TLS and `allowed-net` controls. Keep the admin listener on loopback when a local vmagent scrapes it. `/routedns/vars` remains available.

| Counter family | Labels |
| --- | --- |
| `routedns_upstream_outcomes_total` | `group`, `reason` |
| `routedns_upstream_ede_total` | `group`, `ede` (0–35, other) |
| `routedns_cache_reject_total` | `group`, `reason` (path and OPT reason) |
| `routedns_cache_backend_wire_reject_total` | `backend` |
| `routedns_provider_exchange_duration_microseconds_total` | `provider` |
| `routedns_provider_exchanges_total` | `provider` |
| `routedns_provider_abandoned_total` | `provider`, `reason` (canceled, deadline) |
| `routedns_provider_policy_repeat_calls_total` | `provider` |
| `routedns_dns_queries_total` | `listener` |
| `routedns_dns_responses_total` | `listener`, `rcode` (recognized codes) |

Only configured IDs and enumerated counter keys are exported. Zero-valued buckets for registered maps are emitted before the first event. Unrecognized expvar keys remain available in the JSON endpoint. Scrapers should use counter rates and track `up` separately. Restarting RouteDNS resets counters. A Lua group outcome is not a provider-specific attribution or a final policy verdict.
