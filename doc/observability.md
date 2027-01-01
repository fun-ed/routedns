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

`routedns.lua.<id>.upstream` counts fixed outcomes: `timeout` (Lua deadline), `provider_timeout`, `malformed_opt`, `malformed_wire`, `trailing_data`, `upstream_error`, `nil_response`, and `ede_unregistered`. `routedns.lua.<id>.ede_codes` counts IANA codes 0–35 and an `other` bucket. These are group-level observations (including cache-backed votes), not policy verdicts or provider-level failure rates. `routedns.cache.<id>.reject` counts decoded OPT layout rejections; `routedns.cache.backend.wire_reject` counts corrupt wire data rejected by memory, Redis or raw file backends. No queried names or client identifiers appear in these labels.

### Native Prometheus endpoint (BlahDNS fork R8)

The existing HTTPS admin listener also serves `GET /metrics` in Prometheus text format. It shares the listener's TLS and `allowed-net` controls. Keep the admin listener on loopback when a local vmagent scrapes it. `/routedns/vars` remains available.

| Counter family | Labels |
| --- | --- |
| `routedns_upstream_outcomes_total` | `group`, `reason` |
| `routedns_upstream_ede_total` | `group`, `ede` (0–35, other) |
| `routedns_cache_reject_total` | `group`, `reason` (path and OPT reason) |
| `routedns_cache_backend_wire_reject_total` | `backend` |
| `routedns_dns_queries_total` | `listener` |
| `routedns_dns_responses_total` | `listener`, `rcode` (recognized codes) |

Only configured IDs and enumerated counter keys are exported. Zero-valued buckets for registered maps are emitted before the first event. Unrecognized expvar keys remain available in the JSON endpoint. Scrapers should use counter rates and track `up` separately. Restarting RouteDNS resets counters. A Lua group outcome is not a provider-specific attribution or a final policy verdict.
