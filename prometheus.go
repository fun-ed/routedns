package rdns

import (
	"expvar"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// The public metric names and map labels are fixed; configured IDs are labels,
// never parts of a Prometheus name. Avoid exporting arbitrary expvar data.
func servePrometheus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var families = []struct {
		name, prefix, suffix, idLabel, keyLabel string
		keys                                    []string
	}{
		{"routedns_upstream_outcomes_total", "routedns.lua.", ".upstream", "group", "reason", []string{"timeout", "canceled", "provider_timeout", "malformed_opt", "malformed_wire", "trailing_data", "upstream_error", "nil_response", "ede_unregistered"}},
		{"routedns_provider_exchange_duration_microseconds_total", "routedns.provider.", ".exchange_duration_us", "provider", "", nil},
		{"routedns_provider_exchanges_total", "routedns.provider.", ".exchanges", "provider", "", nil},
		{"routedns_provider_abandoned_total", "routedns.provider.", ".abandoned", "provider", "reason", []string{"canceled", "deadline"}},
		{"routedns_provider_policy_repeat_calls_total", "routedns.provider.", ".policy_repeat_calls", "provider", "", nil},
		{"routedns_upstream_ede_total", "routedns.lua.", ".ede_codes", "group", "ede", edeMetricKeys()},
		{"routedns_cache_reject_total", "routedns.cache.", ".reject", "group", "reason", cacheRejectMetricKeys()},
		{"routedns_cache_backend_wire_reject_total", "routedns.cache.backend.", "wire_reject", "", "backend", []string{"memory", "redis", "file"}},
		{"routedns_dns_queries_total", "routedns.listener.", ".query", "listener", "", nil},
		{"routedns_dns_responses_total", "routedns.listener.", ".response", "listener", "rcode", []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "BADVERS", "BADSIG", "BADKEY", "BADTIME", "BADMODE", "BADNAME", "BADALG", "BADTRUNC", "BADCOOKIE"}},
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var body strings.Builder
	for _, family := range families {
		fmt.Fprintf(&body, "# TYPE %s counter\n", family.name)
		expvar.Do(func(kv expvar.KeyValue) {
			if !strings.HasPrefix(kv.Key, family.prefix) || !strings.HasSuffix(kv.Key, family.suffix) || len(kv.Key) < len(family.prefix)+len(family.suffix) {
				return
			}
			id := strings.TrimSuffix(strings.TrimPrefix(kv.Key, family.prefix), family.suffix)
			labels := ""
			if family.idLabel != "" {
				if id == "" {
					return
				}
				labels = family.idLabel + "=" + prometheusLabel(id)
			} else if id != "" {
				return
			}
			if family.keyLabel == "" {
				if v, ok := kv.Value.(*expvar.Int); ok {
					fmt.Fprintf(&body, "%s{%s} %d\n", family.name, labels, v.Value())
				}
				return
			}
			m, ok := kv.Value.(*expvar.Map)
			if !ok {
				return
			}
			if labels != "" {
				labels += ","
			}
			for _, key := range family.keys {
				var value int64
				if v, ok := m.Get(key).(*expvar.Int); ok {
					value = v.Value()
				}
				fmt.Fprintf(&body, "%s{%s%s=%s} %d\n", family.name, labels, family.keyLabel, prometheusLabel(key), value)
			}
		})
	}
	_, _ = w.Write([]byte(body.String()))
}

func prometheusLabel(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func edeMetricKeys() []string {
	keys := make([]string, 0, 37)
	for i := 0; i <= 35; i++ {
		keys = append(keys, strconv.Itoa(i))
	}
	return append(keys, "other")
}

func cacheRejectMetricKeys() []string {
	var keys []string
	for _, path := range []string{"query", "hit", "admission", "prefetch", "harden"} {
		for _, reason := range []string{invalidOPTType, invalidOPTSection, invalidOPTDuplicate, invalidOPTOwner} {
			keys = append(keys, path+"-"+reason)
		}
	}
	return keys
}
