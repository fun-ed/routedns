package rdns

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

var prometheusMetricsTestSeq atomic.Uint64

func TestPrometheusMetrics(t *testing.T) {
	suffix := "-" + strconv.FormatUint(prometheusMetricsTestSeq.Add(1), 10)
	id := "r8-cloudflare-dot\"\\\n" + suffix
	outcomes := getVarMap("lua", id, "upstream")
	outcomes.Add("provider_timeout", 7)
	outcomes.Add("canceled", 5)
	outcomes.Add("private-query-name.example", 99)
	getVarInt("provider", id, "exchange_duration_us").Add(1500)
	getVarInt("provider", id, "exchanges").Add(3)
	getVarMap("provider", id, "abandoned").Add("deadline", 2)
	getVarMap("provider", id, "abandoned").Add("private-reason", 9)
	getVarInt("provider", id, "policy_repeat_calls").Add(1)
	getVarMap("lua", id, "ede_codes").Add("29", 3)
	getVarMap("cache", id, "reject").Add("admission-opt-duplicate", 4)
	getVarMap("cache", "backend", "wire_reject").Add("memory", 2)
	getVarInt("listener", id, "query").Add(10)
	getVarMap("listener", id, "response").Add("SERVFAIL", 1)
	_, network, err := net.ParseCIDR("127.0.0.1/32")
	require.NoError(t, err)
	s, err := NewAdminListener("r8", "127.0.0.1:0", AdminListenerOptions{ListenOptions: ListenOptions{AllowedNet: []*net.IPNet{network}}})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	s.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "text/plain; version=0.0.4; charset=utf-8", w.Header().Get("Content-Type"))
	body := w.Body.String()
	label := `r8-cloudflare-dot\"\\\n` + suffix
	require.Contains(t, body, `routedns_upstream_outcomes_total{group="`+label+`",reason="provider_timeout"} 7`)
	require.Contains(t, body, `routedns_upstream_outcomes_total{group="`+label+`",reason="timeout"} 0`)
	require.Contains(t, body, `routedns_upstream_outcomes_total{group="`+label+`",reason="canceled"} 5`)
	require.Contains(t, body, `routedns_provider_exchange_duration_microseconds_total{provider="`+label+`"} 1500`)
	require.Contains(t, body, `routedns_provider_exchanges_total{provider="`+label+`"} 3`)
	require.Contains(t, body, `routedns_provider_abandoned_total{provider="`+label+`",reason="canceled"} 0`)
	require.Contains(t, body, `routedns_provider_abandoned_total{provider="`+label+`",reason="deadline"} 2`)
	require.Contains(t, body, `routedns_provider_policy_repeat_calls_total{provider="`+label+`"} 1`)
	require.Contains(t, body, `routedns_upstream_ede_total{group="`+label+`",ede="29"} 3`)
	require.Contains(t, body, `routedns_cache_reject_total{group="`+label+`",reason="admission-opt-duplicate"} 4`)
	require.Contains(t, body, `routedns_cache_backend_wire_reject_total{backend="memory"} `)
	require.Contains(t, body, `routedns_dns_queries_total{listener="`+label+`"} 10`)
	require.Contains(t, body, `routedns_dns_responses_total{listener="`+label+`",rcode="SERVFAIL"} 1`)
	require.NotContains(t, body, "private-query-name.example")
	require.NotContains(t, body, "private-reason")
	require.NotContains(t, body, "memstats")
	req.RemoteAddr = "192.0.2.1:1234"
	w = httptest.NewRecorder()
	s.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Method = http.MethodPost
	w = httptest.NewRecorder()
	s.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusMethodNotAllowed, w.Code)
	req.Method = http.MethodGet
	req.URL.Path = "/routedns/vars"
	w = httptest.NewRecorder()
	s.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "private-query-name.example")
}
