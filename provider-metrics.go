package rdns

import (
	"context"
	"errors"
	"expvar"
	"time"
)

// Provider metrics are recorded at the leaf client boundary (Pipeline), below
// caches and policy groups. IDs are configured resolver IDs, so the Prometheus
// label cardinality is fixed by the configuration. Exchange duration starts
// before queueing and includes dial, replay, decode and question validation;
// only validated responses are recorded.
type providerMetrics struct {
	exchangeDurationUS *expvar.Int
	exchanges          *expvar.Int
	abandoned          *expvar.Map
}

func newProviderMetrics(id string) *providerMetrics {
	return &providerMetrics{
		exchangeDurationUS: getVarInt("provider", id, "exchange_duration_us"),
		exchanges:          getVarInt("provider", id, "exchanges"),
		abandoned:          getVarMap("provider", id, "abandoned"),
	}
}

func (m *providerMetrics) observeExchange(elapsed time.Duration) {
	m.exchangeDurationUS.Add(elapsed.Microseconds())
	m.exchanges.Add(1)
}

func (m *providerMetrics) abandon(err error) {
	reason := "canceled"
	if errors.Is(err, context.DeadlineExceeded) {
		reason = "deadline"
	}
	m.abandoned.Add(reason, 1)
}

func contextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// providerID resolves the leaf resolver ID below the wrappers used by the
// active Lua policy chain. It returns "" for opaque groups so a policy repeat
// call is not attributed to a guessed provider.
func providerID(r Resolver) string {
	switch r := r.(type) {
	case *Cache:
		return providerID(r.resolver)
	case *TruncateRetry:
		return providerID(r.resolver)
	case *requestDedup:
		return providerID(r.resolver)
	case *DNSClient:
		return r.id
	case *DoTClient:
		return r.id
	case *DTLSClient:
		return r.id
	case *DoHClient:
		return r.id
	case *DoQClient:
		return r.id
	case *ODoHClient:
		return r.id
	default:
		if p, ok := r.(interface{ providerID() string }); ok {
			return p.providerID()
		}
		return ""
	}
}
