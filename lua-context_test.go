//go:build !nolua && (amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x)

package rdns

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

var _ ContextResolver = &Lua{}

// blockingContextResolver waits until its context is cancelled and reports
// when it has started and stopped.
type blockingContextResolver struct {
	started   chan struct{}
	stopped   chan struct{}
	startOnce sync.Once
	stopOnce  sync.Once
}

func newBlockingContextResolver() *blockingContextResolver {
	return &blockingContextResolver{
		started: make(chan struct{}),
		stopped: make(chan struct{}),
	}
}

func (r *blockingContextResolver) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return r.ResolveContext(context.Background(), q, ci)
}

func (r *blockingContextResolver) ResolveContext(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	r.startOnce.Do(func() { close(r.started) })
	<-ctx.Done()
	r.stopOnce.Do(func() { close(r.stopped) })
	return nil, ctx.Err()
}

func (r *blockingContextResolver) String() string { return "blockingContextResolver()" }

func TestLuaContextCancellationStopsUpstream(t *testing.T) {
	for _, mode := range []string{"sequential", "batch"} {
		t.Run(mode, func(t *testing.T) {
			upstream := newBlockingContextResolver()
			script := `function Resolve(q, ci) return Resolvers[1]:resolve(q, ci) end`
			if mode == "batch" {
				script = `function Resolve(q, ci) local a = ResolveBatch({Resolvers[1]}, q, ci); return a[1], nil end`
			}
			r, err := NewLua("ctx-timeout-"+mode, LuaOptions{
				Timeout: 100 * time.Millisecond,
				Script:  script,
			}, upstream)
			require.NoError(t, err)

			beforeTimeout := metricValue(r.metrics.outcomes, luaUpstreamTimeout)
			beforeCanceled := metricValue(r.metrics.outcomes, luaUpstreamCanceled)
			done := make(chan error, 1)
			go func() {
				_, err := r.Resolve(testResponseQuery(), ClientInfo{})
				done <- err
			}()
			select {
			case <-upstream.started:
			case <-time.After(2 * time.Second):
				t.Fatal("upstream was not called")
			}
			select {
			case err := <-done:
				require.ErrorContains(t, err, "context deadline exceeded")
			case <-time.After(2 * time.Second):
				t.Fatal("Lua Resolve did not return at the script timeout")
			}
			select {
			case <-upstream.stopped:
			case <-time.After(2 * time.Second):
				t.Fatal("context-aware upstream did not stop at the script timeout")
			}
			require.Equal(t, beforeTimeout+1, metricValue(r.metrics.outcomes, luaUpstreamTimeout))
			require.Equal(t, beforeCanceled, metricValue(r.metrics.outcomes, luaUpstreamCanceled))
		})
	}
}

func TestLuaResolveContextParentCancellation(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		timeout time.Duration
	}{
		{"configured timeout", "ctx-parent-timeout", 5 * time.Second},
		{"no timeout", "ctx-parent-none", -1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			upstream := newBlockingContextResolver()
			r, err := NewLua(test.id, LuaOptions{
				Timeout: test.timeout,
				Script:  `function Resolve(q, ci) return Resolvers[1]:resolve(q, ci) end`,
			}, upstream)
			require.NoError(t, err)

			beforeCanceled := metricValue(r.metrics.outcomes, luaUpstreamCanceled)
			beforeTimeout := metricValue(r.metrics.outcomes, luaUpstreamTimeout)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				_, err := r.ResolveContext(ctx, testResponseQuery(), ClientInfo{})
				done <- err
			}()
			select {
			case <-upstream.started:
			case <-time.After(2 * time.Second):
				t.Fatal("upstream was not called")
			}
			cancel()
			select {
			case err := <-done:
				require.ErrorContains(t, err, "context canceled")
			case <-time.After(2 * time.Second):
				t.Fatal("Lua ResolveContext did not return after parent cancellation")
			}
			select {
			case <-upstream.stopped:
			case <-time.After(2 * time.Second):
				t.Fatal("context-aware upstream did not stop after parent cancellation")
			}
			require.Equal(t, beforeCanceled+1, metricValue(r.metrics.outcomes, luaUpstreamCanceled))
			require.Equal(t, beforeTimeout, metricValue(r.metrics.outcomes, luaUpstreamTimeout))
		})
	}
}
