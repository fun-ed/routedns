//go:build !nolua && (amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x)

package rdns

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestLuaPolicyRepeatCallsPerEvaluation(t *testing.T) {
	for _, mode := range []string{"sequential", "batch"} {
		t.Run(mode, func(t *testing.T) {
			provider := "provider-lua-repeat-" + mode
			p := newProviderTestPipeline(t, provider, time.Second, func(q *dns.Msg) *dns.Msg {
				return new(dns.Msg).SetReply(q)
			})
			script := `function Resolve(q, ci)
				local a, err = Resolvers[1]:resolve(q, ci)
				if err ~= nil then return nil, err end
				return Resolvers[1]:resolve(q, ci)
			end`
			if mode == "batch" {
				script = `function Resolve(q, ci)
					local a = ResolveBatch({Resolvers[1], Resolvers[1]}, q, ci)
					return a[1], nil
				end`
			}
			r, err := NewLua("lua-retry-"+mode, LuaOptions{Script: script},
				&pipelineTestResolver{pipeline: p, provider: provider})
			require.NoError(t, err)

			repeat := getVarInt("provider", provider, "policy_repeat_calls")
			beforeRepeat := repeat.Value()
			beforeExchanges := p.provider.exchanges.Value()
			_, err = r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			require.EqualValues(t, beforeRepeat+1, repeat.Value(),
				"second call to the same provider is a policy repeat call")
			require.EqualValues(t, beforeExchanges+2, p.provider.exchanges.Value())

			// The repeat counter is per Lua evaluation, not global.
			_, err = r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			require.EqualValues(t, beforeRepeat+2, repeat.Value())
			require.EqualValues(t, beforeExchanges+4, p.provider.exchanges.Value())
		})
	}
}

func TestLuaCancellationProviderMetrics(t *testing.T) {
	t.Run("parent cancellation", func(t *testing.T) {
		const provider = "provider-lua-cancel-test"
		received := make(chan struct{}, 1)
		p := newProviderTestPipeline(t, provider, time.Second, func(*dns.Msg) *dns.Msg {
			received <- struct{}{}
			return nil
		})
		r, err := NewLua("lua-cancel-metrics", LuaOptions{
			Timeout: -1,
			Script:  `function Resolve(q, ci) return Resolvers[1]:resolve(q, ci) end`,
		}, &pipelineTestResolver{pipeline: p, provider: provider})
		require.NoError(t, err)

		beforeCanceledOutcome := metricValue(r.metrics.outcomes, luaUpstreamCanceled)
		beforeTimeoutOutcome := metricValue(r.metrics.outcomes, luaUpstreamTimeout)
		beforeAbandonedCanceled := metricValue(p.provider.abandoned, "canceled")
		beforeAbandonedDeadline := metricValue(p.provider.abandoned, "deadline")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := r.ResolveContext(ctx, testResponseQuery(), ClientInfo{})
			done <- err
		}()
		select {
		case <-received:
		case <-time.After(time.Second):
			t.Fatal("query did not reach upstream")
		}
		cancel()
		require.ErrorContains(t, <-done, "context canceled")
		require.EqualValues(t, beforeCanceledOutcome+1, metricValue(r.metrics.outcomes, luaUpstreamCanceled))
		require.EqualValues(t, beforeTimeoutOutcome, metricValue(r.metrics.outcomes, luaUpstreamTimeout))
		require.Eventually(t, func() bool {
			return metricValue(p.provider.abandoned, "canceled") == beforeAbandonedCanceled+1
		}, time.Second, 10*time.Millisecond)
		require.EqualValues(t, beforeAbandonedDeadline, metricValue(p.provider.abandoned, "deadline"))
	})

	t.Run("lua deadline", func(t *testing.T) {
		const provider = "provider-lua-deadline-test"
		p := newProviderTestPipeline(t, provider, time.Second, nil)
		r, err := NewLua("lua-deadline-metrics", LuaOptions{
			Timeout: 50 * time.Millisecond,
			Script:  `function Resolve(q, ci) return Resolvers[1]:resolve(q, ci) end`,
		}, &pipelineTestResolver{pipeline: p, provider: provider})
		require.NoError(t, err)

		beforeTimeoutOutcome := metricValue(r.metrics.outcomes, luaUpstreamTimeout)
		beforeCanceledOutcome := metricValue(r.metrics.outcomes, luaUpstreamCanceled)
		beforeAbandonedCanceled := metricValue(p.provider.abandoned, "canceled")
		beforeAbandonedDeadline := metricValue(p.provider.abandoned, "deadline")
		_, err = r.Resolve(testResponseQuery(), ClientInfo{})
		require.ErrorContains(t, err, "context deadline exceeded")
		require.EqualValues(t, beforeTimeoutOutcome+1, metricValue(r.metrics.outcomes, luaUpstreamTimeout))
		require.EqualValues(t, beforeCanceledOutcome, metricValue(r.metrics.outcomes, luaUpstreamCanceled))
		require.Eventually(t, func() bool {
			return metricValue(p.provider.abandoned, "deadline") == beforeAbandonedDeadline+1
		}, time.Second, 10*time.Millisecond)
		require.EqualValues(t, beforeAbandonedCanceled, metricValue(p.provider.abandoned, "canceled"))
	})
}
