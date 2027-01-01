//go:build !nolua && (amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x)

package rdns

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func luaUpstreamMetricKeys() []string {
	return []string{
		luaUpstreamMalformedOPT,
		luaUpstreamTimeout,
		luaUpstreamCanceled,
		luaUpstreamError,
		luaUpstreamNilResponse,
		luaUpstreamEDEUnknown,
	}
}

// Native upstream outcomes are counted under fixed keys for both call paths.
func TestLuaUpstreamOutcomes(t *testing.T) {
	opt := func(option ...dns.EDNS0) *dns.OPT {
		return &dns.OPT{
			Hdr:    dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232},
			Option: option,
		}
	}
	cases := []struct {
		name    string
		reply   func() (*dns.Msg, error)
		wantErr string // sequential reports it to Lua, batch omits the reply
		wantNil bool
		wantKey string
	}{
		{
			name:    "malformed-opt",
			reply:   func() (*dns.Msg, error) { return &dns.Msg{Extra: []dns.RR{opt(), opt()}}, nil },
			wantErr: "invalid upstream OPT",
			wantNil: true,
			wantKey: luaUpstreamMalformedOPT,
		},
		{
			name:    "upstream-error",
			reply:   func() (*dns.Msg, error) { return nil, errors.New("upstream boom") },
			wantErr: "upstream boom",
			wantNil: true,
			wantKey: luaUpstreamError,
		},
		{
			name:    "nil-response",
			reply:   func() (*dns.Msg, error) { return nil, nil },
			wantNil: true,
			wantKey: luaUpstreamNilResponse,
		},
		{
			name: "ede-unknown",
			reply: func() (*dns.Msg, error) {
				return &dns.Msg{Extra: []dns.RR{opt(&dns.EDNS0_EDE{InfoCode: 65535})}}, nil
			},
			wantKey: luaUpstreamEDEUnknown,
		},
		{
			name: "ede-known",
			reply: func() (*dns.Msg, error) {
				return &dns.Msg{Extra: []dns.RR{opt(&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked})}}, nil
			},
		},
		{
			name: "clean",
			reply: func() (*dns.Msg, error) {
				a := new(dns.Msg)
				a.SetReply(new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
				return a, nil
			},
		},
	}
	for _, tc := range cases {
		for _, mode := range []string{"sequential", "batch"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				script := `function Resolve(q, ci) return Resolvers[1]:resolve(q, ci) end`
				if mode == "batch" {
					script = `function Resolve(q, ci) local a = ResolveBatch({Resolvers[1]}, q, ci); return a[1], nil end`
				}
				upstream := &TestResolver{ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
					return tc.reply()
				}}
				r, err := NewLua("outcome-"+tc.name+"-"+mode, LuaOptions{Script: script}, upstream)
				require.NoError(t, err)
				before := make(map[string]int64, len(luaUpstreamMetricKeys()))
				for _, key := range luaUpstreamMetricKeys() {
					before[key] = metricValue(r.metrics.outcomes, key)
				}

				q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
				answer, err := r.Resolve(q, ClientInfo{})
				if mode == "sequential" && tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
				} else {
					require.NoError(t, err)
				}
				if tc.wantNil {
					require.Nil(t, answer)
				} else {
					require.NotNil(t, answer)
				}
				for _, key := range luaUpstreamMetricKeys() {
					want := before[key]
					if key == tc.wantKey {
						want++
					}
					require.Equal(t, want, metricValue(r.metrics.outcomes, key), "metric %s", key)
				}
			})
		}
	}
}

// A sequential upstream call that outlives the script timeout must not hold the
// query past the deadline, and the abandoned call still gets to finish.
func TestLuaTimeoutBoundsSequentialUpstream(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	finished := make(chan struct{})
	upstream := &TestResolver{ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
		<-release
		close(finished)
		return new(dns.Msg), nil
	}}
	r, err := NewLua("timeout-sequential", LuaOptions{
		Timeout: 100 * time.Millisecond,
		Script:  `function Resolve(q, ci) return Resolvers[1]:resolve(q, ci) end`,
	}, upstream)
	require.NoError(t, err)
	beforeTimeout := metricValue(r.metrics.outcomes, luaUpstreamTimeout)

	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	done := make(chan error, 1)
	go func() {
		_, err := r.Resolve(q, ClientInfo{})
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "context deadline exceeded")
	case <-time.After(2 * time.Second):
		t.Fatal("Lua Resolve did not return at the script timeout")
	}
	require.Equal(t, beforeTimeout+1, metricValue(r.metrics.outcomes, luaUpstreamTimeout))
	require.Equal(t, 1, upstream.HitCount())

	unblock()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("abandoned upstream call did not finish")
	}
}

// Batch waits no longer than the timeout for a slow resolver, even when
// another resolver has already answered.
func TestLuaTimeoutBoundsBatchUpstream(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	finished := make(chan struct{})
	slow := &TestResolver{ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
		<-release
		close(finished)
		return new(dns.Msg), nil
	}}
	fast := &TestResolver{ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
		return new(dns.Msg), nil
	}}
	r, err := NewLua("timeout-batch", LuaOptions{
		Timeout: 100 * time.Millisecond,
		Script:  `function Resolve(q, ci) local a = ResolveBatch({Resolvers[1], Resolvers[2]}, q, ci); return a[1], nil end`,
	}, slow, fast)
	require.NoError(t, err)
	beforeTimeout := metricValue(r.metrics.outcomes, luaUpstreamTimeout)

	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	done := make(chan error, 1)
	go func() {
		_, err := r.Resolve(q, ClientInfo{})
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "context deadline exceeded")
	case <-time.After(2 * time.Second):
		t.Fatal("Lua Resolve did not return at the script timeout")
	}
	require.Equal(t, beforeTimeout+1, metricValue(r.metrics.outcomes, luaUpstreamTimeout))

	unblock()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("abandoned batch upstream call did not finish")
	}
}

// Batch keeps resolver order and gives each resolver its own query copy.
func TestLuaBatchPreservesOrderAndCopies(t *testing.T) {
	release := make(chan struct{})
	secondDone := make(chan struct{})
	var (
		mu   sync.Mutex
		reqs = make(map[int]*dns.Msg)
	)
	reply := func(q *dns.Msg, last byte) *dns.Msg {
		a := new(dns.Msg)
		a.SetReply(q)
		a.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, last),
		}}
		return a
	}
	first := &TestResolver{ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		mu.Lock()
		reqs[1] = q
		mu.Unlock()
		<-release
		return reply(q, 1), nil
	}}
	second := &TestResolver{ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		mu.Lock()
		reqs[2] = q
		mu.Unlock()
		close(secondDone)
		return reply(q, 2), nil
	}}
	r, err := NewLua("batch-order", LuaOptions{
		Timeout: 2 * time.Second,
		Script: `
function Resolve(q, ci)
	local a = ResolveBatch({Resolvers[1], Resolvers[2]}, q, ci)
	if a[1] == nil or a[2] == nil then return nil, Error.new("missing batch answer") end
	local first = a[1].answer[1].a
	local second = a[2].answer[1].a
	if first ~= "192.0.2.1" or second ~= "192.0.2.2" then
		return nil, Error.new("wrong order: " .. tostring(first) .. "," .. tostring(second))
	end
	return a[1], nil
end`,
	}, first, second)
	require.NoError(t, err)

	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	done := make(chan error, 1)
	var answer *dns.Msg
	go func() {
		var err error
		answer, err = r.Resolve(q, ClientInfo{})
		done <- err
	}()
	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("second resolver was not called")
	}
	close(release)
	require.NoError(t, <-done)
	require.NotNil(t, answer)

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, reqs, 1)
	require.Contains(t, reqs, 2)
	require.True(t, reqs[1] != reqs[2], "resolvers shared a query message")
	require.True(t, reqs[1] != q && reqs[2] != q, "resolver received the caller's message")
}

func TestLuaUpstreamErrorClassification(t *testing.T) {
	m := newLuaUpstreamMetrics("error-classification-r7")
	for _, tc := range []struct {
		err error
		key string
	}{
		{QueryTimeoutError{}, luaUpstreamProviderTimeout},
		{errInvalidOPT, luaUpstreamMalformedOPT},
		{errTrailingData, luaUpstreamTrailingData},
		{errMalformedWire, luaUpstreamMalformedWire},
	} {
		before := metricValue(m.outcomes, tc.key)
		_, err := luaUpstreamResult(m, nil, tc.err)
		require.ErrorIs(t, err, tc.err)
		require.Equal(t, before+1, metricValue(m.outcomes, tc.key))
	}
	msg := &dns.Msg{Extra: []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}, Option: []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 29}, &dns.EDNS0_EDE{InfoCode: 31}, &dns.EDNS0_EDE{InfoCode: 35}, &dns.EDNS0_EDE{InfoCode: 65535}}}}}
	beforeEDE := make(map[string]int64, 4)
	for _, k := range []string{"29", "31", "35", "other"} {
		beforeEDE[k] = metricValue(m.edeCodes, k)
	}
	_, err := luaUpstreamResult(m, msg, nil)
	require.NoError(t, err)
	for _, k := range []string{"29", "31", "35", "other"} {
		require.Equal(t, beforeEDE[k]+1, metricValue(m.edeCodes, k))
	}
}
