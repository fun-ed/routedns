package rdns

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestRequestDedup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ci ClientInfo
		r := &TestResolver{
			ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				return nil, nil
			},
		}

		g := NewRequestDedup("test-dedup", r)
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)

		// Send a batch of queries
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := g.Resolve(q, ci)
				require.NoError(t, err)
			}()
		}
		wg.Wait()

		// Only one request should have hit the resolver
		require.Equal(t, 1, r.HitCount())
	})
}

// Queries are only combined if they'd get the same answer.
func TestRequestDedupKey(t *testing.T) {
	query := func(modify func(q *dns.Msg)) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		modify(q)
		return q
	}
	ecs := func(family uint16, ip string, mask uint8) *dns.Msg {
		return query(func(q *dns.Msg) {
			q.SetEdns0(4096, false)
			q.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART},
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: mask, Address: net.ParseIP(ip)},
			}
		})
	}
	queries := []*dns.Msg{
		query(func(q *dns.Msg) {}),
		query(func(q *dns.Msg) { q.Question[0].Name = "example.org." }),
		query(func(q *dns.Msg) { q.Question[0].Qtype = dns.TypeAAAA }),
		query(func(q *dns.Msg) { q.Question[0].Qclass = dns.ClassCHAOS }),
		query(func(q *dns.Msg) { q.CheckingDisabled = true }),
		query(func(q *dns.Msg) { q.RecursionDesired = false }),
		query(func(q *dns.Msg) { q.SetEdns0(4096, true) }),
		ecs(1, "192.0.2.0", 24),
		ecs(1, "192.0.2.0", 25),
		ecs(1, "198.51.100.0", 24),
		ecs(2, "2001:db8::", 64),
		ecs(2, "2001:db8::", 65),
		ecs(2, "2001:db8:1::", 64),
		ecs(2, "2001:db8::1", 64),
	}

	synctest.Test(t, func(t *testing.T) {
		r := &TestResolver{
			ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				return nil, nil
			},
		}
		g := NewRequestDedup("test-dedup", r)

		// Send all of them twice, at the same time
		var wg sync.WaitGroup
		for range 2 {
			for _, q := range queries {
				wg.Go(func() { g.Resolve(q, ClientInfo{}) })
			}
		}
		wg.Wait()
		require.Equal(t, len(queries), r.HitCount())

		// Never combined with others, not even the same ones
		update := query(func(q *dns.Msg) { q.Opcode = dns.OpcodeUpdate })
		twoQuestions := query(func(q *dns.Msg) { q.Question = append(q.Question, q.Question[0]) })
		hits := r.HitCount()
		for _, q := range []*dns.Msg{queries[0], update, update, twoQuestions, twoQuestions} {
			wg.Go(func() { g.Resolve(q, ClientInfo{}) })
		}
		wg.Wait()
		require.Equal(t, hits+5, r.HitCount())
	})
}

func TestRequestDedupRestoresIdAndQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ci ClientInfo
		r := &TestResolver{
			ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				a := new(dns.Msg)
				a.SetReply(q)
				return a, nil
			},
		}
		g := NewRequestDedup("test-dedup", r)

		type result struct {
			a   *dns.Msg
			err error
		}
		c1, c2 := make(chan result, 1), make(chan result, 1)

		// Query 1: Id=100, mixed-case name
		q1 := new(dns.Msg)
		q1.SetQuestion("Example.COM.", dns.TypeA)
		q1.Id = 100
		go func() { a, err := g.Resolve(q1, ci); c1 <- result{a, err} }()
		synctest.Wait() // q1 is the leader, now blocked upstream

		// Query 2: Id=200, different case — must coalesce onto q1
		q2 := new(dns.Msg)
		q2.SetQuestion("example.com.", dns.TypeA)
		q2.Id = 200
		go func() { a, err := g.Resolve(q2, ci); c2 <- result{a, err} }()
		synctest.Wait() // q2 is parked on req.done

		// Only the leader hit upstream
		require.Equal(t, 1, r.HitCount())

		r1, r2 := <-c1, <-c2
		require.NoError(t, r1.err)
		require.NoError(t, r2.err)

		// Each caller gets its own transaction ID and Question section back
		require.Equal(t, uint16(100), r1.a.Id)
		require.Equal(t, "Example.COM.", r1.a.Question[0].Name)
		require.Equal(t, uint16(200), r2.a.Id)
		require.Equal(t, "example.com.", r2.a.Question[0].Name)
	})
}

func TestRequestDedupPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &TestResolver{
			ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				panic("failed")
			},
		}
		g := NewRequestDedup("test-dedup", r)
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)

		go func() {
			defer func() { recover() }() // like an HTTP server
			g.Resolve(q, ClientInfo{})
		}()
		synctest.Wait()

		// The second query waits for the first
		_, err := g.Resolve(q, ClientInfo{})
		require.Error(t, err)
		require.Equal(t, 1, r.HitCount())

		// Others are sent upstream again
		synctest.Wait()
		require.Panics(t, func() { g.Resolve(q, ClientInfo{}) })
	})
}

type requestDedupTestResult struct {
	a   *dns.Msg
	err error
}

func requestDedupTestQuery(id uint16, name string) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	q.Id = id
	return q
}

func requestDedupTestAnswer(q *dns.Msg, ip net.IP) *dns.Msg {
	a := new(dns.Msg)
	a.SetReply(q)
	a.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   ip,
	}}
	return a
}

// requestDedupContextWrapper is a context-aware resolver that hides a
// resolver behind resolveWithContext, like a wrapper around a legacy upstream.
type requestDedupContextWrapper struct {
	resolver Resolver
}

func (w *requestDedupContextWrapper) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return w.resolver.Resolve(q, ci)
}

func (w *requestDedupContextWrapper) ResolveContext(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return resolveWithContext(ctx, w.resolver, q, ci)
}

func (w *requestDedupContextWrapper) String() string { return w.resolver.String() }

func TestRequestDedupContextPreCanceled(t *testing.T) {
	upstream := &contextFuncResolver{resolveFunc: func(context.Context, *dns.Msg, ClientInfo) (*dns.Msg, error) {
		t.Fatal("upstream called with a canceled context")
		return nil, nil
	}}
	g := NewRequestDedup("test-dedup-ctx-pre", upstream)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a, err := g.ResolveContext(ctx, requestDedupTestQuery(1, "example.com."), ClientInfo{})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, a)
	require.Zero(t, upstream.resolveCalls.Load())
	g.mu.Lock()
	require.Empty(t, g.inflight)
	g.mu.Unlock()
}

func TestRequestDedupContextLeaderCanceledFollowerLives(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan context.Context, 1)
		release := make(chan struct{})
		upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			started <- ctx
			<-release
			return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 1)), nil
		}}
		g := NewRequestDedup("test-dedup-ctx-leader", upstream)

		ctx1, cancel1 := context.WithCancel(context.Background())
		leader := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(ctx1, requestDedupTestQuery(11, "example.com."), ClientInfo{})
			leader <- requestDedupTestResult{a: a, err: err}
		}()

		var workCtx context.Context
		select {
		case workCtx = <-started:
		case <-time.After(time.Second):
			t.Fatal("upstream not called")
		}

		follower := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(22, "example.com."), ClientInfo{})
			follower <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait() // follower is parked on the flight

		cancel1()
		select {
		case res := <-leader:
			require.ErrorIs(t, res.err, context.Canceled)
			require.Nil(t, res.a)
		case <-time.After(time.Second):
			t.Fatal("leader did not return after cancellation")
		}
		require.NoError(t, workCtx.Err(), "shared work was cancelled with the leader")

		close(release)
		select {
		case res := <-follower:
			require.NoError(t, res.err)
			require.NotNil(t, res.a)
			require.Equal(t, uint16(22), res.a.Id)
			require.Equal(t, "example.com.", res.a.Question[0].Name)
			require.Len(t, res.a.Answer, 1)
		case <-time.After(time.Second):
			t.Fatal("follower did not receive the answer")
		}
		require.EqualValues(t, 1, upstream.resolveCalls.Load())
		synctest.Wait()
		g.mu.Lock()
		require.Empty(t, g.inflight)
		g.mu.Unlock()
	})
}

func TestRequestDedupContextLastWaiterCancelsUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan context.Context, 1)
		observed := make(chan struct{})
		upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			started <- ctx
			<-ctx.Done()
			close(observed)
			return nil, ctx.Err()
		}}
		g := NewRequestDedup("test-dedup-ctx-last", upstream)

		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		results := make(chan requestDedupTestResult, 2)
		go func() {
			a, err := g.ResolveContext(ctx1, requestDedupTestQuery(1, "example.com."), ClientInfo{})
			results <- requestDedupTestResult{a: a, err: err}
		}()
		var workCtx context.Context
		select {
		case workCtx = <-started:
		case <-time.After(time.Second):
			t.Fatal("upstream not called")
		}
		go func() {
			a, err := g.ResolveContext(ctx2, requestDedupTestQuery(2, "example.com."), ClientInfo{})
			results <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait() // both callers are parked on the flight

		cancel1()
		res := <-results
		require.ErrorIs(t, res.err, context.Canceled)
		require.Nil(t, res.a)
		require.NoError(t, workCtx.Err(), "upstream cancelled while a waiter remains")

		cancel2()
		res = <-results
		require.ErrorIs(t, res.err, context.Canceled)
		require.Nil(t, res.a)
		select {
		case <-observed:
		case <-time.After(time.Second):
			t.Fatal("upstream did not observe cancellation")
		}
		require.ErrorIs(t, workCtx.Err(), context.Canceled)
		synctest.Wait() // the retiring flight is removed when its worker stops
		g.mu.Lock()
		require.Empty(t, g.inflight)
		g.mu.Unlock()
		require.EqualValues(t, 1, upstream.resolveCalls.Load())
	})
}

func TestRequestDedupContextNewFlightAfterCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type call struct {
			n   int
			ctx context.Context
		}
		started := make(chan call, 2)
		release1 := make(chan struct{})
		release2 := make(chan struct{})
		upstream := &contextFuncResolver{}
		upstream.resolveFunc = func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			n := int(upstream.resolveCalls.Load())
			started <- call{n: n, ctx: ctx}
			if n == 1 {
				<-release1
				return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 1)), nil
			}
			<-release2
			return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 2)), nil
		}
		g := NewRequestDedup("test-dedup-ctx-new", upstream)
		key := lruKeyFromQuery(requestDedupTestQuery(0, "example.com."))

		ctx1, cancel1 := context.WithCancel(context.Background())
		first := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(ctx1, requestDedupTestQuery(1, "example.com."), ClientInfo{})
			first <- requestDedupTestResult{a: a, err: err}
		}()
		c1 := <-started
		require.Equal(t, 1, c1.n)
		g.mu.Lock()
		req1 := g.inflight[key]
		g.mu.Unlock()
		require.NotNil(t, req1)

		cancel1()
		res1 := <-first
		require.ErrorIs(t, res1.err, context.Canceled)
		require.Nil(t, res1.a)
		require.ErrorIs(t, c1.ctx.Err(), context.Canceled, "last waiter should cancel the old work context")
		g.mu.Lock()
		require.Same(t, req1, g.inflight[key], "retiring flight kept its map slot")
		require.True(t, req1.retiring)
		g.mu.Unlock()
		require.EqualValues(t, 1, upstream.resolveCalls.Load())

		// A live caller waits for the retiring flight instead of starting a
		// duplicate while the old one is still blocked upstream.
		second := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(2, "example.com."), ClientInfo{})
			second <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait()
		require.EqualValues(t, 1, upstream.resolveCalls.Load(), "retiring slot allowed a duplicate flight")
		select {
		case res := <-second:
			t.Fatalf("caller returned while retired flight still blocked: %+v", res)
		default:
		}
		g.mu.Lock()
		require.Same(t, req1, g.inflight[key])
		g.mu.Unlock()

		// Let the cancelled old flight finish. The waiting caller retries into a
		// replacement flight rather than consuming the retired result.
		close(release1)
		c2 := <-started
		require.Equal(t, 2, c2.n)
		require.NoError(t, c2.ctx.Err())
		g.mu.Lock()
		req2 := g.inflight[key]
		g.mu.Unlock()
		require.NotNil(t, req2)
		require.NotSame(t, req1, req2)
		require.False(t, req2.retiring)

		third := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(3, "example.com."), ClientInfo{})
			third <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait() // third caller joined the replacement flight
		require.EqualValues(t, 2, upstream.resolveCalls.Load())

		close(release2)
		for _, tc := range []struct {
			ch chan requestDedupTestResult
			id uint16
		}{{second, 2}, {third, 3}} {
			res := <-tc.ch
			require.NoError(t, res.err)
			require.NotNil(t, res.a)
			require.Equal(t, tc.id, res.a.Id)
			require.Len(t, res.a.Answer, 1)
			require.Equal(t, "192.0.2.2", res.a.Answer[0].(*dns.A).A.String())
		}
		require.EqualValues(t, 2, upstream.resolveCalls.Load())
		synctest.Wait()
		g.mu.Lock()
		require.Empty(t, g.inflight)
		g.mu.Unlock()
	})
}

func TestRequestDedupContextCompletionRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for range 10 {
			started := make(chan context.Context, 1)
			release := make(chan struct{})
			upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
				started <- ctx
				<-release
				return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 7)), nil
			}}
			g := NewRequestDedup("test-dedup-ctx-race", upstream)
			ctx, cancel := context.WithCancel(context.Background())
			result := make(chan requestDedupTestResult, 1)
			go func() {
				a, err := g.ResolveContext(ctx, requestDedupTestQuery(7, "race.example."), ClientInfo{})
				result <- requestDedupTestResult{a: a, err: err}
			}()
			workCtx := <-started
			synctest.Wait()

			cancel()
			close(release)
			res := <-result
			if res.err != nil {
				require.ErrorIs(t, res.err, context.Canceled)
				require.Nil(t, res.a)
			} else {
				require.NotNil(t, res.a)
				require.Equal(t, uint16(7), res.a.Id)
			}
			synctest.Wait()
			require.ErrorIs(t, workCtx.Err(), context.Canceled)
			g.mu.Lock()
			require.Empty(t, g.inflight)
			g.mu.Unlock()

			// The next query starts a fresh flight and succeeds.
			sentinel, err := g.ResolveContext(context.Background(), requestDedupTestQuery(8, "race.example."), ClientInfo{})
			require.NoError(t, err)
			require.NotNil(t, sentinel)
			require.Equal(t, uint16(8), sentinel.Id)
			synctest.Wait()
		}
	})
}

func TestRequestDedupContextBypass(t *testing.T) {
	type key struct{}
	queries := []struct {
		name  string
		query func() *dns.Msg
	}{
		{"update", func() *dns.Msg {
			q := requestDedupTestQuery(1, "example.com.")
			q.Opcode = dns.OpcodeUpdate
			return q
		}},
		{"two-questions", func() *dns.Msg {
			q := requestDedupTestQuery(2, "example.com.")
			q.Question = append(q.Question, dns.Question{Name: "two.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
			return q
		}},
		{"zero-questions", func() *dns.Msg {
			return new(dns.Msg)
		}},
	}

	synctest.Test(t, func(t *testing.T) {
		for _, tc := range queries {
			entered := make(chan any, 1)
			upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
				entered <- ctx.Value(key{})
				<-ctx.Done()
				return nil, ctx.Err()
			}}
			g := NewRequestDedup("test-dedup-ctx-bypass", upstream)
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "marker"))
			result := make(chan requestDedupTestResult, 1)
			go func() {
				a, err := g.ResolveContext(ctx, tc.query(), ClientInfo{})
				result <- requestDedupTestResult{a: a, err: err}
			}()
			select {
			case got := <-entered:
				require.Equal(t, "marker", got, tc.name)
			case <-time.After(time.Second):
				t.Fatalf("%s: upstream was not called", tc.name)
			}
			cancel()
			select {
			case res := <-result:
				require.ErrorIs(t, res.err, context.Canceled, tc.name)
				require.Nil(t, res.a, tc.name)
			case <-time.After(time.Second):
				t.Fatalf("%s: ResolveContext did not return after cancellation", tc.name)
			}
			g.mu.Lock()
			require.Empty(t, g.inflight, tc.name)
			g.mu.Unlock()
			require.EqualValues(t, 1, upstream.resolveCalls.Load(), tc.name)
		}
	})
}

func TestRequestDedupContextPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type outcome struct {
			a        *dns.Msg
			err      error
			panicVal any
		}
		started := make(chan struct{}, 2)
		release := make(chan struct{})
		upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			started <- struct{}{}
			<-release
			panic("failed")
		}}
		g := NewRequestDedup("test-dedup-ctx-panic", upstream)

		leader := make(chan outcome, 1)
		go func() {
			var out outcome
			func() {
				defer func() { out.panicVal = recover() }()
				out.a, out.err = g.ResolveContext(context.Background(), requestDedupTestQuery(1, "example.com."), ClientInfo{})
			}()
			leader <- out
		}()
		<-started
		follower := make(chan outcome, 1)
		go func() {
			var out outcome
			func() {
				defer func() { out.panicVal = recover() }()
				out.a, out.err = g.ResolveContext(context.Background(), requestDedupTestQuery(2, "example.com."), ClientInfo{})
			}()
			follower <- out
		}()
		synctest.Wait() // follower joined the flight

		close(release)
		lo := <-leader
		require.Equal(t, "failed", lo.panicVal)
		require.Nil(t, lo.a)
		fo := <-follower
		require.Nil(t, fo.panicVal)
		require.ErrorIs(t, fo.err, errDedupFailed)
		require.Nil(t, fo.a)
		synctest.Wait()

		g.mu.Lock()
		require.Empty(t, g.inflight)
		g.mu.Unlock()

		// The next query gets a fresh flight and panics too.
		require.PanicsWithValue(t, "failed", func() {
			g.ResolveContext(context.Background(), requestDedupTestQuery(1, "example.com."), ClientInfo{})
		})
		synctest.Wait()
		require.EqualValues(t, 2, upstream.resolveCalls.Load())
	})
}

func TestRequestDedupLegacyCancelLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			entered <- struct{}{}
			<-release
			return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 1)), nil
		}}
		g := NewRequestDedup("test-dedup-legacy-cancel", upstream)

		ctx1, cancel1 := context.WithCancel(context.Background())
		leader := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(ctx1, requestDedupTestQuery(1, "example.com."), ClientInfo{})
			leader <- requestDedupTestResult{a: a, err: err}
		}()
		<-entered
		synctest.Wait()

		// A legacy upstream cannot be cancelled: the leader remains in the
		// upstream call rather than being abandoned in another goroutine.
		cancel1()
		synctest.Wait()
		select {
		case res := <-leader:
			t.Fatalf("legacy leader returned before upstream: %+v", res)
		default:
		}

		// A follower can still cancel on its own while the legacy call runs.
		ctx2, cancel2 := context.WithCancel(context.Background())
		follower := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(ctx2, requestDedupTestQuery(2, "example.com."), ClientInfo{})
			follower <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait() // follower joined
		cancel2()
		res2 := <-follower
		require.ErrorIs(t, res2.err, context.Canceled)
		require.Nil(t, res2.a)
		require.Equal(t, 1, upstream.HitCount())

		close(release)
		res1 := <-leader
		require.ErrorIs(t, res1.err, context.Canceled)
		require.Nil(t, res1.a)
		require.Equal(t, 1, upstream.HitCount())
		synctest.Wait()
		g.mu.Lock()
		require.Empty(t, g.inflight)
		g.mu.Unlock()
	})
}

func TestRequestDedupContextCopiesAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			started <- struct{}{}
			<-release
			return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 1)), nil
		}}
		g := NewRequestDedup("test-dedup-ctx-copy", upstream)
		results := make(chan requestDedupTestResult, 3)
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(1, "Example.COM."), ClientInfo{})
			results <- requestDedupTestResult{a: a, err: err}
		}()
		<-started
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(2, "example.com."), ClientInfo{})
			results <- requestDedupTestResult{a: a, err: err}
		}()
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(3, "example.com."), ClientInfo{})
			results <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait()
		close(release)

		got := make(map[uint16]requestDedupTestResult, 3)
		for range 3 {
			res := <-results
			require.NoError(t, res.err)
			require.NotNil(t, res.a)
			got[res.a.Id] = res
		}
		require.Equal(t, "Example.COM.", got[1].a.Question[0].Name)
		require.Equal(t, "example.com.", got[2].a.Question[0].Name)
		require.Equal(t, "example.com.", got[3].a.Question[0].Name)
		require.NotSame(t, got[1].a, got[2].a)
		require.NotSame(t, got[2].a, got[3].a)
		require.Equal(t, "192.0.2.1", got[1].a.Answer[0].(*dns.A).A.String())
		require.Equal(t, "192.0.2.1", got[2].a.Answer[0].(*dns.A).A.String())
		require.Equal(t, "192.0.2.1", got[3].a.Answer[0].(*dns.A).A.String())

		// Mutating one caller's answer does not change another's copy.
		mutated := got[2].a.Answer[0].(*dns.A)
		mutated.A = net.IPv4(192, 0, 2, 99)
		require.Equal(t, "192.0.2.1", got[3].a.Answer[0].(*dns.A).A.String())
		require.Equal(t, "192.0.2.1", got[1].a.Answer[0].(*dns.A).A.String())
		require.EqualValues(t, 1, upstream.resolveCalls.Load())
		synctest.Wait()
	})
}

func TestRequestDedupResolveUsesContextAwareUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			started <- struct{}{}
			<-release
			return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 1)), nil
		}}
		g := NewRequestDedup("test-dedup-resolve", upstream)
		results := make(chan requestDedupTestResult, 2)
		go func() {
			a, err := g.Resolve(requestDedupTestQuery(1, "example.com."), ClientInfo{})
			results <- requestDedupTestResult{a: a, err: err}
		}()
		<-started
		go func() {
			a, err := g.Resolve(requestDedupTestQuery(2, "example.com."), ClientInfo{})
			results <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait()
		close(release)
		ids := map[uint16]bool{}
		for range 2 {
			res := <-results
			require.NoError(t, res.err)
			require.NotNil(t, res.a)
			ids[res.a.Id] = true
		}
		require.True(t, ids[1] && ids[2])
		require.EqualValues(t, 1, upstream.resolveCalls.Load())
		synctest.Wait()
	})
}

func TestRequestDedupContextRetiringWithLegacyWrapper(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 2)
		release1 := make(chan struct{})
		release2 := make(chan struct{})
		legacy := &TestResolver{}
		legacy.ResolveFunc = func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			n := legacy.HitCount()
			started <- struct{}{}
			if n == 1 {
				<-release1
				return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 1)), nil
			}
			<-release2
			return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 2)), nil
		}
		upstream := &requestDedupContextWrapper{resolver: legacy}
		g := NewRequestDedup("test-dedup-ctx-retiring", upstream)
		key := lruKeyFromQuery(requestDedupTestQuery(0, "example.com."))

		ctx1, cancel1 := context.WithCancel(context.Background())
		first := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(ctx1, requestDedupTestQuery(1, "example.com."), ClientInfo{})
			first <- requestDedupTestResult{a: a, err: err}
		}()
		<-started
		g.mu.Lock()
		req1 := g.inflight[key]
		g.mu.Unlock()
		require.NotNil(t, req1)

		cancel1()
		res1 := <-first
		require.ErrorIs(t, res1.err, context.Canceled)
		require.Nil(t, res1.a)
		g.mu.Lock()
		require.Same(t, req1, g.inflight[key], "retiring flight kept its slot")
		require.True(t, req1.retiring)
		g.mu.Unlock()
		require.Equal(t, 1, legacy.HitCount())

		// The wrapper hides the legacy resolver, which ignores cancellation, so
		// the retiring slot stays until that call returns.
		ctx2, cancel2 := context.WithCancel(context.Background())
		waiting := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(ctx2, requestDedupTestQuery(2, "example.com."), ClientInfo{})
			waiting <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait()
		require.Equal(t, 1, legacy.HitCount(), "retiring slot allowed a duplicate legacy call")
		select {
		case res := <-waiting:
			t.Fatalf("caller returned while retired legacy call still blocked: %+v", res)
		default:
		}

		// Cancelling while waiting for the retired flight returns promptly.
		cancel2()
		res2 := <-waiting
		require.ErrorIs(t, res2.err, context.Canceled)
		require.Nil(t, res2.a)
		g.mu.Lock()
		require.Same(t, req1, g.inflight[key])
		g.mu.Unlock()
		require.Equal(t, 1, legacy.HitCount())

		// Live callers wait for the old call to stop, then share one replacement.
		r3 := make(chan requestDedupTestResult, 1)
		r4 := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(3, "example.com."), ClientInfo{})
			r3 <- requestDedupTestResult{a: a, err: err}
		}()
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(4, "example.com."), ClientInfo{})
			r4 <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait()
		require.Equal(t, 1, legacy.HitCount())

		close(release1)
		<-started // replacement legacy call begins
		g.mu.Lock()
		req2 := g.inflight[key]
		g.mu.Unlock()
		require.NotNil(t, req2)
		require.NotSame(t, req1, req2)
		require.False(t, req2.retiring)
		require.Equal(t, 2, legacy.HitCount())

		synctest.Wait()
		g.mu.Lock()
		require.Equal(t, 2, req2.waiters, "both live callers joined replacement")
		g.mu.Unlock()
		close(release2)
		for _, tc := range []struct {
			ch chan requestDedupTestResult
			id uint16
		}{{r3, 3}, {r4, 4}} {
			res := <-tc.ch
			require.NoError(t, res.err)
			require.NotNil(t, res.a)
			require.Equal(t, tc.id, res.a.Id)
			require.Equal(t, "192.0.2.2", res.a.Answer[0].(*dns.A).A.String())
		}
		require.Equal(t, 2, legacy.HitCount())
		synctest.Wait()
		g.mu.Lock()
		require.Empty(t, g.inflight)
		g.mu.Unlock()
	})
}

func TestRequestDedupContextOwnsQueryAndClientInfo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan context.Context, 1)
		gate := make(chan struct{})
		type observed struct {
			name string
			ip   string
		}
		seen := make(chan observed, 1)
		upstream := &contextFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			started <- ctx
			<-gate
			seen <- observed{name: q.Question[0].Name, ip: ci.SourceIP.String()}
			return requestDedupTestAnswer(q, net.IPv4(192, 0, 2, 1)), nil
		}}
		g := NewRequestDedup("test-dedup-ctx-owned", upstream)

		q1 := requestDedupTestQuery(1, "example.com.")
		ci1 := ClientInfo{SourceIP: net.IP{192, 0, 2, 1}, Listener: "listener1"}
		ctx1, cancel1 := context.WithCancel(context.Background())
		leader := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(ctx1, q1, ci1)
			leader <- requestDedupTestResult{a: a, err: err}
		}()
		workCtx := <-started

		follower := make(chan requestDedupTestResult, 1)
		go func() {
			a, err := g.ResolveContext(context.Background(), requestDedupTestQuery(22, "example.com."), ClientInfo{})
			follower <- requestDedupTestResult{a: a, err: err}
		}()
		synctest.Wait()

		cancel1()
		res := <-leader
		require.ErrorIs(t, res.err, context.Canceled)
		require.Nil(t, res.a)
		require.NoError(t, workCtx.Err(), "shared work cancelled while follower lives")

		// The caller owns q1 and ci1 again now that its call has returned.
		q1.Question[0].Name = "mutated.example."
		q1.Id = 99
		ci1.SourceIP[0] = 203

		close(gate)
		f := <-follower
		require.NoError(t, f.err)
		require.NotNil(t, f.a)
		require.Equal(t, uint16(22), f.a.Id)
		require.Equal(t, "example.com.", f.a.Question[0].Name)
		require.Equal(t, "example.com.", f.a.Answer[0].Header().Name)
		obs := <-seen
		require.Equal(t, "example.com.", obs.name, "upstream saw a mutated caller query")
		require.Equal(t, "192.0.2.1", obs.ip, "upstream saw a mutated caller SourceIP")
		require.EqualValues(t, 1, upstream.resolveCalls.Load())
		synctest.Wait()
		g.mu.Lock()
		require.Empty(t, g.inflight)
		g.mu.Unlock()
	})
}
