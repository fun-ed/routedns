package rdns

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

var (
	_ ContextResolver = (*Cache)(nil)
	_ ContextResolver = (*TruncateRetry)(nil)
	_ ContextResolver = (*DNSClient)(nil)
	_ ContextResolver = (*DoTClient)(nil)
	_ ContextResolver = (*DTLSClient)(nil)
)

type contextFuncResolver struct {
	resolveFunc  func(context.Context, *dns.Msg, ClientInfo) (*dns.Msg, error)
	resolveCalls atomic.Int32
}

func (r *contextFuncResolver) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return r.ResolveContext(context.Background(), q, ci)
}

func (r *contextFuncResolver) ResolveContext(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	r.resolveCalls.Add(1)
	return r.resolveFunc(ctx, q, ci)
}

func (r *contextFuncResolver) String() string { return "contextFuncResolver()" }

func TestResolveWithContextDispatch(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "marker")
	q := testResponseQuery()

	var got any
	cr := &contextFuncResolver{resolveFunc: func(c context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		got = c.Value(key{})
		a := new(dns.Msg)
		a.SetReply(q)
		return a, nil
	}}
	a, err := resolveWithContext(ctx, cr, q, ClientInfo{})
	require.NoError(t, err)
	require.NotNil(t, a)
	require.Equal(t, "marker", got)
	require.EqualValues(t, 1, cr.resolveCalls.Load())

	legacy := new(TestResolver)
	a, err = resolveWithContext(ctx, legacy, q, ClientInfo{})
	require.NoError(t, err)
	require.NotNil(t, a)
	require.Equal(t, 1, legacy.HitCount())
}

func TestCacheContextCancellation(t *testing.T) {
	t.Run("pre-canceled", func(t *testing.T) {
		backend := &testCacheBackend{}
		upstream := &contextFuncResolver{resolveFunc: func(context.Context, *dns.Msg, ClientInfo) (*dns.Msg, error) {
			t.Fatal("upstream called with a canceled context")
			return nil, nil
		}}
		c := NewCache("ctx-cache-pre", upstream, CacheOptions{Backend: backend})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		a, err := c.ResolveContext(ctx, testResponseQuery(), ClientInfo{})
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, a)
		require.Zero(t, upstream.resolveCalls.Load())
		require.Empty(t, backend.stored)
	})

	t.Run("miss not admitted after cancellation", func(t *testing.T) {
		backend := &testCacheBackend{}
		ctx, cancel := context.WithCancel(context.Background())
		upstream := &contextFuncResolver{resolveFunc: func(_ context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			cancel()
			a := new(dns.Msg)
			a.SetReply(q)
			a.Answer = []dns.RR{testTTLRecord(60)}
			return a, nil
		}}
		c := NewCache("ctx-cache-miss", upstream, CacheOptions{Backend: backend})
		a, err := c.ResolveContext(ctx, testResponseQuery(), ClientInfo{})
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, a)
		require.EqualValues(t, 1, upstream.resolveCalls.Load())
		require.Empty(t, backend.stored)
	})

	t.Run("bypass forwards context", func(t *testing.T) {
		type key struct{}
		ctx := context.WithValue(context.Background(), key{}, "marker")
		var got any
		upstream := &contextFuncResolver{resolveFunc: func(c context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			got = c.Value(key{})
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		}}
		c := NewCache("ctx-cache-bypass", upstream, CacheOptions{Backend: &testCacheBackend{}})
		q := testResponseQuery()
		q.Question = append(q.Question, dns.Question{Name: "second.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
		a, err := c.ResolveContext(ctx, q, ClientInfo{})
		require.NoError(t, err)
		require.NotNil(t, a)
		require.Equal(t, "marker", got)
	})
}

func TestTruncateRetryContext(t *testing.T) {
	type key struct{}
	t.Run("pre-canceled", func(t *testing.T) {
		primary := &contextFuncResolver{resolveFunc: func(context.Context, *dns.Msg, ClientInfo) (*dns.Msg, error) {
			t.Fatal("primary called with a canceled context")
			return nil, nil
		}}
		retry := new(TestResolver)
		r := NewTruncateRetry("ctx-trunc-pre", primary, retry, TruncateRetryOptions{})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		a, err := r.ResolveContext(ctx, testResponseQuery(), ClientInfo{})
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, a)
		require.Zero(t, primary.resolveCalls.Load())
		require.Zero(t, retry.HitCount())
	})

	t.Run("forwards context to primary and retry", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), key{}, "marker")
		var got []any
		primary := &contextFuncResolver{resolveFunc: func(c context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			got = append(got, c.Value(key{}))
			a := new(dns.Msg)
			a.SetReply(q)
			a.Truncated = true
			return a, nil
		}}
		retry := &contextFuncResolver{resolveFunc: func(c context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			got = append(got, c.Value(key{}))
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		}}
		r := NewTruncateRetry("ctx-trunc-forward", primary, retry, TruncateRetryOptions{})
		a, err := r.ResolveContext(ctx, testResponseQuery(), ClientInfo{})
		require.NoError(t, err)
		require.NotNil(t, a)
		require.Equal(t, []any{"marker", "marker"}, got)
		require.EqualValues(t, 1, primary.resolveCalls.Load())
		require.EqualValues(t, 1, retry.resolveCalls.Load())
	})

	t.Run("canceled before fallback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		primary := &contextFuncResolver{resolveFunc: func(_ context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			cancel()
			a := new(dns.Msg)
			a.SetReply(q)
			a.Truncated = true
			return a, nil
		}}
		retry := new(TestResolver)
		r := NewTruncateRetry("ctx-trunc-cancel", primary, retry, TruncateRetryOptions{})
		a, err := r.ResolveContext(ctx, testResponseQuery(), ClientInfo{})
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, a)
		require.EqualValues(t, 1, primary.resolveCalls.Load())
		require.Zero(t, retry.HitCount())
	})
}

func TestPipelineContextPreCanceled(t *testing.T) {
	var dials atomic.Int32
	p := NewPipeline("ctx-pre", "localhost:53", testDialer(func(string) (*dns.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected dial")
	}), time.Second, 0)
	defer close(p.requests)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.ResolveContext(ctx, testResponseQuery())
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, dials.Load())
}

func TestPipelineContextCanceledDuringDialDoesNotSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var canceledReceived atomic.Int32
		u := &testUpstream{handler: func(conn, query int, q *dns.Msg) *dns.Msg {
			if qName(q) == "canceled.example." {
				canceledReceived.Add(1)
			}
			return nxdomain(q)
		}}
		var once sync.Once
		dialStarted := make(chan struct{})
		releaseDial := make(chan struct{})
		p := NewPipeline("ctx-dial", "localhost:53", testDialer(func(address string) (*dns.Conn, error) {
			once.Do(func() { close(dialStarted) })
			<-releaseDial
			return u.dial(address)
		}), time.Second, 0)
		defer u.stop(p)

		canceled := new(dns.Msg)
		canceled.SetQuestion("canceled.example.", dns.TypeA)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := p.ResolveContext(ctx, canceled)
			done <- err
		}()
		select {
		case <-dialStarted:
		case <-time.After(time.Second):
			t.Fatal("pipeline did not start dialing")
		}
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("ResolveContext did not return after cancellation")
		}
		close(releaseDial)

		sentinel := new(dns.Msg)
		sentinel.SetQuestion("sentinel.example.", dns.TypeA)
		_, err := p.ResolveContext(context.Background(), sentinel)
		require.NoError(t, err)
		require.Zero(t, canceledReceived.Load(), "cancelled query was sent after the dial completed")
		require.EqualValues(t, 1, u.dials.Load())
	})
}

func TestPipelineContextCancelDiscardsLateReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		firstReceived := make(chan struct{}, 1)
		sendLate := make(chan struct{})
		server, client := net.Pipe()
		t.Cleanup(func() { server.Close() })
		go func() {
			conn := &dns.Conn{Conn: server}
			first, err := conn.ReadMsg()
			if err != nil {
				return
			}
			firstReceived <- struct{}{}
			<-sendLate

			second, err := conn.ReadMsg()
			if err != nil {
				return
			}
			reply := new(dns.Msg)
			reply.SetReply(second)
			reply.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: second.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, 2),
			}}
			_ = conn.WriteMsg(reply)

			late := new(dns.Msg)
			late.SetReply(first)
			late.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: first.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, 1),
			}}
			_ = conn.WriteMsg(late)
		}()

		var dials atomic.Int32
		p := NewPipeline("ctx-late", "localhost:53", testDialer(func(string) (*dns.Conn, error) {
			dials.Add(1)
			return &dns.Conn{Conn: client}, nil
		}), time.Second, 0)
		defer func() {
			time.Sleep(time.Minute)
			close(p.requests)
		}()

		first := new(dns.Msg)
		first.SetQuestion("first.example.", dns.TypeA)
		ctx, cancel := context.WithCancel(context.Background())
		firstDone := make(chan error, 1)
		go func() {
			_, err := p.ResolveContext(ctx, first)
			firstDone <- err
		}()
		select {
		case <-firstReceived:
		case <-time.After(time.Second):
			t.Fatal("first query did not reach upstream")
		}
		cancel()
		select {
		case err := <-firstDone:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("ResolveContext did not return after cancellation")
		}
		p.inFlight.mu.Lock()
		require.Empty(t, p.inFlight.requests, "cancelled request was left in the queue")
		p.inFlight.mu.Unlock()

		close(sendLate)
		second := new(dns.Msg)
		second.SetQuestion("second.example.", dns.TypeA)
		a, err := p.ResolveContext(context.Background(), second)
		require.NoError(t, err)
		require.EqualValues(t, 1, dials.Load())
		require.Len(t, a.Answer, 1)
		require.Equal(t, "second.example.", a.Question[0].Name)
	})
}

func TestInFlightQueueContextCancellation(t *testing.T) {
	t.Run("add rejects canceled", func(t *testing.T) {
		var q inFlightQueue
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := newRequest(ctx, testResponseQuery())
		query, err := q.add(r)
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, query)
		require.True(t, r.abandoned)
		q.mu.Lock()
		require.Empty(t, q.requests)
		q.mu.Unlock()
	})

	t.Run("canceled before send frees id", func(t *testing.T) {
		var q inFlightQueue
		ctx, cancel := context.WithCancel(context.Background())
		r := newRequest(ctx, testResponseQuery())
		query, err := q.add(r)
		require.NoError(t, err)
		id := query.Id
		cancel()
		require.True(t, q.canceled(r))
		q.mu.Lock()
		_, held := q.requests[id]
		_, reserved := q.reserved[id]
		q.mu.Unlock()
		require.False(t, held, "canceled request still holds its transaction ID")
		require.False(t, reserved, "request that was never sent must not reserve its ID")
		require.Nil(t, q.get(id))
	})

	t.Run("sent cancel reserves id until late reply", func(t *testing.T) {
		q1 := testResponseQuery()
		q2 := testResponseQuery()
		q3 := testResponseQuery()
		forceDNSIDs(t, 0x4321, 0x4321, 0x4321)
		var q inFlightQueue
		ctx1, cancel1 := context.WithCancel(context.Background())
		r1 := newRequest(ctx1, q1)
		query1, err := q.add(r1)
		require.NoError(t, err)
		require.Equal(t, uint16(0x4321), query1.Id)
		require.False(t, q.canceled(r1), "query should be sendable before cancellation")
		cancel1()
		require.True(t, q.canceled(r1))
		q.mu.Lock()
		require.Empty(t, q.requests)
		_, reserved := q.reserved[query1.Id]
		q.mu.Unlock()
		require.True(t, reserved, "sent canceled request must keep its ID reserved")

		// An unrelated request is unaffected and gets a different ID even though
		// the forced ID source asks for the reserved one again.
		r2 := newRequest(context.Background(), q2)
		query2, err := q.add(r2)
		require.NoError(t, err)
		require.NotEqual(t, query1.Id, query2.Id)

		// The late reply is dropped and releases the reservation without
		// touching the unrelated request.
		require.Nil(t, q.response(query1.Id))
		q.mu.Lock()
		require.Empty(t, q.reserved)
		_, active := q.requests[r2.id]
		q.mu.Unlock()
		require.True(t, active)
		require.Same(t, r2, q.response(r2.id))

		// The ID is reusable once the late reply has been consumed.
		r3 := newRequest(context.Background(), q3)
		query3, err := q.add(r3)
		require.NoError(t, err)
		require.Equal(t, query1.Id, query3.Id)
	})

	t.Run("drain clears reservations on disconnect", func(t *testing.T) {
		var q inFlightQueue
		ctx, cancel := context.WithCancel(context.Background())
		r := newRequest(ctx, testResponseQuery())
		_, err := q.add(r)
		require.NoError(t, err)
		require.False(t, q.canceled(r))
		cancel()
		require.True(t, q.canceled(r))
		q.mu.Lock()
		require.Len(t, q.reserved, 1)
		q.mu.Unlock()
		require.Empty(t, q.drain(nil, errors.New("closed")))
		q.mu.Lock()
		require.Empty(t, q.requests)
		require.Empty(t, q.reserved)
		q.mu.Unlock()
	})

	t.Run("full id space does not spin", func(t *testing.T) {
		forceDNSIDs(t, 0)
		var q inFlightQueue
		q.requests = make(map[uint16]*request, maxQueryIDs-1)
		for i := range maxQueryIDs - 1 {
			q.requests[uint16(i)] = nil
		}
		q.reserved = map[uint16]struct{}{uint16(maxQueryIDs - 1): {}}
		r := newRequest(context.Background(), new(dns.Msg))
		_, err := q.add(r)
		require.ErrorIs(t, err, errInFlightFull)

		// With one slot free the scan from 0 finds it and stops.
		delete(q.reserved, uint16(maxQueryIDs-1))
		delete(q.requests, uint16(maxQueryIDs-2))
		query, err := q.add(r)
		require.NoError(t, err)
		require.Equal(t, uint16(maxQueryIDs-2), query.Id)
	})

	t.Run("drain drops canceled", func(t *testing.T) {
		var q inFlightQueue
		ctx, cancel := context.WithCancel(context.Background())
		r := newRequest(ctx, testResponseQuery())
		_, err := q.add(r)
		require.NoError(t, err)
		cancel()
		pending := q.drain(nil, errors.New("closed"))
		require.Empty(t, pending)
		require.True(t, r.abandoned)
		q.mu.Lock()
		require.Empty(t, q.requests)
		q.mu.Unlock()
	})
}

func TestClientsContextPreCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q := testResponseQuery()

	dnsUDP, err := NewDNSClient("ctx-client-udp", "127.0.0.1:1", "udp", DNSClientOptions{QueryTimeout: time.Second})
	require.NoError(t, err)
	dnsTCP, err := NewDNSClient("ctx-client-tcp", "127.0.0.1:1", "tcp", DNSClientOptions{QueryTimeout: time.Second})
	require.NoError(t, err)
	dot, err := NewDoTClient("ctx-client-dot", "127.0.0.1:1", DoTClientOptions{QueryTimeout: time.Second})
	require.NoError(t, err)
	dtls, err := NewDTLSClient("ctx-client-dtls", "127.0.0.1:1", DTLSClientOptions{QueryTimeout: time.Second})
	require.NoError(t, err)

	clients := []struct {
		name     string
		resolver ContextResolver
		pipeline *Pipeline
	}{
		{"udp", dnsUDP, dnsUDP.pipeline},
		{"tcp", dnsTCP, dnsTCP.pipeline},
		{"dot", dot, dot.pipeline},
		{"dtls", dtls, dtls.pipeline},
	}
	defer func() {
		for _, c := range clients {
			close(c.pipeline.requests)
		}
	}()

	for _, c := range clients {
		t.Run(c.name, func(t *testing.T) {
			a, err := c.resolver.ResolveContext(ctx, q.Copy(), ClientInfo{})
			require.ErrorIs(t, err, context.Canceled)
			require.Nil(t, a)
		})
	}
}
