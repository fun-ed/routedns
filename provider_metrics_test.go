package rdns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// pipelineTestResolver forwards to a Pipeline and reports the leaf provider
// ID that the Lua policy repeat tracker uses.
type pipelineTestResolver struct {
	pipeline *Pipeline
	provider string
}

func (r *pipelineTestResolver) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return r.ResolveContext(context.Background(), q, ci)
}

func (r *pipelineTestResolver) ResolveContext(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return r.pipeline.ResolveContext(ctx, q.Copy())
}

func (r *pipelineTestResolver) String() string     { return r.provider }
func (r *pipelineTestResolver) providerID() string { return r.provider }

// newProviderTestPipeline starts a loopback pipeline whose upstream answers
// with answer(q). A nil answer leaves the query unanswered.
func newProviderTestPipeline(t *testing.T, id string, timeout time.Duration, answer func(*dns.Msg) *dns.Msg) *Pipeline {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		conn := &dns.Conn{Conn: server}
		for {
			q, err := conn.ReadMsg()
			if err != nil {
				return
			}
			if answer == nil {
				continue
			}
			a := answer(q)
			if a == nil {
				continue
			}
			if err := conn.WriteMsg(a); err != nil {
				return
			}
		}
	}()
	p := NewPipeline(id, "localhost:53", testDialer(func(string) (*dns.Conn, error) {
		return &dns.Conn{Conn: client}, nil
	}), timeout, 0)
	return p
}

func TestProviderExchangeDurationExcludesCacheHits(t *testing.T) {
	const provider = "provider-exchange-test"
	p := newProviderTestPipeline(t, provider, time.Second, func(q *dns.Msg) *dns.Msg {
		time.Sleep(2 * time.Millisecond)
		a := new(dns.Msg)
		a.SetReply(q)
		a.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 1),
		}}
		return a
	})
	upstream := &pipelineTestResolver{pipeline: p, provider: provider}
	c := NewCache("provider-exchange-cache-test", upstream, CacheOptions{Backend: NewMemoryBackend(MemoryBackendOptions{})})

	beforeExchanges := p.provider.exchanges.Value()
	beforeDuration := p.provider.exchangeDurationUS.Value()
	q := testResponseQuery()
	_, err := c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.EqualValues(t, beforeExchanges+1, p.provider.exchanges.Value())
	require.GreaterOrEqual(t, p.provider.exchangeDurationUS.Value()-beforeDuration, int64(1000))

	// A cache hit never reaches the provider pipeline, so it adds no exchange
	// observation and cannot be double counted as provider time.
	_, err = c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.EqualValues(t, beforeExchanges+1, p.provider.exchanges.Value())

	second := new(dns.Msg).SetQuestion("second.example.", dns.TypeA)
	_, err = c.Resolve(second, ClientInfo{})
	require.NoError(t, err)
	require.EqualValues(t, beforeExchanges+2, p.provider.exchanges.Value())
}

func TestProviderExchangeRejectsWrongQuestion(t *testing.T) {
	const provider = "provider-exchange-wrong-question"
	p := newProviderTestPipeline(t, provider, time.Second, func(q *dns.Msg) *dns.Msg {
		a := new(dns.Msg)
		a.SetReply(q)
		a.Question = []dns.Question{{Name: "wrong.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
		return a
	})
	beforeExchanges := p.provider.exchanges.Value()
	beforeDuration := p.provider.exchangeDurationUS.Value()
	_, err := p.ResolveContext(context.Background(), testResponseQuery())
	require.Error(t, err)
	require.EqualValues(t, beforeExchanges, p.provider.exchanges.Value())
	require.EqualValues(t, beforeDuration, p.provider.exchangeDurationUS.Value())
}

func TestProviderExchangeDurationIncludesDial(t *testing.T) {
	const provider = "provider-exchange-dial"
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		conn := &dns.Conn{Conn: server}
		q, err := conn.ReadMsg()
		if err != nil {
			return
		}
		_ = conn.WriteMsg(new(dns.Msg).SetReply(q))
	}()
	p := NewPipeline(provider, "localhost:53", testDialer(func(string) (*dns.Conn, error) {
		time.Sleep(20 * time.Millisecond)
		return &dns.Conn{Conn: client}, nil
	}), time.Second, 0)
	beforeDuration := p.provider.exchangeDurationUS.Value()
	beforeExchanges := p.provider.exchanges.Value()
	_, err := p.ResolveContext(context.Background(), testResponseQuery())
	require.NoError(t, err)
	require.EqualValues(t, beforeExchanges+1, p.provider.exchanges.Value())
	require.GreaterOrEqual(t, p.provider.exchangeDurationUS.Value()-beforeDuration, int64(15000))
}

func TestProviderAbandonedMetrics(t *testing.T) {
	t.Run("pre-canceled is not an attempt", func(t *testing.T) {
		p := newProviderTestPipeline(t, "provider-abandoned-pre", time.Second, nil)
		beforeCanceled := metricValue(p.provider.abandoned, "canceled")
		beforeDeadline := metricValue(p.provider.abandoned, "deadline")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := p.ResolveContext(ctx, testResponseQuery())
		require.ErrorIs(t, err, context.Canceled)
		require.EqualValues(t, beforeCanceled, metricValue(p.provider.abandoned, "canceled"))
		require.EqualValues(t, beforeDeadline, metricValue(p.provider.abandoned, "deadline"))
	})

	t.Run("canceled after send", func(t *testing.T) {
		received := make(chan struct{}, 1)
		p := newProviderTestPipeline(t, "provider-abandoned-sent", time.Second, func(*dns.Msg) *dns.Msg {
			received <- struct{}{}
			return nil
		})
		beforeCanceled := metricValue(p.provider.abandoned, "canceled")
		beforeDeadline := metricValue(p.provider.abandoned, "deadline")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := p.ResolveContext(ctx, testResponseQuery())
			done <- err
		}()
		select {
		case <-received:
		case <-time.After(time.Second):
			t.Fatal("query did not reach upstream")
		}
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.EqualValues(t, beforeCanceled+1, metricValue(p.provider.abandoned, "canceled"))
		require.EqualValues(t, beforeDeadline, metricValue(p.provider.abandoned, "deadline"))
	})

	t.Run("deadline", func(t *testing.T) {
		p := newProviderTestPipeline(t, "provider-abandoned-deadline", time.Second, nil)
		beforeCanceled := metricValue(p.provider.abandoned, "canceled")
		beforeDeadline := metricValue(p.provider.abandoned, "deadline")
		beforeExchanges := p.provider.exchanges.Value()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := p.ResolveContext(ctx, testResponseQuery())
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.EqualValues(t, beforeCanceled, metricValue(p.provider.abandoned, "canceled"))
		require.EqualValues(t, beforeDeadline+1, metricValue(p.provider.abandoned, "deadline"))
		require.EqualValues(t, beforeExchanges, p.provider.exchanges.Value(), "abandoned attempts are not exchanges")
	})
}

func TestProviderAbandonedBeforeSend(t *testing.T) {
	const provider = "provider-abandoned-before-send"
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	var sent atomic.Int32
	go func() {
		conn := &dns.Conn{Conn: server}
		for {
			q, err := conn.ReadMsg()
			if err != nil {
				return
			}
			sent.Add(1)
			if err := conn.WriteMsg(new(dns.Msg).SetReply(q)); err != nil {
				return
			}
		}
	}()
	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	var once sync.Once
	p := NewPipeline(provider, "localhost:53", testDialer(func(string) (*dns.Conn, error) {
		once.Do(func() { close(dialStarted) })
		<-releaseDial
		return &dns.Conn{Conn: client}, nil
	}), time.Second, 0)

	beforeCanceled := metricValue(p.provider.abandoned, "canceled")
	beforeDeadline := metricValue(p.provider.abandoned, "deadline")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := p.ResolveContext(ctx, testResponseQuery())
		done <- err
	}()
	select {
	case <-dialStarted:
	case <-time.After(time.Second):
		t.Fatal("pipeline did not start dialing")
	}
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	require.EqualValues(t, beforeCanceled+1, metricValue(p.provider.abandoned, "canceled"))
	require.EqualValues(t, beforeDeadline, metricValue(p.provider.abandoned, "deadline"))
	close(releaseDial)

	sentinel := new(dns.Msg).SetQuestion("sentinel.example.", dns.TypeA)
	_, err := p.ResolveContext(context.Background(), sentinel)
	require.NoError(t, err)
	require.EqualValues(t, beforeCanceled+1, metricValue(p.provider.abandoned, "canceled"),
		"abandoned request must not be counted twice")
	require.EqualValues(t, 1, sent.Load(), "canceled query must not be sent")
}

// cancelingContext reports context.Canceled after the test flips the flag,
// while Done stays nil so the caller observes the writer's r.err path.
type cancelingContext struct {
	canceled atomic.Bool
}

func (c *cancelingContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *cancelingContext) Done() <-chan struct{}       { return nil }
func (c *cancelingContext) Err() error {
	if c.canceled.Load() {
		return context.Canceled
	}
	return nil
}
func (c *cancelingContext) Value(any) any { return nil }

func TestProviderAbandonedAddContextRaceCountsOnce(t *testing.T) {
	const provider = "provider-abandoned-add-race"
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	ctx := new(cancelingContext)
	p := NewPipeline(provider, "localhost:53", testDialer(func(string) (*dns.Conn, error) {
		ctx.canceled.Store(true)
		return &dns.Conn{Conn: client}, nil
	}), time.Second, 0)
	beforeCanceled := metricValue(p.provider.abandoned, "canceled")
	beforeExchanges := p.provider.exchanges.Value()
	_, err := p.ResolveContext(ctx, testResponseQuery())
	require.ErrorIs(t, err, context.Canceled)
	require.EqualValues(t, beforeCanceled+1, metricValue(p.provider.abandoned, "canceled"))
	require.EqualValues(t, beforeExchanges, p.provider.exchanges.Value())
}

func TestProviderIDUnwrapsActiveChain(t *testing.T) {
	dot := &DoTClient{id: "abw-cloudflare"}
	guard := NewTruncateRetry("abw-cloudflare-guard", dot, new(TestResolver), TruncateRetryOptions{})
	cache := &Cache{id: "abw-cloudflare-cache", resolver: guard}
	require.Equal(t, "abw-cloudflare", providerID(cache))
	require.Equal(t, "abw-cloudflare", providerID(guard))
	require.Equal(t, "abw-cloudflare", providerID(dot))
	require.Equal(t, "abw-cloudflare", providerID(NewRequestDedup("dedup", cache)))
	require.Equal(t, "", providerID(new(TestResolver)))
}
