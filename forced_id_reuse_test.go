package rdns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// forceDNSIDs makes dns.Id return ids in order, then count up from the last one,
// so tests can force collisions without getting stuck on a single ID.
func forceDNSIDs(t *testing.T, ids ...uint16) {
	t.Helper()
	original := dns.Id
	var calls atomic.Int32
	dns.Id = func() uint16 {
		n := int(calls.Add(1)) - 1
		if n < len(ids) {
			return ids[n]
		}
		return ids[len(ids)-1] + uint16(n-len(ids)+1)
	}
	t.Cleanup(func() { dns.Id = original })
}

func answerWithIP(q *dns.Msg, ip net.IP) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(q)
	resp.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   ip,
	}}
	return resp
}

// A canceled query forces the next query to reuse its upstream ID. The late
// reply for the canceled query must be dropped instead of satisfying a new
// query, while an unrelated query keeps working.
func TestPipelineCancellationForcedIDReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := new(dns.Msg)
		first.SetQuestion("same.example.", dns.TypeA)
		first.Id = 1
		second := new(dns.Msg)
		second.SetQuestion("same.example.", dns.TypeA)
		second.Id = 2
		third := new(dns.Msg)
		third.SetQuestion("other.example.", dns.TypeA)
		third.Id = 3
		forceDNSIDs(t, 0x1234, 0x1234, 0x1234)

		firstReceived := make(chan struct{}, 1)
		sendLate := make(chan struct{})
		server, client := net.Pipe()
		t.Cleanup(func() { server.Close() })
		go func() {
			conn := &dns.Conn{Conn: server}
			firstReq, err := conn.ReadMsg()
			if err != nil {
				return
			}
			firstReceived <- struct{}{}
			<-sendLate

			secondReq, err := conn.ReadMsg()
			if err != nil {
				return
			}
			thirdReq, err := conn.ReadMsg()
			if err != nil {
				return
			}
			_ = conn.WriteMsg(answerWithIP(firstReq, net.IPv4(192, 0, 2, 1)))
			for _, q := range []*dns.Msg{secondReq, thirdReq} {
				ip := net.IPv4(192, 0, 2, 2)
				if q.Question[0].Name == "other.example." {
					ip = net.IPv4(192, 0, 2, 3)
				}
				_ = conn.WriteMsg(answerWithIP(q, ip))
			}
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
		_, reserved := p.inFlight.reserved[uint16(0x1234)]
		p.inFlight.mu.Unlock()
		require.True(t, reserved, "cancelled sent query must reserve its ID for a late reply")

		close(sendLate)
		type result struct {
			name string
			a    *dns.Msg
			err  error
		}
		results := make(chan result, 2)
		for _, q := range []*dns.Msg{second, third} {
			name := q.Question[0].Name
			go func(q *dns.Msg) {
				a, err := p.ResolveContext(context.Background(), q)
				results <- result{name: name, a: a, err: err}
			}(q)
		}
		for range 2 {
			got := <-results
			require.NoError(t, got.err)
			require.Len(t, got.a.Answer, 1)
			require.Equal(t, got.name, got.a.Question[0].Name)
			want := "192.0.2.2"
			if got.name == "other.example." {
				want = "192.0.2.3"
			}
			require.Equal(t, want, got.a.Answer[0].(*dns.A).A.String(), "late canceled reply must not satisfy a new query")
		}
		require.EqualValues(t, 1, dials.Load())
		p.inFlight.mu.Lock()
		require.Empty(t, p.inFlight.requests)
		require.Empty(t, p.inFlight.reserved, "late reply must release the reserved ID")
		p.inFlight.mu.Unlock()
	})
}

// A new connection has a fresh ID space, so reservations from the old one
// must be cleared on reconnect.
func TestPipelineCancellationTombstoneClearedOnReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q1 := testResponseQuery()
		q2 := testResponseQuery()
		forceDNSIDs(t, 0x1234, 0x1234)

		firstReceived := make(chan struct{})
		releaseFirst := make(chan struct{})
		var receivedID atomic.Uint32
		u := &testUpstream{handler: func(conn, query int, q *dns.Msg) *dns.Msg {
			if conn == 1 {
				close(firstReceived)
				<-releaseFirst
				return closeConnection
			}
			receivedID.Store(uint32(q.Id))
			return nxdomain(q)
		}}
		p := NewPipeline("ctx-reconnect", "localhost:53", testDialer(u.dial), 2*time.Second, 0)
		defer u.stop(p)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := p.ResolveContext(ctx, q1)
			done <- err
		}()
		select {
		case <-firstReceived:
		case <-time.After(time.Second):
			t.Fatal("first query did not reach upstream")
		}
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("ResolveContext did not return after cancellation")
		}
		p.inFlight.mu.Lock()
		_, reserved := p.inFlight.reserved[uint16(0x1234)]
		p.inFlight.mu.Unlock()
		require.True(t, reserved)

		close(releaseFirst)
		synctest.Wait()
		p.inFlight.mu.Lock()
		require.Empty(t, p.inFlight.reserved, "disconnect must clear ID reservations")
		p.inFlight.mu.Unlock()

		_, err := p.ResolveContext(context.Background(), q2)
		require.NoError(t, err)
		require.EqualValues(t, 2, u.dials.Load())
		require.Equal(t, uint16(0x1234), uint16(receivedID.Load()), "the new connection can reuse the ID")
	})
}
