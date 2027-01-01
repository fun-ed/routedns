package rdns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	odoh "github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

var (
	_ ContextResolver = (*Router)(nil)
	_ ContextResolver = (*Blocklist)(nil)
	_ ContextResolver = (*ClientBlocklist)(nil)
)

type ingressFuncResolver struct {
	resolveFunc func(context.Context, *dns.Msg, ClientInfo) (*dns.Msg, error)
	calls       atomic.Int32
}

func (r *ingressFuncResolver) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return r.ResolveContext(context.Background(), q, ci)
}

func (r *ingressFuncResolver) ResolveContext(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	r.calls.Add(1)
	return r.resolveFunc(ctx, q, ci)
}

func (r *ingressFuncResolver) String() string { return "ingressFuncResolver()" }

// newIngressBlockingResolver blocks queries for hangName until their context is
// canceled, and answers every other query normally.
func newIngressBlockingResolver(hangName string) (*ingressFuncResolver, <-chan struct{}, <-chan struct{}) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	var startOnce, stopOnce sync.Once
	r := &ingressFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		if q.Question[0].Name == hangName {
			startOnce.Do(func() { close(started) })
			<-ctx.Done()
			stopOnce.Do(func() { close(stopped) })
			return nil, ctx.Err()
		}
		if q.Question[0].Name == "fail.example." {
			return nil, errors.New("resolver failure")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		a := new(dns.Msg)
		a.SetReply(q)
		return a, nil
	}}
	return r, started, stopped
}

func waitIngressSignal(t *testing.T, msg string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

func readDoQResponse(t *testing.T, stream *quic.Stream) *dns.Msg {
	t.Helper()
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(2*time.Second)))
	var length [2]byte
	_, err := io.ReadFull(stream, length[:])
	require.NoError(t, err)
	body := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err = io.ReadFull(stream, body)
	require.NoError(t, err)
	a := new(dns.Msg)
	require.NoError(t, a.Unpack(body))
	return a
}

func TestDoHListenerContextCancellation(t *testing.T) {
	for _, transport := range []string{"tcp", "quic"} {
		t.Run(transport, func(t *testing.T) {
			upstream, started, stopped := newIngressBlockingResolver("hang.example.")
			protocol := "doh"
			if transport == "quic" {
				protocol = "doh-quic"
			}
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)

			listenerID := "test-listener-" + protocol
			drops := getVarInt("listener", listenerID, "drop")
			responses := getVarMap("listener", listenerID, "response")
			dropBefore := drops.Value()
			servfailBefore := metricValue(responses, "SERVFAIL")

			tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
			require.NoError(t, err)
			var roundTripper http.RoundTripper
			if transport == "quic" {
				tr := &http3.Transport{TLSClientConfig: tlsConfig}
				t.Cleanup(func() { _ = tr.Close() })
				roundTripper = tr
			} else {
				tr := &http.Transport{TLSClientConfig: tlsConfig}
				t.Cleanup(tr.CloseIdleConnections)
				roundTripper = tr
			}
			client := &http.Client{Transport: roundTripper}
			post := func(ctx context.Context, q *dns.Msg) (*http.Response, error) {
				p, err := q.Pack()
				if err != nil {
					return nil, err
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/dns-query", bytes.NewReader(p))
				if err != nil {
					return nil, err
				}
				req.Header.Set("Content-Type", "application/dns-message")
				return client.Do(req)
			}

			hang := new(dns.Msg)
			hang.SetQuestion("hang.example.", dns.TypeA)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				resp, err := post(ctx, hang)
				if err == nil {
					resp.Body.Close()
				}
				done <- err
			}()
			waitIngressSignal(t, "DoH request did not reach the resolver", started)
			cancel()
			select {
			case err := <-done:
				require.Error(t, err)
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(2 * time.Second):
				t.Fatal("DoH client did not return after cancellation")
			}
			waitIngressSignal(t, "DoH request cancellation did not reach the resolver", stopped)
			require.Eventually(t, func() bool { return drops.Value() == dropBefore+1 }, 2*time.Second, 10*time.Millisecond,
				"canceled DoH query was not dropped")
			require.Equal(t, servfailBefore, metricValue(responses, "SERVFAIL"),
				"canceled DoH query was counted as a SERVFAIL response")

			normal := new(dns.Msg)
			normal.SetQuestion("normal.example.", dns.TypeA)
			resp, err := post(context.Background(), normal)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			a := new(dns.Msg)
			require.NoError(t, a.Unpack(body))
			require.Equal(t, dns.RcodeSuccess, a.Rcode)

			fail := new(dns.Msg)
			fail.SetQuestion("fail.example.", dns.TypeA)
			failResp, err := post(context.Background(), fail)
			require.NoError(t, err)
			defer failResp.Body.Close()
			require.Equal(t, http.StatusOK, failResp.StatusCode)
			failBody, err := io.ReadAll(failResp.Body)
			require.NoError(t, err)
			fa := new(dns.Msg)
			require.NoError(t, fa.Unpack(failBody))
			require.Equal(t, dns.RcodeServerFailure, fa.Rcode)
			require.Equal(t, servfailBefore+1, metricValue(responses, "SERVFAIL"))
			require.Equal(t, dropBefore+1, drops.Value())
		})
	}
}

func TestODoHListenerContextCancellation(t *testing.T) {
	upstream, started, stopped := newIngressBlockingResolver("hang.example.")
	serverConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	addr, err := getLnAddress()
	require.NoError(t, err)
	listener, err := NewODoHListener("test-odoh-cancel", addr, ODoHListenerOptions{TLSConfig: serverConfig}, upstream)
	require.NoError(t, err)
	go func() { _ = listener.Start() }()
	t.Cleanup(func() { _ = listener.Stop() })
	waitForListener(t, "tcp", addr)

	metrics := listener.doh.metrics
	dropBefore := metrics.drop.Value()
	servfailBefore := metricValue(metrics.response, "SERVFAIL")
	resolveErrBefore := metricValue(metrics.err, "resolve")

	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	tr := &http.Transport{TLSClientConfig: tlsConfig}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}
	post := func(ctx context.Context, q *dns.Msg) (*http.Response, error) {
		p, err := q.Pack()
		if err != nil {
			return nil, err
		}
		encrypted, _, err := listener.odohKeyPair.Config.Contents.EncryptQuery(odoh.CreateObliviousDNSQuery(p, 0))
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+ODOH_QUERY_PATH, bytes.NewReader(encrypted.Marshal()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", ODOH_CONTENT_TYPE)
		return client.Do(req)
	}

	hang := new(dns.Msg)
	hang.SetQuestion("hang.example.", dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		resp, err := post(ctx, hang)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()
	waitIngressSignal(t, "ODoH request did not reach the resolver", started)
	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("ODoH client did not return after cancellation")
	}
	waitIngressSignal(t, "ODoH request cancellation did not reach the resolver", stopped)
	require.Eventually(t, func() bool { return metrics.drop.Value() == dropBefore+1 }, 2*time.Second, 10*time.Millisecond,
		"canceled ODoH query was not dropped")
	require.Equal(t, servfailBefore, metricValue(metrics.response, "SERVFAIL"),
		"canceled ODoH query was counted as a SERVFAIL response")
	require.Equal(t, resolveErrBefore, metricValue(metrics.err, "resolve"),
		"canceled ODoH query was counted as a resolve error")

	normal := new(dns.Msg)
	normal.SetQuestion("normal.example.", dns.TypeA)
	resp, err := post(context.Background(), normal)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NotEmpty(t, body)

	fail := new(dns.Msg)
	fail.SetQuestion("fail.example.", dns.TypeA)
	failResp, err := post(context.Background(), fail)
	require.NoError(t, err)
	defer failResp.Body.Close()
	require.Equal(t, http.StatusOK, failResp.StatusCode)
	failBody, err := io.ReadAll(failResp.Body)
	require.NoError(t, err)
	require.NotEmpty(t, failBody)
	require.Equal(t, servfailBefore+1, metricValue(metrics.response, "SERVFAIL"))
	require.Equal(t, resolveErrBefore+1, metricValue(metrics.err, "resolve"))
	require.Equal(t, dropBefore+1, metrics.drop.Value())
}

func TestDoQListenerContextCancellation(t *testing.T) {
	tests := []struct {
		name       string
		cancelPeer func(*quic.Conn, *quic.Stream)
	}{
		{"peer stops reading", func(_ *quic.Conn, stream *quic.Stream) {
			stream.CancelRead(DOQRequestCancelled)
		}},
		{"connection closes", func(conn *quic.Conn, _ *quic.Stream) {
			_ = conn.CloseWithError(0, "")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			upstream, started, stopped := newIngressBlockingResolver("hang.example.")
			addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
			drops := getVarInt("listener", "test-listener-doq", "drop")
			responses := getVarMap("listener", "test-listener-doq", "response")
			dropBefore := drops.Value()
			servfailBefore := metricValue(responses, "SERVFAIL")
			conn, err := quic.DialAddr(t.Context(), addr, doqTestClientConfig(t), nil)
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")

			q := new(dns.Msg)
			q.SetQuestion("hang.example.", dns.TypeA)
			p, err := q.Pack()
			require.NoError(t, err)
			stream, err := conn.OpenStreamSync(t.Context())
			require.NoError(t, err)
			out := append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)
			_, err = stream.Write(out)
			require.NoError(t, err)

			waitIngressSignal(t, "DoQ query did not reach the resolver", started)
			test.cancelPeer(conn, stream)
			waitIngressSignal(t, "DoQ peer cancellation did not reach the resolver", stopped)
			require.Eventually(t, func() bool { return drops.Value() == dropBefore+1 }, 2*time.Second, 10*time.Millisecond,
				"canceled DoQ query was not dropped")
			require.Equal(t, servfailBefore, metricValue(responses, "SERVFAIL"),
				"canceled DoQ query was counted as a SERVFAIL response")

			failConn, err := quic.DialAddr(t.Context(), addr, doqTestClientConfig(t), nil)
			require.NoError(t, err)
			defer failConn.CloseWithError(0, "")
			fail := new(dns.Msg)
			fail.SetQuestion("fail.example.", dns.TypeA)
			failStream := writeDoQQuery(t, failConn, fail)
			fa := readDoQResponse(t, failStream)
			require.Equal(t, dns.RcodeServerFailure, fa.Rcode)
			require.Eventually(t, func() bool { return metricValue(responses, "SERVFAIL") == servfailBefore+1 },
				2*time.Second, 10*time.Millisecond, "ordinary DoQ resolver failure was not counted as SERVFAIL")
			require.Equal(t, dropBefore+1, drops.Value())
		})
	}
}

func TestDoQListenerNormalFINDoesNotCancelResolver(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	ctxResult := make(chan error, 1)
	var startOnce sync.Once
	upstream := &ingressFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		startOnce.Do(func() { close(started) })
		select {
		case <-release:
		case <-ctx.Done():
		}
		if err := ctx.Err(); err != nil {
			ctxResult <- err
			return nil, err
		}
		ctxResult <- nil
		a := new(dns.Msg)
		a.SetReply(q)
		return a, nil
	}}

	addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
	conn, err := quic.DialAddr(t.Context(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	stream := writeDoQQuery(t, conn, q) // sends the query and the normal peer FIN

	waitIngressSignal(t, "DoQ query did not reach the resolver", started)
	select {
	case err := <-ctxResult:
		t.Fatalf("normal peer FIN canceled the resolver context: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-ctxResult)

	require.NoError(t, stream.SetReadDeadline(time.Now().Add(2*time.Second)))
	var length [2]byte
	_, err = io.ReadFull(stream, length[:])
	require.NoError(t, err)
	body := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err = io.ReadFull(stream, body)
	require.NoError(t, err)
	a := new(dns.Msg)
	require.NoError(t, a.Unpack(body))
	require.Equal(t, dns.RcodeSuccess, a.Rcode)
}

func TestRouterResolveContext(t *testing.T) {
	upstream, started, stopped := newIngressBlockingResolver("hang.example.")
	router := NewRouter("ctx-router")
	route, err := NewRoute("", "", nil, nil, "", "", "", "", "", "", "", upstream)
	require.NoError(t, err)
	router.Add(route)

	preCtx, cancel := context.WithCancel(context.Background())
	cancel()
	q := new(dns.Msg)
	q.SetQuestion("hang.example.", dns.TypeA)
	_, err = router.ResolveContext(preCtx, q, ClientInfo{})
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, upstream.calls.Load())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := router.ResolveContext(ctx, q.Copy(), ClientInfo{})
		done <- err
	}()
	waitIngressSignal(t, "router did not reach the resolver", started)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("router did not return after cancellation")
	}
	waitIngressSignal(t, "router cancellation did not reach the resolver", stopped)

	normal := new(dns.Msg)
	normal.SetQuestion("normal.example.", dns.TypeA)
	a, err := router.Resolve(normal, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, normal.Question, a.Question)
}

func TestBlocklistResolveContext(t *testing.T) {
	blockedDB, err := NewHostsDB("ctx-blocklist", NewStaticLoader([]string{"0.0.0.0 blocked.example"}))
	require.NoError(t, err)
	allowDB, err := NewDomainDB("ctx-allowlist", NewStaticLoader([]string{"allowed.example"}))
	require.NoError(t, err)

	type key struct{}
	markerCtx := context.WithValue(context.Background(), key{}, "marker")

	t.Run("default resolver", func(t *testing.T) {
		var got any
		upstream := &ingressFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			got = ctx.Value(key{})
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		}}
		b, err := NewBlocklist("ctx-bl-default", upstream, BlocklistOptions{BlocklistDB: blockedDB, AllowlistDB: allowDB})
		require.NoError(t, err)
		q := new(dns.Msg)
		q.SetQuestion("normal.example.", dns.TypeA)
		_, err = b.ResolveContext(markerCtx, q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, "marker", got)
	})

	t.Run("allowlist resolver", func(t *testing.T) {
		var got any
		allowResolver := &ingressFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			got = ctx.Value(key{})
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		}}
		upstream := new(TestResolver)
		b, err := NewBlocklist("ctx-bl-allow", upstream, BlocklistOptions{
			AllowlistDB:       allowDB,
			AllowListResolver: allowResolver,
		})
		require.NoError(t, err)
		q := new(dns.Msg)
		q.SetQuestion("allowed.example.", dns.TypeA)
		_, err = b.ResolveContext(markerCtx, q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, "marker", got)
		require.Zero(t, upstream.HitCount())
	})

	t.Run("blocklist resolver", func(t *testing.T) {
		var got any
		blockedResolver := &ingressFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
			got = ctx.Value(key{})
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		}}
		upstream := new(TestResolver)
		b, err := NewBlocklist("ctx-bl-blocked", upstream, BlocklistOptions{
			BlocklistDB:       blockedDB,
			BlocklistResolver: blockedResolver,
		})
		require.NoError(t, err)
		q := new(dns.Msg)
		q.SetQuestion("blocked.example.", dns.TypeA)
		_, err = b.ResolveContext(markerCtx, q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, "marker", got)
		require.Zero(t, upstream.HitCount())
	})

	t.Run("cancellation and pre-cancel", func(t *testing.T) {
		upstream, started, stopped := newIngressBlockingResolver("hang.example.")
		b, err := NewBlocklist("ctx-bl-cancel", upstream, BlocklistOptions{BlocklistDB: blockedDB, AllowlistDB: allowDB})
		require.NoError(t, err)

		preCtx, cancel := context.WithCancel(context.Background())
		cancel()
		q := new(dns.Msg)
		q.SetQuestion("hang.example.", dns.TypeA)
		_, err = b.ResolveContext(preCtx, q, ClientInfo{})
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, upstream.calls.Load())

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := b.ResolveContext(ctx, q.Copy(), ClientInfo{})
			done <- err
		}()
		waitIngressSignal(t, "blocklist did not reach the resolver", started)
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("blocklist did not return after cancellation")
		}
		waitIngressSignal(t, "blocklist cancellation did not reach the resolver", stopped)
	})
}

func TestClientBlocklistResolveContext(t *testing.T) {
	db, err := NewCidrDB("ctx-client-blocklist", NewStaticLoader([]string{"192.168.0.0/16"}))
	require.NoError(t, err)
	type key struct{}
	markerCtx := context.WithValue(context.Background(), key{}, "marker")

	var defaultGot, blockGot any
	upstream := &ingressFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		defaultGot = ctx.Value(key{})
		a := new(dns.Msg)
		a.SetReply(q)
		return a, nil
	}}
	blockedResolver := &ingressFuncResolver{resolveFunc: func(ctx context.Context, q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		blockGot = ctx.Value(key{})
		a := new(dns.Msg)
		a.SetReply(q)
		return a, nil
	}}
	b, err := NewClientBlocklist("ctx-cb", upstream, ClientBlocklistOptions{
		BlocklistDB:       db,
		BlocklistResolver: blockedResolver,
	})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("normal.example.", dns.TypeA)
	_, err = b.ResolveContext(markerCtx, q, ClientInfo{SourceIP: net.ParseIP("10.0.0.1")})
	require.NoError(t, err)
	require.Equal(t, "marker", defaultGot)

	_, err = b.ResolveContext(markerCtx, q, ClientInfo{SourceIP: net.ParseIP("192.168.1.1")})
	require.NoError(t, err)
	require.Equal(t, "marker", blockGot)

	preCtx, cancel := context.WithCancel(context.Background())
	cancel()
	before := upstream.calls.Load()
	_, err = b.ResolveContext(preCtx, q, ClientInfo{SourceIP: net.ParseIP("10.0.0.1")})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, before, upstream.calls.Load())
}
