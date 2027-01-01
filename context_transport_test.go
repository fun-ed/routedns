package rdns

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

var (
	_ ContextResolver = (*DoHClient)(nil)
	_ ContextResolver = (*ODoHClient)(nil)
	_ ContextResolver = (*DoQClient)(nil)
)

func TestDoHClientContextCancellation(t *testing.T) {
	var requests atomic.Int32
	started := make(chan struct{}, 1)
	finished := make(chan struct{}, 1)
	var mu sync.Mutex
	var remotes []string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		remotes = append(remotes, r.RemoteAddr)
		mu.Unlock()
		if q.Question[0].Name == "hang.example." {
			select {
			case started <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			select {
			case finished <- struct{}{}:
			default:
			}
			return
		}
		a := new(dns.Msg)
		a.SetReply(q)
		out, err := a.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("content-type", "application/dns-message")
		_, _ = w.Write(out)
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	d, err := NewDoHClient("ctx-doh", srv.URL+"/dns-query", DoHClientOptions{
		TLSConfig:    &tls.Config{InsecureSkipVerify: true},
		QueryTimeout: 10 * time.Second,
	})
	require.NoError(t, err)

	hang := new(dns.Msg)
	hang.SetQuestion("hang.example.", dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = d.ResolveContext(ctx, hang.Copy(), ClientInfo{})
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, requests.Load(), "pre-canceled DoH request reached the server")

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.ResolveContext(ctx, hang.Copy(), ClientInfo{})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DoH request did not reach the server")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("DoH ResolveContext did not return after parent cancellation")
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe the DoH request cancellation")
	}

	normal := new(dns.Msg)
	normal.SetQuestion("normal.example.", dns.TypeA)
	a, err := d.Resolve(normal, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, normal.Question, a.Question)
	require.EqualValues(t, 2, requests.Load())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, remotes, 2)
	require.Equal(t, remotes[0], remotes[1], "canceling one DoH request replaced the shared HTTP connection")
}

func odohTestQuery(w http.ResponseWriter, r *http.Request, kp odoh.ObliviousDoHKeyPair) (*dns.Msg, odoh.ResponseContext, bool) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, odoh.ResponseContext{}, false
	}
	msg, err := odoh.UnmarshalDNSMessage(b)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, odoh.ResponseContext{}, false
	}
	query, responseContext, err := kp.DecryptQuery(msg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, odoh.ResponseContext{}, false
	}
	q := new(dns.Msg)
	if err := q.Unpack(query.Message()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, odoh.ResponseContext{}, false
	}
	return q, responseContext, true
}

func odohTestReply(w http.ResponseWriter, q *dns.Msg, responseContext odoh.ResponseContext) {
	a := new(dns.Msg)
	a.SetReply(q)
	packed, err := a.Pack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	encrypted, err := responseContext.EncryptResponse(odoh.CreateObliviousDNSResponse(packed, 0))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ODOH_CONTENT_TYPE)
	_, _ = w.Write(encrypted.Marshal())
}

func TestODoHClientContextCancellation(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})

	var requests atomic.Int32
	started := make(chan struct{}, 1)
	finished := make(chan struct{}, 1)
	var mu sync.Mutex
	var remotes []string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		q, responseContext, ok := odohTestQuery(w, r, kp)
		if !ok {
			return
		}
		mu.Lock()
		remotes = append(remotes, r.RemoteAddr)
		mu.Unlock()
		if q.Question[0].Name == "hang.example." {
			select {
			case started <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			select {
			case finished <- struct{}{}:
			default:
			}
			return
		}
		odohTestReply(w, q, responseContext)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	d, err := NewODoHClient("ctx-odoh", srv.URL+"/proxy", "https://target.example.com/dns-query",
		hex.EncodeToString(configs.Marshal()),
		DoHClientOptions{TLSConfig: &tls.Config{InsecureSkipVerify: true}, QueryTimeout: 10 * time.Second})
	require.NoError(t, err)

	hang := new(dns.Msg)
	hang.SetQuestion("hang.example.", dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = d.ResolveContext(ctx, hang.Copy(), ClientInfo{})
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, requests.Load(), "pre-canceled ODoH request reached the server")

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.ResolveContext(ctx, hang.Copy(), ClientInfo{})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("ODoH request did not reach the server")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("ODoH ResolveContext did not return after parent cancellation")
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe the ODoH request cancellation")
	}

	normal := new(dns.Msg)
	normal.SetQuestion("normal.example.", dns.TypeA)
	a, err := d.Resolve(normal, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, normal.Question, a.Question)
	require.EqualValues(t, 2, requests.Load())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, remotes, 2)
	require.Equal(t, remotes[0], remotes[1], "canceling one ODoH request replaced the shared HTTP connection")
}

func TestODoHClientContextCancellationKeepsConfigFetch(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})

	var configRequests atomic.Int32
	configStarted := make(chan struct{}, 1)
	releaseConfig := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseConfig) }) }
	t.Cleanup(release)

	mux := http.NewServeMux()
	mux.HandleFunc(ODOH_CONFIG_PATH, func(w http.ResponseWriter, r *http.Request) {
		configRequests.Add(1)
		select {
		case configStarted <- struct{}{}:
		default:
		}
		select {
		case <-releaseConfig:
			_, _ = w.Write(configs.Marshal())
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc(ODOH_QUERY_PATH, func(w http.ResponseWriter, r *http.Request) {
		q, responseContext, ok := odohTestQuery(w, r, kp)
		if !ok {
			return
		}
		odohTestReply(w, q, responseContext)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	d, err := NewODoHClient("ctx-odoh-config", "", srv.URL+ODOH_QUERY_PATH, "",
		DoHClientOptions{TLSConfig: &tls.Config{InsecureSkipVerify: true}, QueryTimeout: 5 * time.Second})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.ResolveContext(ctx, q.Copy(), ClientInfo{})
		done <- err
	}()
	select {
	case <-configStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("ODoH target config request did not reach the server")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("ODoH ResolveContext did not return after cancellation while fetching config")
	}

	release()
	a, err := d.Resolve(q.Copy(), ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, q.Question, a.Question)
	require.EqualValues(t, 1, configRequests.Load(), "canceling one waiter replaced the shared config fetch")
}

func TestDoQClientContextCancellationKeepsConnection(t *testing.T) {
	server := startDoQEarlyRecorder(t)
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	d, err := NewDoQClient("ctx-doq", server.addr, DoQClientOptions{
		TLSConfig:    tlsConfig,
		QueryTimeout: 10 * time.Second,
	})
	require.NoError(t, err)

	hang := new(dns.Msg)
	hang.SetQuestion(doqHangName, dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a, err := d.ResolveContext(ctx, hang.Copy(), ClientInfo{})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, a)
	require.Zero(t, server.accepted.Load(), "pre-canceled DoQ query opened a connection")

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.ResolveContext(ctx, hang.Copy(), ClientInfo{})
		done <- err
	}()
	require.Eventually(t, func() bool {
		server.mu.Lock()
		defer server.mu.Unlock()
		return len(server.seen) >= 1
	}, 2*time.Second, 10*time.Millisecond)

	d.connection.mu.Lock()
	conn := d.connection.conn
	d.connection.mu.Unlock()
	require.NotNil(t, conn)

	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("DoQ ResolveContext did not return after parent cancellation")
	}
	server.requireCancelled(t, DOQRequestCancelled)
	require.NoError(t, conn.Context().Err())
	d.connection.mu.Lock()
	require.Same(t, conn, d.connection.conn)
	d.connection.mu.Unlock()

	normal := new(dns.Msg)
	normal.SetQuestion("normal.example.", dns.TypeA)
	a, err = d.Resolve(normal, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, normal.Question, a.Question)
	require.EqualValues(t, 1, server.accepted.Load(), "cancellation should not replace the shared QUIC connection")
	require.NoError(t, conn.Context().Err())
	d.connection.mu.Lock()
	require.Same(t, conn, d.connection.conn)
	d.connection.mu.Unlock()
}

func TestDoQClientContextCancellationDuringDial(t *testing.T) {
	server := startDoQEarlyRecorder(t)
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	d, err := NewDoQClient("ctx-doq-dial", server.addr, DoQClientOptions{
		TLSConfig:    tlsConfig,
		QueryTimeout: 10 * time.Second,
	})
	require.NoError(t, err)

	realDial := d.connection.dialFunc
	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	var startOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseDial) }) }
	t.Cleanup(release)
	d.connection.dialFunc = func(ctx context.Context, addr net.Addr, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
		startOnce.Do(func() { close(dialStarted) })
		<-releaseDial
		return realDial(ctx, addr, tlsConf, conf)
	}

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.ResolveContext(ctx, q.Copy(), ClientInfo{})
		done <- err
	}()
	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("QUIC dial did not start")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("DoQ ResolveContext did not return after cancellation during dial")
	}

	release()
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, q.Question, a.Question)
	require.EqualValues(t, 1, server.accepted.Load(), "the shared dial was restarted after one caller canceled")
}

func TestDoQIsSilentTimeout(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	require.False(t, isSilentTimeout(context.Canceled, canceled),
		"explicit caller cancellation must not retire the connection")

	deadline, deadlineCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer deadlineCancel()
	require.True(t, isSilentTimeout(context.DeadlineExceeded, deadline),
		"caller deadline may retire a silent connection")
	require.True(t, isSilentTimeout(errors.New("stream reset"), deadline),
		"stream error under caller deadline may retire a silent connection")
	require.False(t, isSilentTimeout(errors.New("stream reset"), context.Background()))
	require.True(t, isSilentTimeout(context.DeadlineExceeded, context.Background()))
}

func TestDoQEarlyStreamCancelWriteDecision(t *testing.T) {
	require.True(t, shouldCancelWriteOnError(false, false))
	require.True(t, shouldCancelWriteOnError(false, true))
	require.True(t, shouldCancelWriteOnError(true, false),
		"an unfinished early stream can be canceled safely")
	require.False(t, shouldCancelWriteOnError(true, true),
		"a closed early stream must not send RESET_STREAM after 0-RTT rejection")
}

func TestDoQClientParentDeadlineReplacesSilentConnection(t *testing.T) {
	const (
		queryTimeout  = 2 * time.Second
		parentTimeout = 300 * time.Millisecond
	)
	relay := startDoQRelay(t, startDoQLostServer(t, nil))
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	d, err := NewDoQClient("ctx-doq-deadline", relay.addr(), DoQClientOptions{
		TLSConfig:    tlsConfig,
		QueryTimeout: queryTimeout,
	})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	d.connection.mu.Lock()
	oldConn := d.connection.conn
	d.connection.mu.Unlock()
	require.NotNil(t, oldConn)

	relay.switchTo(t, startDoQLostServer(t, nil))
	ctx, cancel := context.WithTimeout(context.Background(), parentTimeout)
	defer cancel()
	_, err = d.ResolveContext(ctx, q.Copy(), ClientInfo{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Eventually(t, func() bool {
		d.connection.mu.Lock()
		defer d.connection.mu.Unlock()
		return d.connection.conn != oldConn
	}, time.Second, 10*time.Millisecond, "parent deadline did not retire the silent connection")

	start := time.Now()
	_, err = d.Resolve(q, ClientInfo{})
	require.NoError(t, err, "next query must use a new connection after the parent deadline")
	require.Less(t, time.Since(start), queryTimeout)
}
