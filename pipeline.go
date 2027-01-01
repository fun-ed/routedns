package rdns

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Defines how long to wait for a response from the resolver if no other timeout is given.
const defaultQueryTimeout = 2 * time.Second

// Limit on a connection attempt to an upstream. It doesn't follow the query
// timeout, since a connection outlives the query that asked for it.
const connectTimeout = 5 * time.Second

// noFallbackDelay is the FallbackDelay for a net.Dialer used in a network namespace. It keeps
// it from connecting to the IPv4 and IPv6 addresses of a host at the same time, which would
// be done by other threads that aren't in the namespace.
const noFallbackDelay = -1

// Tear down an upstream connection if nothing has been received for this long,
// unless the resolver configures its own.
const defaultIdleTimeout = 10 * time.Second

// Pipeline is a DNS client that is able to use pipelining for multiple requests over
// one connection, handle out-of-order responses and deals with disconnects
// gracefully. It opens a single connection on demand and uses it for all queries.
// It can manage UDP, TCP, DNS-over-TLS, and DNS-over-DTLS connections.
type Pipeline struct {
	addr     string
	client   DNSDialer
	requests chan *request
	inFlight inFlightQueue
	metrics  *listenerMetrics
	provider *providerMetrics
	timeout  time.Duration
	idle     time.Duration
}

// DNSDialer is an abstraction for a dns.Client that returns a *dns.Conn.
type DNSDialer interface {
	Dial(address string) (*dns.Conn, error)
}

// NewPipeline returns an initialized (and running) DNS connection manager.
// A zero timeout or idle timeout applies the package defaults.
func NewPipeline(id string, addr string, client DNSDialer, timeout, idle time.Duration) *Pipeline {
	if timeout == 0 {
		timeout = defaultQueryTimeout
	}
	if idle == 0 {
		idle = defaultIdleTimeout
	}
	c := &Pipeline{
		addr:     addr,
		client:   client,
		requests: make(chan *request),
		metrics:  newListenerMetrics("client", id),
		provider: newProviderMetrics(id),
		timeout:  timeout,
		idle:     idle,
	}
	go c.start()
	return c
}

// Resolve a single query using this connection.
//
// The query is handed over rather than borrowed: it is written to the
// connection as it stands, under an ID of the connection's choosing, so the
// caller must own it and must not touch it again. That holds once Resolve has
// returned as well, since a query reported as timed out may still be on its way
// to the connection. Every caller in the tree passes a copy it made to pack and
// lets go of it here.
func (c *Pipeline) Resolve(q *dns.Msg) (*dns.Msg, error) {
	return c.ResolveContext(context.Background(), q)
}

// ResolveContext is Resolve bounded by the caller's context. Cancellation
// abandons this request in the shared queue without closing the connection.
// Once written, the shared UDP/TCP/DTLS socket read has no per-query context
// and remains bounded by the existing transport timeout.
func (c *Pipeline) ResolveContext(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	// Read while the query is still ours, for the same reason.
	name := qName(q)
	r := newRequest(ctx, q)

	timeout := time.NewTimer(c.timeout)
	defer timeout.Stop()

	// Queue up the request, time out or be cancelled
	select {
	case c.requests <- r:
	case <-ctx.Done():
		c.provider.abandon(ctx.Err())
		return nil, ctx.Err()
	case <-timeout.C:
		c.metrics.err.Add("querytimeout", 1)
		return nil, QueryTimeoutError{name}
	}

	// Wait for the request to complete, time out or be cancelled
	select {
	case <-r.done:
	case <-ctx.Done():
		c.inFlight.delete(r)
		c.provider.abandon(ctx.Err())
		return nil, ctx.Err()
	case <-timeout.C:
		c.inFlight.delete(r)
		c.metrics.err.Add("querytimeout", 1)
		return nil, QueryTimeoutError{name}
	}

	if r.err != nil {
		if contextError(r.err) {
			c.provider.abandon(r.err)
		}
		return nil, r.err
	}

	// The response is decoded here, not in the reader. A large one would hold up the
	// responses to other queries.
	a, err := unpackResponseMsg(r.b)
	if a == nil {
		c.metrics.err.Add("unpack", 1)
		return nil, err
	}
	if err != nil {
		c.metrics.err.Add("unpack", 1)
		Log.Warn("failed to read response", "addr", c.addr, "error", err, "qname", name)
		// Only truncated replies may be passed to the transport fallback. A
		// partially decoded complete reply can lose security-relevant OPT data.
		if !a.Truncated {
			return nil, err
		}
		// Preserve only the header and question needed by the fallback.
		a.Answer, a.Ns, a.Extra = nil, nil, nil
	}
	a.Id = r.origID // Fix the query ID in the answer to match the query
	c.metrics.response.Add(rCode(a), 1)
	if err := validateResponseQuestion(r.q, a); err != nil {
		return nil, err
	}
	c.provider.observeExchange(time.Since(start))
	return a, nil
}

// Starts a loop that will wait for queries and open an upstream connection on-demand, writing queries
// and reading answers concurrently using the same connection. It also handles errors like idle
// close from upstream. Requests without a response when a connection closes are sent again on
// a new one, since that usually doesn't mean there's a problem with the upstream.
func (c *Pipeline) start() {
	var wg sync.WaitGroup
	log := Log.With("addr", c.addr)
	var pending []*request // to be sent once there's a connection
	for {
		if len(pending) == 0 { // Lazy connection. Only open a real connection if there's a request
			req, ok := <-c.requests
			if !ok {
				return
			}
			pending = append(pending, req)
		}
		done := make(chan struct{})
		log.Debug("opening connection")
		conn, err := c.client.Dial(c.addr)
		if err != nil {
			c.metrics.err.Add("open", 1)
			log.Warn("failed to open connection", "error", err)
			for _, req := range pending {
				req.markDone(nil, err)
			}
			pending = nil
			continue
		}
		wg.Add(2)
		closeErr := errors.New("upstream connection closed with request in flight")

		go func() { // writer
			for {
				var req *request
				if len(pending) > 0 { // Start with the requests that triggered the connection
					req, pending = pending[0], pending[1:]
				} else {
					select {
					case req = <-c.requests:
					case <-done: // the reader ran into an error and we want to stop using this connection
						conn.Close()
						wg.Done()
						return
					}
				}
				query, err := c.inFlight.add(req)
				if err != nil {
					req.markDone(nil, err)
					if err == errInFlightFull {
						c.metrics.err.Add("inflight_full", 1)
					}
					continue
				}
				// The caller may have gone away after the queue took the
				// request, including while the connection was being dialled.
				if c.inFlight.canceled(req) {
					continue
				}
				log.Debug("sending query", "qname", qName(query))
				c.metrics.query.Add(1)
				// The write blocks if the upstream doesn't read. The reader can't end it, it
				// leaves closing the connection to the writer.
				_ = conn.SetWriteDeadline(time.Now().Add(c.idle))
				if usable, err := writeQuery(conn, query); err != nil {
					if usable { // Don't fail the other requests as well
						// Take the request back out of the in-flight queue before
						// completing it. The reader matches responses by ID and
						// completes whatever request it finds there; completing a
						// request twice would panic on the double close of its
						// done channel. Whoever removes it from the queue owns it.
						if c.inFlight.get(query.Id) != nil {
							req.markDone(nil, err) // fail the request
						}
						c.metrics.err.Add("send_query", 1)
						log.Debug("invalid query", "qname", qName(query), "error", err)
						continue
					}
					closeErr = err
					conn.Close() // throw away this connection, should wake up the reader as well
					wg.Done()
					c.metrics.err.Add("send_query", 1)
					log.Debug("failed sending query",
						"qname", qName(query), "error", err)
					return
				}
			}
		}()
		go func() { // reader
			for {
				// Set the idle deadline on the reader, not the writer since when using UDP "connections",
				// a network topology change wouldn't be noticed. Putting the idle timeout here ensures
				// a reconnect in that case as well. This does create a very slight race however if the
				// sender is using the connection right at the time of the timeout in the receiver.
				_ = conn.SetReadDeadline(time.Now().Add(c.idle))
				var h dns.Header
				b, err := conn.ReadMsgHeader(&h)
				if err != nil {
					switch e := err.(type) {
					case net.Error:
						if e.Timeout() {
							log.Debug("connection terminated by idle timeout")
						} else {
							c.metrics.err.Add("server_term", 1)
							log.Debug("connection terminated by server")
						}
						close(done) // tell the writer to not use this connection anymore
						wg.Done()
						return
					default:
						if err == io.EOF {
							c.metrics.err.Add("server_eof", 1)
							log.Debug("connection terminated by server")
							close(done) // tell the writer to not use this connection anymore
							wg.Done()
							return
						}
						c.metrics.err.Add("read", 1)
						log.Warn("read failed", "error", err)
						if err == dns.ErrShortRead {
							switch conn.Conn.(type) {
							case net.PacketConn, *dtlsConn:
								continue
							}
						}
						close(done) // tell the writer to not use this connection anymore
						wg.Done()
						return
					}
				}
				req := c.inFlight.response(h.Id) // match the answer to an in-flight query
				if req == nil {
					c.metrics.err.Add("unexpected_a", 1)
					log.Warn("unexpected answer received, ignoring", "qid", h.Id)
					continue
				}
				// GenericDNSClient leaves a sentinel byte beyond the advertised UDP
				// ceiling. A full sentinel-sized datagram may have been clipped.
				_, datagram := conn.Conn.(net.PacketConn)
				if datagram && conn.LocalAddr().Network() != "unix" && conn.UDPSize == udpReadBufferSize+1 && len(b) > udpReadBufferSize {
					c.metrics.err.Add("oversize_datagram", 1)
					req.markDone(nil, errMalformedWire)
					continue
				}
				req.markDone(b, nil)
				ql := c.inFlight.maxQueueLen()
				if ql > c.metrics.maxQueueLen.Value() {
					c.metrics.maxQueueLen.Set(ql)
				}
			}
		}()

		// wait for both, sender and receiver to terminate before trying to reconnect
		wg.Wait()
		pending = c.inFlight.drain(pending, closeErr)
	}
}

// writeQuery sends a query. If that fails because of the query itself, like one that can't be
// encoded or is too large, the connection is still usable.
func writeQuery(conn *dns.Conn, q *dns.Msg) (usable bool, err error) {
	p, bufPtr, err := packToPool(q)
	if err != nil {
		return true, err
	}
	if len(p) > dns.MaxMsgSize {
		putPackBuf(bufPtr)
		return true, errors.New("query too large")
	}
	large := len(p) > dns.DefaultMsgSize
	_, err = conn.Write(p)
	putPackBufAfterWrite(bufPtr, err)

	// How large a datagram can be depends on the system. If that's not why it failed, then
	// smaller queries will fail as well.
	switch conn.Conn.(type) {
	case net.PacketConn, *dtlsConn:
		return large, err
	}
	return false, err
}

// Request received from a client. It also contains the response and a channel that is
// closed when the request is done.
type request struct {
	q *dns.Msg
	b []byte // the response as received
	// The ID the query carried on the way in, kept because the queue writes
	// the one it is sent under over it, and the answer has to go back to the
	// client under the ID it asked with.
	origID uint16
	id     uint16
	err    error
	done   chan struct{}
	// ctx is the caller's context. The queue checks it so a cancelled request
	// is not sent or replayed.
	ctx context.Context
	// The request was sent again after its connection closed, that's only done once.
	retried bool
	// Nobody is waiting for the response anymore.
	abandoned bool
	// The writer committed to sending this query on the current connection.
	sending bool
}

func newRequest(ctx context.Context, q *dns.Msg) *request {
	if ctx == nil {
		ctx = context.Background()
	}
	return &request{
		q:      q,
		origID: q.Id,
		ctx:    ctx,
		done:   make(chan struct{}),
	}
}

// Mark the request as complete.
func (r *request) markDone(b []byte, err error) {
	r.b = b
	r.err = err
	close(r.done)
}

const maxQueryIDs = math.MaxUint16 + 1

var (
	errInFlightFull = errors.New("too many queries in flight")
	errAbandoned    = errors.New("query timed out before it was sent")
)

// Queue to manage requests that are in flight. Used to asynchronously match received
// responses with their requests.
type inFlightQueue struct {
	requests map[uint16]*request
	// reserved holds IDs of abandoned requests that may still be in flight on the
	// current connection. A late reply for one is dropped and its ID only becomes
	// reusable again after that reply arrives or the connection closes. Bounded by
	// the 16-bit ID space.
	reserved map[uint16]struct{}
	mu       sync.Mutex
	maxLen   int
}

// Add a request to the queue and return an updated DNS query with a new ID. The ID needs
// to be unique per connection, and we could be receiving multiple queries with the same
// ID. So pick a random ID that isn't currently in flight, use that in the query upstream,
// then map it back to the request and replace the ID with the original one.
func (q *inFlightQueue) add(r *request) (*dns.Msg, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		r.abandoned = true
		return nil, err
	}
	if r.abandoned {
		return nil, errAbandoned
	}
	if q.requests == nil {
		q.requests = make(map[uint16]*request)
	}
	if len(q.requests)+len(q.reserved) >= maxQueryIDs {
		return nil, errInFlightFull
	}
	// Start at a random ID and count up on collision so even a forced ID source
	// finds a free ID deterministically and never spins when the space is full.
	id := dns.Id()
	found := false
	for range maxQueryIDs {
		_, active := q.requests[id]
		_, reserved := q.reserved[id]
		if !active && !reserved {
			found = true
			break
		}
		id++
	}
	if !found {
		return nil, errInFlightFull
	}
	r.id = id
	r.sending = false
	q.requests[id] = r
	r.q.Id = id
	if len(q.requests) > q.maxLen {
		q.maxLen = len(q.requests)
	}
	return r.q, nil
}

// Returns the request for a given query ID, or nil if the request isn't in the queue. The
// request is removed from the queue.
func (q *inFlightQueue) get(id uint16) *request {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.requests[id]
	if !ok {
		return nil
	}
	delete(q.requests, id)
	return r
}

// Removes a request from the queue if it is still present, and keeps it from being added
// again. If the request may already have been sent, its ID stays reserved for a late
// reply on this connection. Safe to call when the request was never added or was already
// removed.
func (q *inFlightQueue) delete(r *request) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r.abandoned = true
	q.removeLocked(r)
}

// removeLocked takes the request out of the active queue, holding its ID for a
// late reply if it may already have been sent. q.mu must be held.
func (q *inFlightQueue) removeLocked(r *request) {
	if q.requests[r.id] != r {
		return
	}
	delete(q.requests, r.id)
	if r.sending {
		if q.reserved == nil {
			q.reserved = make(map[uint16]struct{})
		}
		q.reserved[r.id] = struct{}{}
	}
}

// response returns the request matching a received query ID. A late reply for an
// abandoned request clears its reservation and is dropped.
func (q *inFlightQueue) response(id uint16) *request {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.requests[id]
	if !ok {
		delete(q.reserved, id)
		return nil
	}
	delete(q.requests, id)
	return r
}

// canceled reports whether the request was abandoned or its caller's context
// is done, removing it from the queue if it is still pending. The caller's
// context wakes its ResolveContext, so there is nothing to complete here.
// Otherwise it records that the writer is about to send the query, so abandoning
// it afterwards keeps its ID reserved for a late reply.
func (q *inFlightQueue) canceled(r *request) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if r.ctx.Err() != nil {
		r.abandoned = true
	}
	if r.abandoned {
		q.removeLocked(r)
		return true
	}
	r.sending = true
	return false
}

// Clears the queue after the connection closed and returns the requests to send on a new one,
// including those that weren't sent yet. Requests that were already retried or aren't safe to
// repeat fail with err.
func (q *inFlightQueue) drain(unsent []*request, err error) []*request {
	q.mu.Lock()
	defer q.mu.Unlock()
	requests := unsent
	for id, r := range q.requests {
		delete(q.requests, id)
		requests = append(requests, r)
	}
	// A new connection has a new ID space.
	clear(q.reserved)
	return slices.DeleteFunc(requests, func(r *request) bool {
		if r.ctx.Err() != nil {
			r.abandoned = true
		}
		if r.abandoned {
			return true
		}
		if r.retried || !isReplayableOpcode(r.q.Opcode) {
			r.markDone(nil, err)
			return true
		}
		r.retried = true
		return false
	})
}

func (q *inFlightQueue) maxQueueLen() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return int64(q.maxLen)
}
