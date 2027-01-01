package rdns

import (
	"context"
	"runtime/debug"
	"slices"
	"sync"

	"github.com/miekg/dns"
)

type inflightRequest struct {
	answer *dns.Msg
	err    error
	done   chan struct{}
	copyMu sync.Mutex // held while copying the answer

	cancel     context.CancelFunc // cancels the shared work context, nil for legacy upstreams
	waiters    int                // callers still waiting, guarded by requestDedup.mu
	retiring   bool               // last waiter left, but the map slot is held until finish
	panicValue any                // panic recovered from a context-aware upstream
}

// requestDedup passes individual requests normally. Subsequent
// queries for the same name are being held until the first query
// returns. In that case, all waiting requests are answered with
// the same response. This element is used to smooth out spikes
// of queries for the same name.
type requestDedup struct {
	id       string
	resolver Resolver
	mu       sync.Mutex
	inflight map[lruKey]*inflightRequest
}

var (
	_ Resolver        = &requestDedup{}
	_ ContextResolver = &requestDedup{}
)

func NewRequestDedup(id string, resolver Resolver) *requestDedup {
	return &requestDedup{
		id:       id,
		resolver: resolver,
		inflight: make(map[lruKey]*inflightRequest),
	}
}

func (r *requestDedup) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return r.ResolveContext(context.Background(), q, ci)
}

// ResolveContext shares one upstream query among callers waiting for the same
// question. Each caller can leave on its own context cancellation; the last
// waiter to leave cancels a context-aware upstream and frees the key.
func (r *requestDedup) ResolveContext(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Only combine regular queries with a single question. Anything else, like NOTIFY, can't be
	// told apart by its (first) question.
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery {
		return resolveWithContext(ctx, r.resolver, q, ci)
	}

	k := lruKeyFromQuery(q)
	_, isContext := r.resolver.(ContextResolver)

	for {
		var workCtx context.Context

		r.mu.Lock()
		req, ok := r.inflight[k]
		if ok && req.retiring {
			r.mu.Unlock()
			// A retiring flight's worker may be stuck in a context-aware wrapper
			// that hides a legacy resolver. Wait for it to stop before starting a
			// replacement so cancellations cannot pile up duplicate same-key
			// flights. The tradeoff is that callers for this key wait for old
			// work to stop (or for their own cancellation) instead of starting
			// new work immediately.
			select {
			case <-req.done:
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if ok {
			req.waiters++
		} else {
			req = &inflightRequest{
				done:    make(chan struct{}),
				err:     errDedupFailed,
				waiters: 1,
			}
			if isContext {
				// The shared flight outlives any single caller, so it must not
				// inherit the first caller's cancellation. Context values are kept.
				workCtx, req.cancel = context.WithCancel(context.WithoutCancel(ctx))
			}
			r.inflight[k] = req
		}
		r.mu.Unlock()

		log := logger(r.id, q, ci)
		// If the request is already in flight, wait for that to complete and
		// return the same answer.
		if ok {
			log.Debug("duplicated request, waiting for first answer")
			return r.wait(ctx, k, req, q, false)
		}
		log.Debug("forwarding query to resolver", "resolver", r.resolver)

		if !isContext {
			// A resolver without a context-aware call cannot be interrupted. Run it
			// in this caller's goroutine: detaching it would leave one blocked
			// goroutine per cancelled flight without bound. Inherent limit: this
			// leader's ResolveContext only returns when the upstream call does, and
			// the last waiter cancelling cannot stop a legacy upstream.
			return r.resolveLegacy(ctx, k, req, q, ci)
		}

		// The caller may return and reuse q and ci as soon as its context is
		// cancelled, so the shared worker gets its own copy. SourceIP is the only
		// reference-typed field in ClientInfo.
		upstreamQ := lowerCaseQuery(q).Copy()
		upstreamCI := ci
		upstreamCI.SourceIP = slices.Clone(ci.SourceIP)
		go r.resolveShared(workCtx, k, req, upstreamQ, upstreamCI)
		return r.wait(ctx, k, req, q, true)
	}
}

func (r *requestDedup) wait(ctx context.Context, k lruKey, req *inflightRequest, q *dns.Msg, leader bool) (*dns.Msg, error) {
	select {
	case <-req.done:
		if leader && req.panicValue != nil {
			panic(req.panicValue)
		}
		return req.response(q)
	case <-ctx.Done():
		r.leave(k, req)
		return nil, ctx.Err()
	}
}

// leave removes one waiter from the flight. When the last waiter is gone the
// flight is marked retiring and its upstream work is cancelled, but its map
// slot is held until finish. A context-aware wrapper may hide a legacy
// resolver that ignores cancellation; dropping the slot now would let
// cancellation and retry amplify into unbounded duplicate same-key flights.
func (r *requestDedup) leave(k lruKey, req *inflightRequest) {
	r.mu.Lock()
	req.waiters--
	if req.waiters > 0 {
		r.mu.Unlock()
		return
	}
	req.retiring = true
	r.mu.Unlock()
	if req.cancel != nil {
		req.cancel()
	}
}

// finish completes a flight, removes it from the map if it is still the
// current one, and wakes all waiters.
func (r *requestDedup) finish(k lruKey, req *inflightRequest) {
	r.mu.Lock()
	if r.inflight[k] == req {
		delete(r.inflight, k)
	}
	r.mu.Unlock()
	if req.cancel != nil {
		req.cancel()
	}
	close(req.done)
}

// resolveShared runs a context-aware upstream on the shared work context. All
// callers, including the leader, wait on the result.
func (r *requestDedup) resolveShared(ctx context.Context, k lruKey, req *inflightRequest, q *dns.Msg, ci ClientInfo) {
	defer func() {
		// Always complete the request, even if the resolver panics. HTTP servers
		// recover from the leader's panic, and later queries would wait forever.
		if p := recover(); p != nil {
			req.panicValue = p
			logger(r.id, q, ci).Error("upstream resolver panicked", "panic", p, "stack", string(debug.Stack()))
		}
		r.finish(k, req)
	}()

	a, err := resolveWithContext(ctx, r.resolver, q, ci)
	req.answer = a
	req.err = err
}

// resolveLegacy runs a resolver without context support in the leader's
// goroutine. Its deferred finish releases waiters and keeps a panic propagating
// to the leader as before.
func (r *requestDedup) resolveLegacy(ctx context.Context, k lruKey, req *inflightRequest, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	defer r.finish(k, req)

	a, err := r.resolver.Resolve(lowerCaseQuery(q), ci)
	req.answer = a
	req.err = err
	// The upstream call could not be stopped, but a cancelled caller still
	// gets its cancellation rather than a late answer.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return req.response(q)
}

// response returns a private copy of the flight result with the caller's
// transaction ID and Question section restored.
func (req *inflightRequest) response(q *dns.Msg) (*dns.Msg, error) {
	a, err := req.answer, req.err
	if a != nil {
		// Return a copy of the answer as other elements might be modifying it,
		// and restore this caller's transaction ID and Question section.
		// All waiting requests get here at once, so only make one copy at a
		// time to limit the memory used by large answers.
		req.copyMu.Lock()
		a = a.Copy()
		req.copyMu.Unlock()
		a.Id = q.Id
		a.Question = q.Question
	}
	return a, err
}

func (r *requestDedup) String() string {
	return r.id
}
