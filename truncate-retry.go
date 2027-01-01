package rdns

import (
	"context"

	"github.com/miekg/dns"
)

// TruncateRetry retries truncated responses with an alternative resolver. This
// is typically used when using UDP/DTLS transports, to fail over to a stream-
// based protocol.
type TruncateRetry struct {
	id string
	TruncateRetryOptions
	resolver      Resolver
	retryResolver Resolver
}

var _ Resolver = &TruncateRetry{}

type TruncateRetryOptions struct {
}

// NewTruncateRetry returns a new instance of a truncate-retry router.
func NewTruncateRetry(id string, resolver, retryResolver Resolver, opt TruncateRetryOptions) *TruncateRetry {
	return &TruncateRetry{
		id:                   id,
		TruncateRetryOptions: opt,
		retryResolver:        retryResolver,
		resolver:             resolver,
	}
}

// Resolve a DNS query by first resolving it upstream, if the response is truncated, the
// retry resolver is used to resolve the same query again.
func (r *TruncateRetry) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	return r.ResolveContext(context.Background(), q, ci)
}

// ResolveContext forwards the same context through the primary and fallback
// resolvers.
func (r *TruncateRetry) ResolveContext(ctx context.Context, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a, err := resolveWithContext(ctx, r.resolver, q, ci)
	if err != nil || a == nil {
		return a, err
	}

	// Retry the same query on the other resolver if the first one returned a truncated response.
	if a.Truncated {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		logger(r.id, q, ci).Debug("truncated response, forwarding to retry-resolver", "resolver", r.retryResolver)
		a, err = resolveWithContext(ctx, r.retryResolver, q, ci)
	}
	return a, err
}

func (r *TruncateRetry) String() string {
	return r.id
}
