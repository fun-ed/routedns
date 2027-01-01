//go:build !nolua && (amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x)

package rdns

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"net"
	"sync"

	lua "github.com/folbricht/glua"
	"github.com/miekg/dns"
)

// Resolver functions

// luaResolver is an upstream resolver as scripts see it.
type luaResolver struct {
	r        Resolver
	provider string
}

// Fixed upstream outcome labels. No name, type, client or error text is
// recorded, so the metric cardinality is fixed.
const (
	luaUpstreamMalformedOPT    = "malformed_opt"
	luaUpstreamTimeout         = "timeout"
	luaUpstreamCanceled        = "canceled"
	luaUpstreamError           = "upstream_error"
	luaUpstreamNilResponse     = "nil_response"
	luaUpstreamEDEUnknown      = "ede_unregistered"
	luaUpstreamProviderTimeout = "provider_timeout"
	luaUpstreamMalformedWire   = "malformed_wire"
	luaUpstreamTrailingData    = "trailing_data"
)

type luaUpstreamMetrics struct {
	outcomes *expvar.Map
	edeCodes *expvar.Map
}

func newLuaUpstreamMetrics(id string) *luaUpstreamMetrics {
	return &luaUpstreamMetrics{outcomes: getVarMap("lua", id, "upstream"), edeCodes: getVarMap("lua", id, "ede_codes")}
}

func (m *luaUpstreamMetrics) add(outcome string) {
	if m != nil && m.outcomes != nil {
		m.outcomes.Add(outcome, 1)
	}
}

func (m *luaUpstreamMetrics) addContextError(ctx context.Context) {
	if errors.Is(ctx.Err(), context.Canceled) {
		m.add(luaUpstreamCanceled)
		return
	}
	m.add(luaUpstreamTimeout)
}

// luaProviderAttempts counts policy calls per leaf provider in one Lua
// evaluation. A second call is a policy repeat call, including when the first
// call was answered by a cache.
type luaProviderAttempts struct {
	mu   sync.Mutex
	seen map[string]int
}

type luaProviderAttemptsKey struct{}

func withLuaProviderAttempts(ctx context.Context) context.Context {
	return context.WithValue(ctx, luaProviderAttemptsKey{}, new(luaProviderAttempts))
}

func luaProviderAttemptsFrom(ctx context.Context) *luaProviderAttempts {
	a, _ := ctx.Value(luaProviderAttemptsKey{}).(*luaProviderAttempts)
	return a
}

func (a *luaProviderAttempts) note(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = make(map[string]int)
	}
	n := a.seen[id]
	a.seen[id] = n + 1
	return n > 0
}

func notePolicyCall(ctx context.Context, provider string) {
	if provider == "" {
		return
	}
	attempts := luaProviderAttemptsFrom(ctx)
	if attempts == nil {
		return
	}
	if attempts.note(provider) {
		getVarInt("provider", provider, "policy_repeat_calls").Add(1)
	}
}

type luaMetricsKey struct{}

// luaMetricsFrom returns the metrics attached to the Lua entry's context.
func luaMetricsFrom(ctx context.Context) *luaUpstreamMetrics {
	m, _ := ctx.Value(luaMetricsKey{}).(*luaUpstreamMetrics)
	return m
}

// luaResolverTypes makes the resolvers available to scripts as the Resolvers
// array.
func luaResolverTypes(resolvers []Resolver) []lua.Option {
	values := make([]*luaResolver, 0, len(resolvers))
	for _, r := range resolvers {
		provider := providerID(r)
		if provider != "" {
			getVarInt("provider", provider, "policy_repeat_calls")
		}
		values = append(values, &luaResolver{r: r, provider: provider})
	}
	return []lua.Option{
		lua.Type[luaResolver](lua.Method("resolve", resolverResolve)),
		lua.Global("Resolvers", values),
		lua.Global("ResolveBatch", lua.GoFunc(resolverBatch)),
	}
}

func resolverResolve(c *lua.Call) error {
	r := c.Arg[*luaResolver](0)
	msg := c.Arg[*dns.Msg](1)
	ci := c.Arg[ClientInfo](2)
	ctx := c.Context()
	metrics := luaMetricsFrom(ctx)

	// Don't start more upstream work once the script has run out of time.
	if err := ctx.Err(); err != nil {
		metrics.addContextError(ctx)
		return lua.Terminate(err)
	}
	notePolicyCall(ctx, r.provider)

	resp, err := luaResolveUpstream(ctx, r.r, msg, ci)
	// A legacy Resolver.Resolve call that passes the deadline is left to
	// finish in the background; end the script now rather than at the
	// interpreter's next check, which can be a thousand more queries away.
	if ctxErr := ctx.Err(); ctxErr != nil {
		metrics.addContextError(ctx)
		return lua.Terminate(ctxErr)
	}

	// Return the answer and the error
	resp, err = luaUpstreamResult(metrics, resp, err)
	if err != nil {
		return c.Return2(resp, &luaError{err})
	}
	return c.Return2(resp, (*luaError)(nil))
}

// luaResolveUpstream runs one upstream call and waits for it no longer than
// the script's context allows. Context-aware resolvers receive the context;
// legacy Resolver implementations can't be cancelled, so after a timeout at
// most this one call remains in flight; the buffered channel lets its
// goroutine exit when it returns.
func luaResolveUpstream(ctx context.Context, r Resolver, msg *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	if ctx.Done() == nil { // no configured timeout
		return resolveWithContext(ctx, r, msg, ci)
	}
	type result struct {
		msg *dns.Msg
		err error
	}
	ch := make(chan result, 1)
	request := msg.Copy()
	go func() {
		if err := ctx.Err(); err != nil {
			ch <- result{nil, err}
			return
		}
		resp, err := resolveWithContext(ctx, r, request, ci)
		ch <- result{resp, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		return res.msg, res.err
	}
}

// luaUpstreamResult applies the native reply gate and counts what came back.
func luaUpstreamResult(metrics *luaUpstreamMetrics, resp *dns.Msg, err error) (*dns.Msg, error) {
	if !validResolverOPT(resp) {
		metrics.add(luaUpstreamMalformedOPT)
		return nil, fmt.Errorf("invalid upstream OPT record layout")
	}
	if err != nil {
		var queryTimeout QueryTimeoutError
		var netError net.Error
		switch {
		case errors.Is(err, errInvalidOPT):
			metrics.add(luaUpstreamMalformedOPT)
		case errors.Is(err, errTrailingData):
			metrics.add(luaUpstreamTrailingData)
		case errors.Is(err, errMalformedWire):
			metrics.add(luaUpstreamMalformedWire)
		case errors.As(err, &queryTimeout), errors.Is(err, context.DeadlineExceeded), errors.As(err, &netError) && netError.Timeout():
			metrics.add(luaUpstreamProviderTimeout)
		default:
			metrics.add(luaUpstreamError)
		}
		return resp, err
	}
	if resp == nil {
		metrics.add(luaUpstreamNilResponse)
		return nil, nil
	}
	if hasUnregisteredEDE(resp) {
		metrics.add(luaUpstreamEDEUnknown)
	}
	if metrics != nil && resp.IsEdns0() != nil {
		for _, option := range resp.IsEdns0().Option {
			if ede, ok := option.(*dns.EDNS0_EDE); ok {
				key := "other"
				if ede.InfoCode <= 35 {
					key = fmt.Sprint(ede.InfoCode)
				}
				metrics.edeCodes.Add(key, 1)
			}
		}
	}
	return resp, nil
}

// hasUnregisteredEDE reports whether a reply carries an EDE code outside
// the current IANA assigned range (0–35). Policy-dependent UNKNOWN verdicts stay in Lua.
func hasUnregisteredEDE(msg *dns.Msg) bool {
	opt := msg.IsEdns0()
	if opt == nil {
		return false
	}
	for _, option := range opt.Option {
		ede, ok := option.(*dns.EDNS0_EDE)
		if !ok {
			continue
		}
		if ede.InfoCode > 35 {
			return true
		}
	}
	return false
}

// Bounded batch; wait for all results or the shared Lua deadline.
func resolverBatch(c *lua.Call) error {
	table := c.Arg[*lua.Table](0)
	if table.Len() < 1 || table.Len() > 3 {
		return fmt.Errorf("ResolveBatch requires one to three resolvers")
	}
	if err := luaChargeArray(c, c.Value(0)); err != nil {
		return err
	}
	resolvers, err := luaArray[*luaResolver](c.Value(0))
	if err != nil {
		return err
	}
	msg := c.Arg[*dns.Msg](1)
	ci := c.Arg[ClientInfo](2)
	ctx := c.Context()
	metrics := luaMetricsFrom(ctx)
	if err := ctx.Err(); err != nil {
		metrics.addContextError(ctx)
		return lua.Terminate(err)
	}

	type luaBatchResult struct {
		index int
		msg   *dns.Msg
		err   error
	}
	// Buffered for every call so abandoned calls can send and exit after a
	// timeout.
	results := make(chan luaBatchResult, len(resolvers))
	for i, resolver := range resolvers {
		if err := ctx.Err(); err != nil {
			metrics.addContextError(ctx)
			return lua.Terminate(err)
		}
		notePolicyCall(ctx, resolver.provider)
		request := msg.Copy()
		go func() {
			if err := ctx.Err(); err != nil {
				results <- luaBatchResult{i, nil, err}
				return
			}
			answer, err := resolveWithContext(ctx, resolver.r, request, ci)
			results <- luaBatchResult{i, answer, err}
		}()
	}

	answers := make([]*dns.Msg, len(resolvers))
	for remaining := len(resolvers); remaining > 0; remaining-- {
		select {
		case <-ctx.Done():
			metrics.addContextError(ctx)
			return lua.Terminate(ctx.Err())
		case res := <-results:
			if err := ctx.Err(); err != nil {
				metrics.addContextError(ctx)
				return lua.Terminate(err)
			}
			if answer, err := luaUpstreamResult(metrics, res.msg, res.err); err == nil {
				answers[res.index] = answer
			}
		}
	}
	if err := ctx.Err(); err != nil {
		metrics.addContextError(ctx)
		return lua.Terminate(err)
	}
	result := lua.NewTable(len(answers), 0)
	for i, answer := range answers {
		if answer != nil {
			result.Set(lua.Int(int64(i+1)), lua.ValueOf(answer))
		}
	}
	return c.Return(result)
}
