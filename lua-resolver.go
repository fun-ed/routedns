//go:build !nolua && (amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x)

package rdns

import (
	"fmt"
	"sync"

	lua "github.com/folbricht/glua"
	"github.com/miekg/dns"
)

// Resolver functions

// luaResolver is an upstream resolver as scripts see it.
type luaResolver struct{ r Resolver }

// luaResolverTypes makes the resolvers available to scripts as the Resolvers
// array.
func luaResolverTypes(resolvers []Resolver) []lua.Option {
	values := make([]*luaResolver, 0, len(resolvers))
	for _, r := range resolvers {
		values = append(values, &luaResolver{r})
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

	resp, err := r.r.Resolve(msg, ci)
	if !validResolverOPT(resp) {
		resp, err = nil, fmt.Errorf("invalid upstream OPT record layout")
	}

	// The upstream query isn't interrupted at the deadline, so end the
	// script once it returns past it, rather than at the interpreter's next
	// check, which can be a thousand more queries away.
	if err := c.Context().Err(); err != nil {
		return lua.Terminate(err)
	}

	// Return the answer and the error
	if err != nil {
		return c.Return2(resp, &luaError{err})
	}
	return c.Return2(resp, (*luaError)(nil))
}

// RFC 6891 allows at most one OPT, with a root owner in Additional only.
// Reject malformed replies before Lua can select a misleading last OPT.
func validResolverOPT(msg *dns.Msg) bool {
	if msg == nil {
		return true
	}
	seen := false
	for section, records := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range records {
			if rr.Header().Rrtype != dns.TypeOPT {
				continue
			}
			if _, ok := rr.(*dns.OPT); !ok || section != 2 || seen || rr.Header().Name != "." {
				return false
			}
			seen = true
		}
	}
	return true
}

// Experimental bounded batch; wait for every result before returning to Lua.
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
	answers := make([]*dns.Msg, len(resolvers))
	var wg sync.WaitGroup
	for i, resolver := range resolvers {
		request := msg.Copy()
		wg.Go(func() {
			answer, err := resolver.r.Resolve(request, ci)
			if err == nil && validResolverOPT(answer) {
				answers[i] = answer
			}
		})
	}
	wg.Wait()
	if err := c.Context().Err(); err != nil {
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
