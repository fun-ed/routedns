//go:build !nolua && (amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x)

package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestLuaResolverOPTLayout(t *testing.T) {
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}}
	nonroot := &dns.OPT{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeOPT, Class: 1232}}
	address := &dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}}
	cases := []struct {
		name  string
		msg   *dns.Msg
		valid bool
	}{
		{"absent", &dns.Msg{}, true},
		{"one", &dns.Msg{Extra: []dns.RR{opt}}, true},
		{"normal-additional", &dns.Msg{Extra: []dns.RR{address, opt}}, true},
		{"duplicate", &dns.Msg{Extra: []dns.RR{opt, opt}}, false},
		{"answer", &dns.Msg{Answer: []dns.RR{opt}}, false},
		{"authority", &dns.Msg{Ns: []dns.RR{opt}}, false},
		{"nonroot", &dns.Msg{Extra: []dns.RR{nonroot}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.valid, validResolverOPT(tc.msg))
			for name, script := range map[string]string{
				"sequential": `function Resolve(q, ci) return Resolvers[1]:resolve(q, ci) end`,
				"batch":      `function Resolve(q, ci) local a = ResolveBatch({Resolvers[1]}, q, ci); return a[1], nil end`,
			} {
				t.Run(name, func(t *testing.T) {
					upstream := &TestResolver{ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) { return tc.msg, nil }}
					resolver, err := NewLua("opt-layout", LuaOptions{Script: script}, upstream)
					require.NoError(t, err)
					answer, err := resolver.Resolve(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), ClientInfo{})
					if tc.valid {
						require.NoError(t, err)
						require.NotNil(t, answer)
					} else {
						require.Nil(t, answer)
						if name == "sequential" {
							require.ErrorContains(t, err, "invalid upstream OPT")
						}
					}
				})
			}
		})
	}
}
