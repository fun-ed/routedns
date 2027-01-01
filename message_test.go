package rdns

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestSetUDPSize(t *testing.T) {
	tests := map[string]struct {
		before   uint16 // Size in the query, 0 if it doesn't have EDNS0
		size     uint16
		expected uint16
	}{
		"added":                  {0, 1232, 1232},
		"replaced":               {512, 1232, 1232},
		"disabled":               {512, 0, 512},
		"disabled without EDNS0": {0, 0, 0},
		"added above limit":      {0, 8192, 4096},
		"replaced above limit":   {512, 8192, 4096},
		"query above limit":      {8192, 0, 4096},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			if test.before > 0 {
				q.SetEdns0(test.before, false)
			}
			setUDPSize(q, test.size, 4096)
			if test.expected == 0 {
				require.Empty(t, q.Extra)
				return
			}
			require.Len(t, q.Extra, 1)
			require.Equal(t, test.expected, q.IsEdns0().UDPSize())
		})
	}
}

func TestValidateResponseQuestion(t *testing.T) {
	query := func(name string, qtype uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		return q
	}

	tests := []struct {
		name    string
		q, a    *dns.Msg
		wantErr bool
	}{
		{
			name: "matching question",
			q:    query("example.com.", dns.TypeA),
			a:    query("example.com.", dns.TypeA),
		},
		{
			name: "name case does not matter",
			q:    query("ExAmPlE.CoM.", dns.TypeA),
			a:    query("example.com.", dns.TypeA),
		},
		{
			name:    "name mismatch",
			q:       query("victim.example.", dns.TypeA),
			a:       query("attacker.example.", dns.TypeA),
			wantErr: true,
		},
		{
			name:    "type mismatch",
			q:       query("example.com.", dns.TypeA),
			a:       query("example.com.", dns.TypeAAAA),
			wantErr: true,
		},
		{
			name: "class mismatch",
			q:    query("example.com.", dns.TypeA),
			a: func() *dns.Msg {
				a := query("example.com.", dns.TypeA)
				a.Question[0].Qclass = dns.ClassCHAOS
				return a
			}(),
			wantErr: true,
		},
		{
			name:    "empty question in response",
			q:       query("example.com.", dns.TypeA),
			a:       new(dns.Msg),
			wantErr: true,
		},
		{
			// A query without a question can't be validated against.
			name: "empty question in query",
			q:    new(dns.Msg),
			a:    query("example.com.", dns.TypeA),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateResponseQuestion(test.q, test.a)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// repeatRecord returns a compressed message with count records, all the same.
func repeatRecord(t *testing.T, name string, qtype uint16, rdata string, count int) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.Compress = true
	rr, err := dns.NewRR(name + " 60 IN " + dns.Type(qtype).String() + " " + rdata)
	require.NoError(t, err)
	for range count {
		m.Answer = append(m.Answer, rr)
	}
	b, err := m.Pack()
	require.NoError(t, err)
	return b
}

func TestUnpackMsg(t *testing.T) {
	long := strings.Repeat(strings.Repeat("a", 61)+".", 4)

	for _, test := range []struct {
		name     string
		msg      []byte
		query    bool
		response bool
	}{
		{"small", repeatRecord(t, long, dns.TypeA, "192.0.2.1", 200), true, true},
		{"4000 addresses", repeatRecord(t, "www.example.com.", dns.TypeA, "192.0.2.1", 4000), false, true},
		{"long names", repeatRecord(t, long, dns.TypeA, "192.0.2.1", 4000), false, false},
		{"long names in data", repeatRecord(t, long, dns.TypePTR, long, 1000), false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for limit, ok := range map[int]bool{maxQuerySize: test.query, maxResponseSize: test.response} {
				m, err := unpackMsg(test.msg, limit)
				if !ok {
					require.Equal(t, errMsgTooLarge, err)
					continue
				}
				require.NoError(t, err)
				want := new(dns.Msg)
				require.NoError(t, want.Unpack(test.msg))
				require.Equal(t, want, m)
			}
		})
	}

	// Multiple questions
	b := append(make([]byte, 12), bytes.Repeat([]byte{0, 0, 1, 0, 1}, 1000)...)
	binary.BigEndian.PutUint16(b[4:], 1000)
	_, err := unpackMsg(b, maxResponseSize)
	require.Equal(t, errMsgTooLarge, err)

	// Invalid records
	b = repeatRecord(t, "example.com.", dns.TypeA, "192.0.2.1", 1000)
	_, err = unpackMsg(b[:len(b)-1], maxResponseSize)
	require.Error(t, err)
	require.NotEqual(t, errMsgTooLarge, err)
}

func TestUnpackMsgWireStrict(t *testing.T) {
	opt := func() *dns.OPT {
		return &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}}
	}
	response := func(extra ...dns.RR) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("example.com.", dns.TypeA)
		m.Response = true
		m.Compress = true
		m.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP{192, 0, 2, 1}},
			&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP{192, 0, 2, 2}},
		}
		m.Extra = extra
		return m
	}
	pack := func(t *testing.T, m *dns.Msg) []byte {
		t.Helper()
		b, err := m.Pack()
		require.NoError(t, err)
		return b
	}

	t.Run("valid compressed", func(t *testing.T) {
		b := pack(t, response())
		m, err := unpackResponseMsg(b)
		require.NoError(t, err)
		require.Len(t, m.Answer, 2)
	})
	t.Run("valid single OPT", func(t *testing.T) {
		b := pack(t, response(opt()))
		m, err := unpackResponseMsg(b)
		require.NoError(t, err)
		require.NotNil(t, m.IsEdns0())
	})
	t.Run("trailing byte", func(t *testing.T) {
		b := append(pack(t, response()), 0)
		_, err := unpackResponseMsg(b)
		require.ErrorContains(t, err, "trailing bytes")
	})
	t.Run("declared answer count too high", func(t *testing.T) {
		b := pack(t, response())
		binary.BigEndian.PutUint16(b[6:8], 3)
		_, err := unpackResponseMsg(b)
		require.Error(t, err)
	})
	t.Run("declared answer count too low", func(t *testing.T) {
		b := pack(t, response())
		binary.BigEndian.PutUint16(b[6:8], 1)
		_, err := unpackResponseMsg(b)
		require.Error(t, err)
	})
	t.Run("declared question count too low", func(t *testing.T) {
		b := pack(t, response())
		binary.BigEndian.PutUint16(b[4:6], 0)
		_, err := unpackResponseMsg(b)
		require.Error(t, err)
	})
	t.Run("duplicate OPT", func(t *testing.T) {
		b := pack(t, response(opt(), opt()))
		_, err := unpackResponseMsg(b)
		require.ErrorContains(t, err, "invalid OPT")
	})
	t.Run("non-root OPT owner", func(t *testing.T) {
		nonroot := &dns.OPT{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeOPT, Class: 1232}}
		b := pack(t, response(nonroot))
		_, err := unpackResponseMsg(b)
		require.ErrorContains(t, err, "invalid OPT")
	})
	t.Run("OPT in answer", func(t *testing.T) {
		m := response()
		m.Answer = append(m.Answer, opt())
		b := pack(t, m)
		_, err := unpackResponseMsg(b)
		require.ErrorContains(t, err, "invalid OPT")
	})
	t.Run("OPT in authority", func(t *testing.T) {
		m := response()
		m.Ns = []dns.RR{opt()}
		b := pack(t, m)
		_, err := unpackResponseMsg(b)
		require.ErrorContains(t, err, "invalid OPT")
	})
	t.Run("truncated with trailing byte keeps partial message", func(t *testing.T) {
		m := response()
		m.Truncated = true
		b := append(pack(t, m), 0)
		d, err := unpackResponseMsg(b)
		require.Error(t, err)
		require.NotNil(t, d)
		require.True(t, d.Truncated)
	})
	t.Run("truncated cut record keeps partial message", func(t *testing.T) {
		m := response()
		m.Truncated = true
		b := pack(t, m)
		d, err := unpackResponseMsg(b[:len(b)-1])
		require.Error(t, err)
		require.NotNil(t, d)
		require.True(t, d.Truncated)
	})
}

func TestResolverOPTLayout(t *testing.T) {
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}}
	nonroot := &dns.OPT{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeOPT, Class: 1232}}
	address := &dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}}
	rfc3597 := &dns.RFC3597{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}}
	cases := []struct {
		name  string
		msg   *dns.Msg
		valid bool
	}{
		{"nil", nil, true},
		{"absent", &dns.Msg{}, true},
		{"one", &dns.Msg{Extra: []dns.RR{opt}}, true},
		{"normal-additional", &dns.Msg{Extra: []dns.RR{address, opt}}, true},
		{"duplicate", &dns.Msg{Extra: []dns.RR{opt, opt}}, false},
		{"answer", &dns.Msg{Answer: []dns.RR{opt}}, false},
		{"authority", &dns.Msg{Ns: []dns.RR{opt}}, false},
		{"nonroot", &dns.Msg{Extra: []dns.RR{nonroot}}, false},
		{"wrong-type", &dns.Msg{Extra: []dns.RR{rfc3597}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.valid, validResolverOPT(tc.msg))
			if tc.valid && tc.msg != nil {
				require.Empty(t, invalidResolverOPT(tc.msg))
			} else if !tc.valid {
				require.NotEmpty(t, invalidResolverOPT(tc.msg))
			}
		})
	}
}

func TestUnpackResponseRejectsZeroRDATA(t *testing.T) {
	for _, typ := range []uint16{dns.TypeTXT, dns.TypeMX, dns.TypeSOA, dns.TypeA} {
		m := new(dns.Msg).SetReply(new(dns.Msg).SetQuestion("example.com.", typ))
		m.Answer = []dns.RR{&dns.RFC3597{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: typ, Class: dns.ClassINET, Ttl: 60}}}
		wire, err := m.Pack()
		require.NoError(t, err)
		_, err = unpackResponseMsg(wire)
		require.ErrorContains(t, err, "zero-length RDATA")
	}
}
