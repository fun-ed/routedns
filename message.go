package rdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Limits for the size of messages without compression. The records of a response
// are often for the same name, so it can be larger than what fits in a message.
const (
	maxQuerySize    = dns.MaxMsgSize
	maxResponseSize = 4 * dns.MaxMsgSize
)

var (
	errMsgTooLarge   = errors.New("message too large without compression")
	errInvalidOPT    = errors.New("invalid OPT record layout")
	errTrailingData  = errors.New("trailing bytes in DNS message")
	errMalformedWire = errors.New("malformed DNS wire message")
)

// unpackMsg decodes a message of which the size without compression is within the
// limit. Small messages are always decoded.
func unpackMsg(b []byte, limit int) (*dns.Msg, error) {
	if len(b) > 4096 && !fitsUncompressed(b, limit) {
		return nil, errMsgTooLarge
	}
	m := new(dns.Msg)
	return m, m.Unpack(b)
}

// Strict response decoding is separate from client query framing, which retains
// the existing listener-specific validation behavior.
func unpackResponseMsg(b []byte) (*dns.Msg, error) {
	m, err := unpackMsg(b, maxResponseSize)
	if err != nil {
		if m == nil {
			return nil, err
		}
		return m, fmt.Errorf("%w: %w", errMalformedWire, err)
	}
	if err := validateWireMessage(b); err != nil {
		return m, fmt.Errorf("%w: %w", errMalformedWire, err)
	}
	return m, nil
}

// validateWireMessage checks that b is exactly one DNS message. dns.Msg.Unpack
// stops at the declared section counts, silently correcting counts that don't
// match the wire and ignoring anything after them. This walks the same wire
// with the dns unpack helpers so compression stays supported and work is
// bounded by the message length, and rejects malformed OPT records as well.
func validateWireMessage(b []byte) error {
	if len(b) < 12 {
		return errors.New("short DNS header")
	}
	var counts [4]int
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(b[4+2*i:]))
	}
	off := 12
	for range counts[0] {
		_, end, err := dns.UnpackDomainName(b, off)
		if err != nil {
			return err
		}
		if end <= off || end+4 > len(b) {
			return errors.New("truncated question")
		}
		off = end + 4
	}
	seenOPT := false
	for section, count := range counts[1:] {
		for range count {
			if off >= len(b) {
				return errors.New("missing declared record")
			}
			rr, end, err := dns.UnpackRR(b, off)
			if err != nil {
				return err
			}
			if end <= off || end > len(b) {
				return errors.New("invalid record length")
			}
			// A QUERY response must carry RDATA for these common typed RRs.
			// DNS UPDATE and empty OPT (and opaque RR types) remain valid.
			if b[2]&0x80 != 0 && (b[2]>>3)&0x0f == dns.OpcodeQuery && rr.Header().Rdlength == 0 {
				switch rr.Header().Rrtype {
				case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeDNAME, dns.TypeSOA, dns.TypeNS, dns.TypePTR, dns.TypeMX, dns.TypeTXT, dns.TypeSRV, dns.TypeDS, dns.TypeDNSKEY, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeCAA, dns.TypeHTTPS, dns.TypeSVCB:
					return errors.New("zero-length RDATA in typed QUERY response")
				}
			}
			if reason := optLayoutError(rr, section, seenOPT); reason != "" {
				return fmt.Errorf("%w: %s", errInvalidOPT, reason)
			}
			if rr.Header().Rrtype == dns.TypeOPT {
				seenOPT = true
			}
			off = end
		}
	}
	if off != len(b) {
		return fmt.Errorf("%w: %d", errTrailingData, len(b)-off)
	}
	return nil
}

const (
	invalidOPTType      = "opt-type"
	invalidOPTSection   = "opt-section"
	invalidOPTDuplicate = "opt-duplicate"
	invalidOPTOwner     = "opt-owner"
)

// optLayoutError returns a bounded reason when rr is an OPT record that breaks
// RFC 6891: only a single *dns.OPT with a root owner is allowed, in Additional.
func optLayoutError(rr dns.RR, section int, seen bool) string {
	if rr.Header().Rrtype != dns.TypeOPT {
		return ""
	}
	if _, ok := rr.(*dns.OPT); !ok {
		return invalidOPTType
	}
	if section != 2 {
		return invalidOPTSection
	}
	if seen {
		return invalidOPTDuplicate
	}
	if rr.Header().Name != "." {
		return invalidOPTOwner
	}
	return ""
}

func invalidResolverOPT(msg *dns.Msg) string {
	if msg == nil {
		return ""
	}
	seen := false
	for section, records := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range records {
			if reason := optLayoutError(rr, section, seen); reason != "" {
				return reason
			}
			if rr.Header().Rrtype == dns.TypeOPT {
				seen = true
			}
		}
	}
	return ""
}

// RFC 6891 allows at most one OPT, with a root owner in Additional only.
// Reject malformed replies before Lua can select a misleading last OPT.
func validResolverOPT(msg *dns.Msg) bool {
	return invalidResolverOPT(msg) == ""
}

// fitsUncompressed reports whether the records of a message are within the limit.
// They're decoded one at a time, so it doesn't need much memory. Messages with more
// than one question never fit. Invalid ones do, since decoding them fails anyway.
func fitsUncompressed(b []byte, limit int) bool {
	off := 12 // after the header
	switch binary.BigEndian.Uint16(b[4:]) {
	case 0:
	case 1:
		_, end, err := dns.UnpackDomainName(b, off)
		if err != nil {
			return true
		}
		off = end + 4 // type and class
	default:
		return false
	}
	var size int
	for off < len(b) {
		rr, end, err := dns.UnpackRR(b, off)
		if err != nil {
			return true
		}
		off = end
		size += dns.Len(rr)
		if size > limit {
			return false
		}
	}
	return true
}

// Confirms that a response from an upstream answers the question that was
// asked. As per https://tools.ietf.org/html/rfc7858#section-3.3 and RFC 5452
// section 9.1, the response to a query that carried a Question must echo it
// back. A response with an empty Question section (QDCOUNT=0) is rejected
// rather than accepted - on datagram transports, skipping the check would
// leave only the 16-bit transaction ID and source port as anti-spoofing
// protection. On authenticated transports it guards against a misbehaving
// upstream, and stops a mismatched answer from being stored in a cache under
// the key of the question that was actually asked.
//
// Queries without a Question section are not validated. The name comparison is
// case-insensitive; RouteDNS does not use DNS-0x20, so case carries no
// information that needs preserving here.
func validateResponseQuestion(q, a *dns.Msg) error {
	if len(q.Question) == 0 {
		return nil
	}
	question := q.Question[0]
	if len(a.Question) == 0 {
		return fmt.Errorf("expected answer for %s, got response with empty question section", question.String())
	}
	answer := a.Question[0]
	if !strings.EqualFold(answer.Name, question.Name) || answer.Qclass != question.Qclass || answer.Qtype != question.Qtype {
		return fmt.Errorf("expected answer for %s, got %s", question.String(), answer.String())
	}
	return nil
}

// validateQuery returns an error if a message from a client isn't a query with a
// single question, or if it has OPT records that IsEdns0() doesn't return. The
// latter are still sent upstream, but nothing else would see them.
func validateQuery(q *dns.Msg) error {
	if q.Response {
		return errors.New("message is a response")
	}
	if len(q.Question) != 1 {
		return fmt.Errorf("expected one question, got %d", len(q.Question))
	}
	var opts int
	for _, rr := range slices.Concat(q.Answer, q.Ns, q.Extra) {
		if rr.Header().Rrtype == dns.TypeOPT {
			opts++
		}
	}
	if opts > 1 || opts == 1 && q.IsEdns0() == nil {
		return errors.New("invalid OPT records")
	}
	return nil
}

// lowerCaseQuery returns the query with its name in lower case. The result shares the
// records with the original.
func lowerCaseQuery(q *dns.Msg) *dns.Msg {
	name := strings.ToLower(q.Question[0].Name)
	if name == q.Question[0].Name {
		return q
	}
	lower := *q
	lower.Question = slices.Clone(q.Question)
	lower.Question[0].Name = name
	return &lower
}

// Return the query name from a DNS query.
func qName(q *dns.Msg) string {
	if len(q.Question) == 0 {
		return ""
	}
	return q.Question[0].Name
}

// Returns the string representation of the query type, rendering types with no
// registered name as "TYPE<n>". Returns an empty string for a query with no
// question section.
func qType(q *dns.Msg) string {
	if len(q.Question) == 0 {
		return ""
	}
	return dns.Type(q.Question[0].Qtype).String()
}

// Reports whether an opcode may be acted on in QUIC 0-RTT data. RFC 9250 4.5
// permits only QUERY and NOTIFY, as 0-RTT is replayable and every other opcode
// changes state on the server that ultimately handles it.
func isReplayableOpcode(opcode int) bool {
	return opcode == dns.OpcodeQuery || opcode == dns.OpcodeNotify
}

// Return the result code name from a DNS response.
func rCode(r *dns.Msg) string {
	if result, ok := dns.RcodeToString[r.Rcode]; ok {
		return result
	}
	return strconv.Itoa(r.Rcode)
}

// Returns a NXDOMAIN answer for a query.
func nxdomain(q *dns.Msg) *dns.Msg {
	return responseWithCode(q, dns.RcodeNameError)
}

// Returns a SERVFAIL answer for a query.
func servfail(q *dns.Msg) *dns.Msg {
	return responseWithCode(q, dns.RcodeServerFailure)
}

// Returns a REFUSED answer for a query.
func refused(q *dns.Msg) *dns.Msg {
	return responseWithCode(q, dns.RcodeRefused)
}

// Build a response for a query with the given response code.
func responseWithCode(q *dns.Msg, rcode int) *dns.Msg {
	a := new(dns.Msg)
	a.SetRcode(q, rcode)
	a.RecursionAvailable = true // we support recursion (even if we didn't actually do any)
	return a
}

// Answers a PTR query with a name
func ptr(q *dns.Msg, names []string) *dns.Msg {
	a := new(dns.Msg)
	a.SetReply(q)
	a.RecursionAvailable = true // we support recursion (even if we didn't actually do any)
	answer := make([]dns.RR, 0, len(names))
	for _, name := range names {
		rr := &dns.PTR{
			Hdr: dns.RR_Header{
				Name:   q.Question[0].Name,
				Rrtype: dns.TypePTR,
				Class:  dns.ClassINET,
				Ttl:    3600,
			},
			Ptr: dns.Fqdn(name),
		}
		answer = append(answer, rr)
	}
	a.Answer = answer
	return a
}

// Returns a deep copy of a set of records. Used where records are handed
// out from state that is shared between queries, since consumers of a
// response, packing it included, can modify the records in it.
func copyRRs(rrs []dns.RR) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, dns.Copy(rr))
	}
	return out
}

// Changes the UDP size in the EDNS0 record, adding an OPT record if there
// isn't one already. A size of 0 keeps the one from the client. In both cases
// it's reduced to the limit, which is what can be received.
//
// The query is modified in place, so the caller has to own it. Both callers are
// upstream clients working on the copy they made to pack.
func setUDPSize(q *dns.Msg, size, limit uint16) {
	edns0 := q.IsEdns0()
	if edns0 == nil {
		if size > 0 {
			q.SetEdns0(min(size, limit), false)
		}
		return
	}
	if size == 0 {
		size = edns0.UDPSize()
	}
	edns0.SetUDPSize(min(size, limit))
}

// Removes EDNS0 from a response if the query doesn't have it. Clients must not receive it in
// that case (RFC 6891 6.1.1), but a resolver or a cached response can have added it.
func stripEDNS0(q, a *dns.Msg) {
	if q.IsEdns0() != nil || a.IsEdns0() == nil {
		return
	}
	a.Extra = slices.DeleteFunc(a.Extra, func(rr dns.RR) bool {
		return rr.Header().Rrtype == dns.TypeOPT
	})
}
