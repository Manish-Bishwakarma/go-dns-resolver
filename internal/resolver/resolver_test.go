package resolver

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// These tests never touch the real Internet. A fakeNet listens on one loopback
// port and plays root server, TLD server and authoritative server all at once:
// for every question it replays a script of prepared replies, one per time the
// question is asked. A referral whose glue says 127.0.0.1 therefore leads the
// resolver straight back to the same fake, which then plays the next role.

// --- helpers to build records and scripts -----------------------------------

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func rrHeader(owner string, t dnsmessage.Type) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: name(owner), Type: t, Class: dnsmessage.ClassINET, TTL: 60}
}

func aRec(owner, ip string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: rrHeader(owner, dnsmessage.TypeA),
		Body:   &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()},
	}
}

func nsRec(zone, host string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: rrHeader(zone, dnsmessage.TypeNS),
		Body:   &dnsmessage.NSResource{NS: name(host)},
	}
}

func cnameRec(owner, target string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: rrHeader(owner, dnsmessage.TypeCNAME),
		Body:   &dnsmessage.CNAMEResource{CNAME: name(target)},
	}
}

// referralTo is a reply that says "ask zone's name server instead".
func referralTo(zone, host string, glueIP string) dnsmessage.Message {
	m := dnsmessage.Message{Authorities: []dnsmessage.Resource{nsRec(zone, host)}}
	if glueIP != "" {
		m.Additionals = []dnsmessage.Resource{aRec(host, glueIP)}
	}
	return m
}

func authoritative(answers ...dnsmessage.Resource) dnsmessage.Message {
	return dnsmessage.Message{Header: dnsmessage.Header{Authoritative: true}, Answers: answers}
}

// --- the fake network --------------------------------------------------------

type fakeNet struct {
	port string

	mu         sync.Mutex
	spoofFirst bool                            // send a forged reply (wrong ID) before every real one
	script     map[string][]dnsmessage.Message // "name. TYPE" -> replies, in order
	hits       map[string]int
}

func newFakeNet(t *testing.T, script map[string][]dnsmessage.Message) *fakeNet {
	t.Helper()
	f := &fakeNet{script: script, hits: map[string]int{}}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.port = fmt.Sprint(pc.LocalAddr().(*net.UDPAddr).Port)
	ln, err := net.Listen("tcp", "127.0.0.1:"+f.port)
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })

	go func() { // UDP
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			if f.spoofing() {
				fake := f.reply(req, false)
				fake.ID++
				out, _ := fake.Pack()
				pc.WriteTo(out, addr)
			}
			real := f.reply(req, false)
			out, _ := real.Pack()
			pc.WriteTo(out, addr)
		}
	}()

	go func() { // TCP
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var size [2]byte
				if _, err := conn.Read(size[:]); err != nil {
					return
				}
				buf := make([]byte, int(size[0])<<8|int(size[1]))
				if _, err := conn.Read(buf); err != nil {
					return
				}
				var req dnsmessage.Message
				if req.Unpack(buf) != nil {
					return
				}
				real := f.reply(req, true)
				out, _ := real.Pack()
				conn.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
			}()
		}
	}()
	return f
}

func (f *fakeNet) reply(req dnsmessage.Message, tcp bool) dnsmessage.Message {
	q := req.Questions[0]
	key := q.Name.String() + " " + strings.TrimPrefix(q.Type.String(), "Type")
	if tcp {
		key += " tcp"
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	replies, ok := f.script[key]
	if !ok {
		return dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true, RCode: dnsmessage.RCodeRefused}, Questions: req.Questions}
	}
	n := f.hits[key]
	f.hits[key]++
	resp := replies[min(n, len(replies)-1)] // the last reply repeats forever
	resp.ID = req.ID
	resp.Response = true
	resp.Questions = req.Questions
	return resp
}

func (f *fakeNet) spoofing() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.spoofFirst
}

func (f *fakeNet) setSpoofing(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.spoofFirst = on
}

func (f *fakeNet) hitCount(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[key]
}

func newTestResolver(f *fakeNet) *Resolver {
	return New(Config{
		Roots:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Port:           f.port,
		AttemptTimeout: time.Second,
	})
}

func question(n string, t dnsmessage.Type) dnsmessage.Question {
	return dnsmessage.Question{Name: name(n), Type: t, Class: dnsmessage.ClassINET}
}

func ctxWithTimeout(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// --- tests --------------------------------------------------------------------

func TestFollowsReferralsFromRootToAnswer(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"www.example.com. A": {
			referralTo("com.", "a.gtld-servers.com.", "127.0.0.1"),      // the "root" says: ask .com
			referralTo("example.com.", "ns1.example.com.", "127.0.0.1"), // the ".com server" says: ask example.com
			authoritative(aRec("www.example.com.", "93.184.216.34")),    // example.com answers
		},
	})
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("www.example.com.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if resp.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	got := resp.Answers[0].Body.(*dnsmessage.AResource).A
	if got != [4]byte{93, 184, 216, 34} {
		t.Errorf("wrong address: %v", got)
	}
	if n := f.hitCount("www.example.com. A"); n != 3 {
		t.Errorf("expected 3 queries (root, TLD, authoritative), got %d", n)
	}
}

// This is the case the original code could not handle: the referral names the
// servers but gives no IP addresses, so the resolver must look them up itself.
func TestLooksUpNameServersWhenReferralHasNoGlue(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"www.example.org. A": {
			referralTo("org.", "ns.hoster.net.", ""), // no glue!
			authoritative(aRec("www.example.org.", "10.1.2.3")),
		},
		"ns.hoster.net. A": {
			authoritative(aRec("ns.hoster.net.", "127.0.0.1")),
		},
	})
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("www.example.org.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answers) != 1 || resp.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 1, 2, 3} {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if n := f.hitCount("ns.hoster.net. A"); n != 1 {
		t.Errorf("name server should have been looked up once, got %d", n)
	}
}

func TestFollowsCNAMEToAnotherZone(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"www.shop.test. A": {authoritative(cnameRec("www.shop.test.", "edge.cdn.test."))},
		"edge.cdn.test. A": {authoritative(aRec("edge.cdn.test.", "10.0.0.1"))},
	})
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("www.shop.test.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answers) != 2 ||
		resp.Answers[0].Header.Type != dnsmessage.TypeCNAME ||
		resp.Answers[1].Header.Type != dnsmessage.TypeA {
		t.Fatalf("expected CNAME then A, got %+v", resp.Answers)
	}
}

func TestCNAMEChainInsideOneReply(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"a.chain.test. A": {authoritative(
			cnameRec("a.chain.test.", "b.chain.test."),
			aRec("b.chain.test.", "10.0.0.2"),
			aRec("unrelated.test.", "6.6.6.6"), // must be dropped
		)},
	})
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("a.chain.test.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answers) != 2 {
		t.Fatalf("expected CNAME + A only, got %+v", resp.Answers)
	}
	if n := f.hitCount("b.chain.test. A"); n != 0 {
		t.Errorf("target was in the reply, no extra lookup expected")
	}
}

func TestNXDOMAIN(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"nope.example.com. A": {{Header: dnsmessage.Header{Authoritative: true, RCode: dnsmessage.RCodeNameError}}},
	})
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("nope.example.com.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if resp.RCode != dnsmessage.RCodeNameError {
		t.Errorf("expected NXDOMAIN, got %v", resp.RCode)
	}
}

func TestNoDataIsSuccessWithoutAnswers(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"www.example.com. AAAA": {authoritative()},
	})
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("www.example.com.", dnsmessage.TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if resp.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 0 {
		t.Errorf("expected NOERROR with no answers, got %+v", resp)
	}
}

func TestReferralLoopIsStopped(t *testing.T) {
	// Every server keeps sending us to "test." again and again.
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"loop.test. A": {referralTo("test.", "ns.test.", "127.0.0.1")},
	})
	_, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("loop.test.", dnsmessage.TypeA))
	if err == nil {
		t.Fatal("expected an error for a referral loop")
	}
	if n := f.hitCount("loop.test. A"); n > 3 {
		t.Errorf("loop should be detected quickly, but %d queries were sent", n)
	}
}

func TestCNAMELoopIsStopped(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"a.loop.test. A": {authoritative(
			cnameRec("a.loop.test.", "b.loop.test."),
			cnameRec("b.loop.test.", "a.loop.test."),
		)},
	})
	if _, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("a.loop.test.", dnsmessage.TypeA)); err == nil {
		t.Fatal("expected an error for a CNAME loop")
	}
}

func TestForgedRepliesAreIgnored(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"www.example.com. A": {authoritative(aRec("www.example.com.", "93.184.216.34"))},
	})
	f.setSpoofing(true)
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("www.example.com.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answers) != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestRetriesOverTCPWhenTruncated(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"big.example.com. A":     {{Header: dnsmessage.Header{Truncated: true, Authoritative: true}}},
		"big.example.com. A tcp": {authoritative(aRec("big.example.com.", "10.9.9.9"))},
	})
	resp, err := newTestResolver(f).Resolve(ctxWithTimeout(t), question("big.example.com.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answers) != 1 {
		t.Fatalf("expected the answer from TCP, got %+v", resp)
	}
}

func TestTriesNextServerAfterFailure(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"www.example.com. A": {authoritative(aRec("www.example.com.", "10.0.0.9"))},
	})
	r := New(Config{
		// Nothing listens on 127.0.0.2:port, so the first server fails
		// (connection refused) and the resolver must move on.
		Roots:          []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")},
		Port:           f.port,
		AttemptTimeout: 500 * time.Millisecond,
	})
	resp, err := r.Resolve(ctxWithTimeout(t), question("www.example.com.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answers) != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestForwardingMode(t *testing.T) {
	f := newFakeNet(t, map[string][]dnsmessage.Message{
		"www.example.com. A": {{Answers: []dnsmessage.Resource{aRec("www.example.com.", "1.2.3.4")}}},
	})
	r := New(Config{Forwarders: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: f.port})
	resp, err := r.Resolve(ctxWithTimeout(t), question("www.example.com.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answers) != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestBudgetStopsRunawayLookups(t *testing.T) {
	b := &budget{left: 2}
	if b.spend() != nil || b.spend() != nil {
		t.Fatal("first two queries should be allowed")
	}
	if b.spend() == nil {
		t.Fatal("third query should be refused")
	}
}

// --- pure functions -------------------------------------------------------------

func TestParseReferralDropsUntrustedGlue(t *testing.T) {
	msg := &dnsmessage.Message{
		Authorities: []dnsmessage.Resource{
			nsRec("example.com.", "ns1.example.com."),
			nsRec("example.com.", "ns.elsewhere.net."),
		},
		Additionals: []dnsmessage.Resource{
			aRec("ns1.example.com.", "1.1.1.1"),   // good: one of the name servers, inside .com
			aRec("ns.elsewhere.net.", "5.5.5.5"),  // outside the zone of the server that sent this
			aRec("evil.attacker.org.", "6.6.6.6"), // not even a name server of this referral
		},
	}
	// The referral came from a server for "com.".
	ref, err := parseReferral(msg, name("www.example.com."), "com.")
	if err != nil {
		t.Fatal(err)
	}
	if len(ref.glue) != 1 || ref.glue[0] != netip.MustParseAddr("1.1.1.1") {
		t.Errorf("only the trustworthy glue should be kept, got %v", ref.glue)
	}
	if len(ref.nameServers) != 2 {
		t.Errorf("both name servers should be listed, got %v", ref.nameServers)
	}
}

func TestParseReferralRejectsWrongZone(t *testing.T) {
	msg := &dnsmessage.Message{Authorities: []dnsmessage.Resource{nsRec("attacker.org.", "ns.attacker.org.")}}
	if _, err := parseReferral(msg, name("www.example.com."), "."); err == nil {
		t.Error("a referral for an unrelated zone must be rejected")
	}
}

func TestParseReferralWithoutNSIsNotAReferral(t *testing.T) {
	ref, err := parseReferral(&dnsmessage.Message{}, name("www.example.com."), ".")
	if ref != nil || err != nil {
		t.Errorf("expected (nil, nil), got (%v, %v)", ref, err)
	}
}

func TestExtractAnswerIsCaseInsensitive(t *testing.T) {
	q := question("WWW.Example.COM.", dnsmessage.TypeA)
	set, err := extractAnswer(q, []dnsmessage.Resource{aRec("www.example.com.", "1.2.3.4")})
	if err != nil || len(set.records) != 1 {
		t.Fatalf("got %+v, %v", set, err)
	}
}

func TestIsSubdomainAndLabelCount(t *testing.T) {
	cases := []struct {
		name, zone string
		sub        bool
	}{
		{"www.example.com.", ".", true},
		{"www.example.com.", "com.", true},
		{"example.com.", "example.com.", true},
		{"badexample.com.", "example.com.", false}, // must not match on a bare suffix
		{"example.org.", "com.", false},
	}
	for _, c := range cases {
		if got := isSubdomain(c.name, c.zone); got != c.sub {
			t.Errorf("isSubdomain(%q, %q) = %v, want %v", c.name, c.zone, got, c.sub)
		}
	}
	if labelCount(".") != 0 || labelCount("com.") != 1 || labelCount("example.com.") != 2 {
		t.Error("labelCount is wrong")
	}
}
