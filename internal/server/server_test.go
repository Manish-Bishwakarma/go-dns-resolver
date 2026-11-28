package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Manish-Bishwakarma/dns-resolver/internal/resolver"
)

// fakeResolver lets a test decide what the resolver returns.
type fakeResolver func(ctx context.Context, q dnsmessage.Question) (*resolver.Response, error)

func (f fakeResolver) Resolve(ctx context.Context, q dnsmessage.Question) (*resolver.Response, error) {
	return f(ctx, q)
}

func aRecord(owner string, ip string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()},
	}
}

// startServer runs a server on a random loopback port and stops it when the test ends.
func startServer(t *testing.T, res Resolver) string {
	t.Helper()
	srv, err := New(res, Config{Addr: "127.0.0.1:0", QueryTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve returned %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("server did not stop")
		}
	})
	return srv.Addr().String()
}

func query(name string, typ dnsmessage.Type, edns uint16) dnsmessage.Message {
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}
	if edns > 0 {
		var h dnsmessage.ResourceHeader
		_ = h.SetEDNS0(int(edns), dnsmessage.RCodeSuccess, false)
		m.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{}}}
	}
	return m
}

// send sends raw bytes and returns the decoded reply, or nil if none arrives.
func send(t *testing.T, addr string, packet []byte, wait time.Duration) *dnsmessage.Message {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(wait))
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buf[:n]); err != nil {
		t.Fatalf("server sent an undecodable reply: %v", err)
	}
	return &reply
}

func ask(t *testing.T, addr string, m dnsmessage.Message) *dnsmessage.Message {
	t.Helper()
	packet, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply := send(t, addr, packet, 3*time.Second)
	if reply == nil {
		t.Fatal("no reply from server")
	}
	return reply
}

func TestAnswersAQuery(t *testing.T) {
	addr := startServer(t, fakeResolver(func(_ context.Context, q dnsmessage.Question) (*resolver.Response, error) {
		return &resolver.Response{RCode: dnsmessage.RCodeSuccess, Answers: []dnsmessage.Resource{aRecord(q.Name.String(), "93.184.216.34")}}, nil
	}))

	reply := ask(t, addr, query("www.example.com.", dnsmessage.TypeA, 0))

	if reply.ID != 0x1234 || !reply.Response {
		t.Errorf("bad header: %+v", reply.Header)
	}
	if !reply.RecursionDesired || !reply.RecursionAvailable {
		t.Error("RD must be echoed and RA must be set, otherwise dig complains")
	}
	if reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
		t.Errorf("unexpected reply: %+v", reply)
	}
	if len(reply.Questions) != 1 || reply.Questions[0].Name.String() != "www.example.com." {
		t.Errorf("question must be echoed: %+v", reply.Questions)
	}
}

func TestResolverFailureBecomesSERVFAIL(t *testing.T) {
	addr := startServer(t, fakeResolver(func(context.Context, dnsmessage.Question) (*resolver.Response, error) {
		return nil, errors.New("boom")
	}))
	reply := ask(t, addr, query("www.example.com.", dnsmessage.TypeA, 0))
	if reply.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("expected SERVFAIL, got %v", reply.RCode)
	}
}

func TestNXDOMAINIsPassedOn(t *testing.T) {
	addr := startServer(t, fakeResolver(func(context.Context, dnsmessage.Question) (*resolver.Response, error) {
		return &resolver.Response{RCode: dnsmessage.RCodeNameError}, nil
	}))
	reply := ask(t, addr, query("nope.example.com.", dnsmessage.TypeA, 0))
	if reply.RCode != dnsmessage.RCodeNameError {
		t.Errorf("expected NXDOMAIN, got %v", reply.RCode)
	}
}

func TestMalformedQueryGetsFORMERR(t *testing.T) {
	addr := startServer(t, fakeResolver(func(context.Context, dnsmessage.Question) (*resolver.Response, error) {
		t.Error("resolver must not be called for a malformed packet")
		return nil, errors.New("unreachable")
	}))
	// A header that promises one question, followed by nothing.
	packet := []byte{0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	reply := send(t, addr, packet, 3*time.Second)
	if reply == nil {
		t.Fatal("expected a FORMERR reply")
	}
	if reply.ID != 0xABCD || reply.RCode != dnsmessage.RCodeFormatError {
		t.Errorf("unexpected reply: %+v", reply.Header)
	}
}

func TestNeverAnswersAResponse(t *testing.T) {
	addr := startServer(t, fakeResolver(func(context.Context, dnsmessage.Question) (*resolver.Response, error) {
		t.Error("resolver must not be called for a response packet")
		return nil, errors.New("unreachable")
	}))
	m := query("www.example.com.", dnsmessage.TypeA, 0)
	m.Response = true
	packet, _ := m.Pack()
	if reply := send(t, addr, packet, 300*time.Millisecond); reply != nil {
		t.Errorf("server answered a response: %+v", reply)
	}
}

func TestRefusesUnsupportedQueries(t *testing.T) {
	addr := startServer(t, fakeResolver(func(context.Context, dnsmessage.Question) (*resolver.Response, error) {
		t.Error("resolver must not be called")
		return nil, errors.New("unreachable")
	}))

	if reply := ask(t, addr, query("example.com.", dnsmessage.TypeAXFR, 0)); reply.RCode != dnsmessage.RCodeRefused {
		t.Errorf("AXFR: expected REFUSED, got %v", reply.RCode)
	}

	chaos := query("version.bind.", dnsmessage.TypeTXT, 0)
	chaos.Questions[0].Class = dnsmessage.ClassCHAOS
	if reply := ask(t, addr, chaos); reply.RCode != dnsmessage.RCodeRefused {
		t.Errorf("CHAOS class: expected REFUSED, got %v", reply.RCode)
	}

	notify := query("example.com.", dnsmessage.TypeSOA, 0)
	notify.OpCode = 4 // NOTIFY
	if reply := ask(t, addr, notify); reply.RCode != dnsmessage.RCodeNotImplemented {
		t.Errorf("NOTIFY: expected NOTIMP, got %v", reply.RCode)
	}
}

func manyAnswers(owner string, n int) []dnsmessage.Resource {
	var rrs []dnsmessage.Resource
	for i := range n {
		rrs = append(rrs, aRecord(owner, netip.AddrFrom4([4]byte{10, 0, byte(i / 250), byte(i%250 + 1)}).String()))
	}
	return rrs
}

func TestBigReplyIsTruncatedForPlainClientsButFitsWithEDNS(t *testing.T) {
	addr := startServer(t, fakeResolver(func(_ context.Context, q dnsmessage.Question) (*resolver.Response, error) {
		return &resolver.Response{RCode: dnsmessage.RCodeSuccess, Answers: manyAnswers(q.Name.String(), 60)}, nil // ~1 KB
	}))

	plain := ask(t, addr, query("big.example.com.", dnsmessage.TypeA, 0))
	if !plain.Truncated || len(plain.Answers) != 0 {
		t.Errorf("without EDNS the 512-byte limit applies: truncated=%v answers=%d", plain.Truncated, len(plain.Answers))
	}

	edns := ask(t, addr, query("big.example.com.", dnsmessage.TypeA, 1232))
	if edns.Truncated || len(edns.Answers) != 60 {
		t.Errorf("with EDNS everything should fit: truncated=%v answers=%d", edns.Truncated, len(edns.Answers))
	}
	hasOPT := false
	for _, rr := range edns.Additionals {
		hasOPT = hasOPT || rr.Header.Type == dnsmessage.TypeOPT
	}
	if !hasOPT {
		t.Error("a reply to an EDNS query should carry an OPT record")
	}
}

// TestEndToEnd wires the real resolver to the server and a tiny fake root
// server, so a client query travels through the whole program.
func TestEndToEnd(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := upstream.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.ID, Response: true, Authoritative: true},
				Questions: req.Questions,
				Answers:   []dnsmessage.Resource{aRecord(req.Questions[0].Name.String(), "192.0.2.7")},
			}
			out, _ := resp.Pack()
			upstream.WriteTo(out, from)
		}
	}()

	res := resolver.New(resolver.Config{
		Roots: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Port:  portOf(upstream.LocalAddr()),
	})
	addr := startServer(t, res)

	reply := ask(t, addr, query("www.example.com.", dnsmessage.TypeA, 1232))
	if reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
		t.Fatalf("unexpected reply: %+v", reply)
	}
	if got := reply.Answers[0].Body.(*dnsmessage.AResource).A; got != [4]byte{192, 0, 2, 7} {
		t.Errorf("wrong address %v", got)
	}
}

func portOf(a net.Addr) string {
	_, port, _ := net.SplitHostPort(a.String())
	return port
}
