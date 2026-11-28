// Package server is the front door of the resolver: it listens for DNS queries
// on a UDP port, hands each question to a Resolver and sends back the reply.
package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Manish-Bishwakarma/dns-resolver/internal/resolver"
)

// typeIXFR is the incremental zone transfer query type; dnsmessage has no constant for it.
const typeIXFR = dnsmessage.Type(251)

const (
	minUDPSize = 512  // reply size limit for clients that do not use EDNS
	maxUDPSize = 1232 // largest reply we send; fits in one packet without IP fragmentation
)

// Resolver is what the server needs from a resolver. *resolver.Resolver
// satisfies it; tests use a fake.
type Resolver interface {
	Resolve(ctx context.Context, q dnsmessage.Question) (*resolver.Response, error)
}

// Config holds the settings of a Server.
type Config struct {
	// Addr is the UDP address to listen on. Default: "127.0.0.1:1053".
	Addr string
	// QueryTimeout is the time limit for resolving one question. Default: 10s.
	QueryTimeout time.Duration
	// MaxInFlight is the number of questions handled at the same time; further
	// packets are dropped (UDP clients retry). Default: 100.
	MaxInFlight int
	// Logger receives one line per query. Default: discard.
	Logger *slog.Logger
}

// Server answers DNS queries over UDP.
type Server struct {
	conn  net.PacketConn
	res   Resolver
	cfg   Config
	log   *slog.Logger
	slots chan struct{} // one token per query being handled
}

// New opens the UDP socket. Call Serve to start answering.
func New(res Resolver, cfg Config) (*Server, error) {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:1053"
	}
	if cfg.QueryTimeout == 0 {
		cfg.QueryTimeout = 10 * time.Second
	}
	if cfg.MaxInFlight == 0 {
		cfg.MaxInFlight = 100
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	conn, err := net.ListenPacket("udp", cfg.Addr)
	if err != nil {
		return nil, err
	}
	return &Server{
		conn:  conn,
		res:   res,
		cfg:   cfg,
		log:   logger,
		slots: make(chan struct{}, cfg.MaxInFlight),
	}, nil
}

// Addr returns the address the server is listening on.
func (s *Server) Addr() net.Addr { return s.conn.LocalAddr() }

// Serve answers queries until ctx is cancelled, then waits for the queries
// already in progress to finish and closes the socket.
func (s *Server) Serve(ctx context.Context) error {
	defer s.conn.Close()

	// ReadFrom blocks, so wake it up when it is time to stop.
	stop := context.AfterFunc(ctx, func() { _ = s.conn.SetReadDeadline(time.Now()) })
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()

	// Queries that are already running get to finish even after shutdown starts.
	work := context.WithoutCancel(ctx)

	buf := make([]byte, maxUDPSize)
	for {
		n, client, err := s.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			s.log.Warn("read failed", "err", err)
			continue
		}

		select {
		case s.slots <- struct{}{}:
		default:
			s.log.Debug("too many queries in flight, packet dropped", "client", client)
			continue
		}

		packet := bytes.Clone(buf[:n]) // buf is reused by the next ReadFrom
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-s.slots }()
			s.handle(work, client, packet)
		}()
	}
}

// handle processes one packet. A bug or a nasty packet must never take the
// whole server down, hence the recover.
func (s *Server) handle(ctx context.Context, client net.Addr, packet []byte) {
	defer func() {
		if p := recover(); p != nil {
			s.log.Error("panic while handling a query", "client", client, "panic", p)
		}
	}()

	reply := s.reply(ctx, client, packet)
	if reply == nil {
		return
	}
	if _, err := s.conn.WriteTo(reply, client); err != nil {
		s.log.Warn("sending reply failed", "client", client, "err", err)
	}
}

// reply builds the wire-format reply to packet, or returns nil if the packet
// should be ignored.
func (s *Server) reply(ctx context.Context, client net.Addr, packet []byte) []byte {
	var req dnsmessage.Message
	if err := req.Unpack(packet); err != nil {
		// Garbage. If at least the header is readable, tell the client.
		var p dnsmessage.Parser
		h, herr := p.Start(packet)
		if herr != nil || h.Response {
			return nil
		}
		resp := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RCode: dnsmessage.RCodeFormatError}}
		out, _ := resp.Pack()
		return out
	}
	// Never answer a response: that is how reflection loops between two servers start.
	if req.Response {
		return nil
	}

	limit, edns := clientUDPSize(req.Additionals)
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 req.ID,
			Response:           true,
			OpCode:             req.OpCode,
			RecursionDesired:   req.RecursionDesired,
			RecursionAvailable: true,
		},
		Questions: req.Questions,
	}

	switch {
	case req.OpCode != 0:
		resp.RCode = dnsmessage.RCodeNotImplemented
	case len(req.Questions) != 1:
		resp.RCode = dnsmessage.RCodeFormatError
	case !supported(req.Questions[0]):
		resp.RCode = dnsmessage.RCodeRefused
	default:
		s.resolve(ctx, client, &resp, req.Questions[0])
	}
	return pack(resp, limit, edns)
}

// resolve asks the resolver and copies its result into resp.
func (s *Server) resolve(ctx context.Context, client net.Addr, resp *dnsmessage.Message, q dnsmessage.Question) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.QueryTimeout)
	defer cancel()

	start := time.Now()
	res, err := s.res.Resolve(ctx, q)
	took := time.Since(start).Round(time.Millisecond)
	name, qtype := q.Name.String(), strings.TrimPrefix(q.Type.String(), "Type")

	if err != nil {
		resp.RCode = dnsmessage.RCodeServerFailure
		s.log.Warn("query failed", "client", client, "name", name, "type", qtype, "took", took, "err", err)
		return
	}
	resp.RCode = res.RCode
	resp.Answers = res.Answers
	s.log.Info("query", "client", client, "name", name, "type", qtype, "rcode", res.RCode, "answers", len(res.Answers), "took", took)
}

// supported reports whether we are willing to resolve q.
func supported(q dnsmessage.Question) bool {
	if q.Class != dnsmessage.ClassINET {
		return false
	}
	switch q.Type {
	case dnsmessage.TypeAXFR, typeIXFR, dnsmessage.TypeOPT:
		return false // zone transfers and pseudo-types make no sense for a resolver
	}
	return true
}

// clientUDPSize returns how big a UDP reply the client accepts. Clients that
// support EDNS announce their buffer size in an OPT record; all others get 512 bytes.
func clientUDPSize(additionals []dnsmessage.Resource) (limit int, edns bool) {
	for _, rr := range additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			return min(max(int(rr.Header.Class), minUDPSize), maxUDPSize), true
		}
	}
	return minUDPSize, false
}

// pack encodes resp. If it does not fit in limit bytes, the answers are dropped
// and the "truncated" flag is set, which tells the client the reply is incomplete.
func pack(resp dnsmessage.Message, limit int, edns bool) []byte {
	if edns {
		var h dnsmessage.ResourceHeader
		if h.SetEDNS0(maxUDPSize, dnsmessage.RCodeSuccess, false) == nil {
			resp.Additionals = append(resp.Additionals, dnsmessage.Resource{Header: h, Body: &dnsmessage.OPTResource{}})
		}
	}

	out, err := resp.Pack()
	switch {
	case err == nil && len(out) <= limit:
		return out
	case err == nil:
		resp.Truncated = true
	default:
		resp.RCode = dnsmessage.RCodeServerFailure
	}
	resp.Answers = nil

	out, err = resp.Pack()
	if err != nil {
		return nil
	}
	return out
}
