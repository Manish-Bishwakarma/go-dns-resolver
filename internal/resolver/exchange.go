package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const maxUDPReply = 4096 // read buffer; replies are normally far smaller

// exchange sends one question to one server and returns its validated reply.
// It uses UDP first and switches to TCP if the server says the reply was too
// big for UDP (the "truncated" flag).
func (r *Resolver) exchange(ctx context.Context, server netip.Addr, q dnsmessage.Question, recurse bool) (*dnsmessage.Message, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	req := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: recurse},
		Questions: []dnsmessage.Question{q},
	}
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}

	addr := net.JoinHostPort(server.String(), r.cfg.Port)
	ctx, cancel := context.WithTimeout(ctx, r.cfg.AttemptTimeout)
	defer cancel()

	msg, err := exchangeUDP(ctx, addr, wire, id, q)
	if err == nil && msg.Truncated {
		msg, err = exchangeTCP(ctx, addr, wire, id, q)
	}
	return msg, err
}

func exchangeUDP(ctx context.Context, addr string, wire []byte, id uint16, q dnsmessage.Question) (*dnsmessage.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := watch(ctx, conn)
	defer stop()

	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}

	buf := make([]byte, maxUDPReply)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// Anything that does not match our question (wrong ID, garbage, a
		// forged packet) is ignored; we keep waiting for the real reply
		// until the deadline.
		if msg, err := parseReply(buf[:n], id, q); err == nil {
			return msg, nil
		}
	}
}

func exchangeTCP(ctx context.Context, addr string, wire []byte, id uint16, q dnsmessage.Question) (*dnsmessage.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := watch(ctx, conn)
	defer stop()

	// DNS over TCP prefixes every message with its length in two bytes.
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	frame = append(frame, wire...)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return parseReply(buf, id, q)
}

// watch makes blocked reads and writes on conn return when ctx ends: it applies
// ctx's deadline and closes conn if ctx is cancelled early.
func watch(ctx context.Context, conn net.Conn) (stop func() bool) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return context.AfterFunc(ctx, func() { _ = conn.Close() })
}

// parseReply decodes buf and checks that it is the reply to our request:
// same transaction ID, the "response" flag set, and our question echoed back.
func parseReply(buf []byte, id uint16, q dnsmessage.Question) (*dnsmessage.Message, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(buf); err != nil {
		return nil, err
	}
	if !msg.Response || msg.ID != id {
		return nil, errors.New("reply does not match the request")
	}
	if len(msg.Questions) != 1 || !sameQuestion(msg.Questions[0], q) {
		return nil, errors.New("reply is for a different question")
	}
	return &msg, nil
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}

// randomID returns an unpredictable 16-bit transaction ID. Together with the
// random source port the OS picks, it makes forged replies hard to guess.
func randomID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}
