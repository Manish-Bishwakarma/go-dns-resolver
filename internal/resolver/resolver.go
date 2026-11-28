// Package resolver is an iterative DNS resolver.
//
// To answer "www.example.com A" it asks a root server, which refers it to the
// .com servers, which refer it to example.com's own servers, which finally give
// the answer. Along the way it deals with the usual complications:
//
//   - referrals that come without IP addresses ("glue") for the name servers,
//   - CNAME chains that jump to another zone,
//   - servers that time out or answer with an error (it tries the next one),
//   - truncated UDP replies (it retries over TCP).
//
// There is no cache: every client question walks the tree from the top.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Limits that stop a broken (or malicious) zone from making us work forever.
const (
	maxDepth          = 5  // nested lookups: CNAME targets and glue-less name servers
	maxQueries        = 40 // upstream queries allowed for one client question
	maxCNAMEChain     = 8  // CNAME hops followed inside a single reply
	maxNameServerTry  = 3  // name servers we try to look up when a referral has no glue
	maxServersPerStep = 4  // servers we ask, in turn, at each step of the walk
)

// Config holds the settings of a Resolver. Every field is optional.
type Config struct {
	// Roots are the servers a lookup starts from. Default: the real root servers.
	Roots []netip.Addr

	// Forwarders switches the resolver to forwarding mode: instead of walking
	// the tree itself, it sends every question to these recursive resolvers
	// (for example 8.8.8.8). Useful when a network blocks traffic to the root
	// servers.
	Forwarders []netip.Addr

	// Port is the port used to reach upstream servers. Default: "53".
	Port string

	// AttemptTimeout limits one query to one server. Default: 2s.
	AttemptTimeout time.Duration

	// Logger receives debug messages about every upstream query. Default: discard.
	Logger *slog.Logger
}

// Response is the result of a lookup.
type Response struct {
	RCode   dnsmessage.RCode // RCodeSuccess or RCodeNameError (the name does not exist)
	Answers []dnsmessage.Resource
}

// Resolver resolves DNS questions. It is safe for concurrent use.
type Resolver struct {
	cfg Config
}

// New creates a Resolver and fills in defaults for anything left empty in cfg.
func New(cfg Config) *Resolver {
	if len(cfg.Roots) == 0 {
		cfg.Roots = DefaultRoots()
	}
	if cfg.Port == "" {
		cfg.Port = "53"
	}
	if cfg.AttemptTimeout == 0 {
		cfg.AttemptTimeout = 2 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Resolver{cfg: cfg}
}

// Resolve answers q. A name that does not exist is not an error: it is returned
// as a Response with RCodeNameError. An error means the lookup itself failed
// (timeouts, broken servers, limits exceeded) and the client should be told
// SERVFAIL.
func (r *Resolver) Resolve(ctx context.Context, q dnsmessage.Question) (*Response, error) {
	b := &budget{left: maxQueries}

	if len(r.cfg.Forwarders) > 0 {
		msg, err := r.queryAny(ctx, r.cfg.Forwarders, q, true, b)
		if err != nil {
			return nil, err
		}
		return &Response{RCode: msg.RCode, Answers: msg.Answers}, nil
	}
	return r.resolve(ctx, q, 0, b)
}

// resolve is the heart of the resolver: the walk from the root servers down to
// the server that knows the answer.
func (r *Resolver) resolve(ctx context.Context, q dnsmessage.Question, depth int, b *budget) (*Response, error) {
	if depth > maxDepth {
		return nil, errors.New("too many nested lookups")
	}

	servers := shuffled(r.cfg.Roots)
	zone := "." // the zone the current servers are responsible for

	for {
		msg, err := r.queryAny(ctx, servers, q, false, b)
		if err != nil {
			return nil, fmt.Errorf("zone %s: %w", zone, err)
		}

		// The name does not exist.
		if msg.RCode == dnsmessage.RCodeNameError {
			return &Response{RCode: dnsmessage.RCodeNameError}, nil
		}

		// We got an answer (possibly only the first part of a CNAME chain).
		set, err := extractAnswer(q, msg.Answers)
		if err != nil {
			return nil, err
		}
		if len(set.records) > 0 {
			if set.pending == nil {
				return &Response{RCode: dnsmessage.RCodeSuccess, Answers: set.records}, nil
			}
			// The chain ends in a CNAME whose target lives elsewhere: restart
			// from the roots for the target and glue both parts together.
			next := dnsmessage.Question{Name: *set.pending, Type: q.Type, Class: q.Class}
			rest, err := r.resolve(ctx, next, depth+1, b)
			if err != nil {
				return nil, fmt.Errorf("following CNAME to %s: %w", set.pending, err)
			}
			return &Response{RCode: rest.RCode, Answers: append(set.records, rest.Answers...)}, nil
		}

		// An authoritative server with nothing to give: the name exists, but
		// has no records of this type ("NODATA").
		if msg.Authoritative {
			return &Response{RCode: dnsmessage.RCodeSuccess}, nil
		}

		// Otherwise the server should have pointed us further down the tree.
		ref, err := parseReferral(msg, q.Name, zone)
		if err != nil {
			return nil, err
		}
		if ref == nil {
			return &Response{RCode: dnsmessage.RCodeSuccess}, nil
		}
		r.cfg.Logger.Debug("referral", "from", zone, "to", ref.zone, "name_servers", ref.nameServers, "glue", len(ref.glue))

		servers = ref.glue
		if len(servers) == 0 {
			// No IP addresses were provided: look the name servers up
			// ourselves, starting again from the roots.
			servers, err = r.lookupNameServers(ctx, ref.nameServers, depth, b)
			if err != nil {
				return nil, err
			}
		}
		zone = ref.zone
	}
}

// lookupNameServers finds the IP address of (at least) one of the given name
// servers. One is enough: we do not need all of them.
func (r *Resolver) lookupNameServers(ctx context.Context, names []string, depth int, b *budget) ([]netip.Addr, error) {
	names = shuffled(names)
	if len(names) > maxNameServerTry {
		names = names[:maxNameServerTry]
	}

	var lastErr error
	for _, host := range names {
		name, err := dnsmessage.NewName(host)
		if err != nil {
			lastErr = err
			continue
		}
		q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
		resp, err := r.resolve(ctx, q, depth+1, b)
		if err != nil {
			lastErr = err
			continue
		}

		var addrs []netip.Addr
		for _, rr := range resp.Answers {
			if a, ok := rr.Body.(*dnsmessage.AResource); ok {
				addrs = append(addrs, netip.AddrFrom4(a.A))
			}
		}
		if len(addrs) > 0 {
			r.cfg.Logger.Debug("resolved name server", "name", host, "addrs", addrs)
			return addrs, nil
		}
		lastErr = fmt.Errorf("%s has no A record", host)
	}
	if lastErr == nil {
		lastErr = errors.New("referral lists no name servers")
	}
	return nil, fmt.Errorf("cannot find an address for any name server: %w", lastErr)
}

// queryAny asks the servers one after another and returns the first usable
// reply. "Usable" means NOERROR or NXDOMAIN; SERVFAIL, REFUSED and friends mean
// that server cannot help us, so we move on to the next one.
func (r *Resolver) queryAny(ctx context.Context, servers []netip.Addr, q dnsmessage.Question, recurse bool, b *budget) (*dnsmessage.Message, error) {
	if len(servers) > maxServersPerStep {
		servers = servers[:maxServersPerStep]
	}

	var lastErr error
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := b.spend(); err != nil {
			return nil, err
		}

		r.cfg.Logger.Debug("asking", "server", server, "name", q.Name.String(), "type", q.Type.String())
		msg, err := r.exchange(ctx, server, q, recurse)
		if err != nil {
			r.cfg.Logger.Debug("no usable reply", "server", server, "err", err)
			lastErr = err
			continue
		}
		if msg.RCode != dnsmessage.RCodeSuccess && msg.RCode != dnsmessage.RCodeNameError {
			lastErr = fmt.Errorf("%s answered %s", server, msg.RCode)
			continue
		}
		return msg, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no servers to ask")
	}
	return nil, lastErr
}

// budget counts upstream queries so one question cannot trigger unbounded work.
type budget struct{ left int }

func (b *budget) spend() error {
	if b.left <= 0 {
		return errors.New("too many upstream queries for one question")
	}
	b.left--
	return nil
}

// answerSet is the part of a reply's answer section that really belongs to the question.
type answerSet struct {
	records []dnsmessage.Resource
	pending *dnsmessage.Name // set if the CNAME chain continues beyond this reply
}

// extractAnswer keeps the CNAME chain that starts at q.Name plus the records of
// the requested type that the chain ends in. Everything else in the answer
// section is ignored, so a server cannot sneak unrelated records into our reply.
func extractAnswer(q dnsmessage.Question, answers []dnsmessage.Resource) (answerSet, error) {
	var set answerSet
	current := q.Name
	seen := map[string]bool{}

	for range maxCNAMEChain + 1 {
		key := strings.ToLower(current.String())
		if seen[key] {
			return answerSet{}, fmt.Errorf("CNAME loop at %s", current)
		}
		seen[key] = true

		found := false
		var cname *dnsmessage.Resource
		for i, rr := range answers {
			if !sameName(rr.Header.Name, current) || rr.Header.Class != q.Class {
				continue
			}
			switch {
			case rr.Header.Type == q.Type || q.Type == dnsmessage.TypeALL:
				set.records = append(set.records, rr)
				found = true
			case rr.Header.Type == dnsmessage.TypeCNAME && cname == nil:
				cname = &answers[i]
			}
		}
		if found {
			return set, nil
		}
		if cname == nil {
			if len(set.records) > 0 {
				// We followed at least one CNAME, but this reply says nothing
				// about its target: the caller has to look it up.
				set.pending = &current
			}
			return set, nil
		}

		body, ok := cname.Body.(*dnsmessage.CNAMEResource)
		if !ok {
			return answerSet{}, errors.New("malformed CNAME record")
		}
		set.records = append(set.records, *cname)
		current = body.CNAME
	}

	// The chain is longer than one reply may contain: continue from here.
	set.pending = &current
	return set, nil
}

// referral says "I don't know, but these servers are responsible for a zone
// that contains your name".
type referral struct {
	zone        string       // the delegated zone, lower case, e.g. "example.com."
	nameServers []string     // host names of its name servers
	glue        []netip.Addr // IP addresses that came with the referral
}

// parseReferral extracts a referral from msg. currentZone is the zone of the
// server that sent it. It returns (nil, nil) if msg contains no referral.
//
// Because we trust nothing a server tells us, a referral is only accepted if
//   - it covers the name we asked about,
//   - it moves us deeper into the tree (otherwise we could loop forever),
//   - its glue is for one of its own name servers, and for a name that the
//     sending server is entitled to speak about (inside currentZone).
func parseReferral(msg *dnsmessage.Message, qname dnsmessage.Name, currentZone string) (*referral, error) {
	name := strings.ToLower(qname.String())

	var ref *referral
	sawNS := false
	for _, rr := range msg.Authorities {
		ns, ok := rr.Body.(*dnsmessage.NSResource)
		if !ok {
			continue
		}
		sawNS = true
		zone := strings.ToLower(rr.Header.Name.String())
		if !isSubdomain(name, zone) {
			continue
		}
		if ref == nil {
			ref = &referral{zone: zone}
		}
		if zone == ref.zone {
			ref.nameServers = append(ref.nameServers, strings.ToLower(ns.NS.String()))
		}
	}
	if ref == nil {
		if sawNS {
			return nil, errors.New("referral does not cover the name we asked about")
		}
		return nil, nil
	}
	if labelCount(ref.zone) <= labelCount(currentZone) {
		return nil, fmt.Errorf("referral to %s does not lead anywhere new (we are at %s)", ref.zone, currentZone)
	}

	for _, rr := range msg.Additionals {
		a, ok := rr.Body.(*dnsmessage.AResource)
		if !ok {
			continue
		}
		host := strings.ToLower(rr.Header.Name.String())
		if slices.Contains(ref.nameServers, host) && isSubdomain(host, currentZone) {
			ref.glue = append(ref.glue, netip.AddrFrom4(a.A))
		}
	}
	return ref, nil
}

// --- small helpers -----------------------------------------------------------

func sameName(a, b dnsmessage.Name) bool { return strings.EqualFold(a.String(), b.String()) }

// isSubdomain reports whether name is zone itself or lives below it.
// Both must be lower case and end in a dot; "." contains everything.
func isSubdomain(name, zone string) bool {
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
}

// labelCount returns the depth of a zone: "." is 0, "com." is 1, "example.com." is 2.
func labelCount(zone string) int {
	if zone == "." {
		return 0
	}
	return strings.Count(zone, ".")
}

// shuffled returns a randomly ordered copy, so load is spread over servers and
// one dead server is not always the first one we try.
func shuffled[T any](in []T) []T {
	out := slices.Clone(in)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}
