package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Manish-Bishwakarma/dns-resolver/internal/resolver"
	"github.com/Manish-Bishwakarma/dns-resolver/internal/server"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:1053", "UDP address to listen on (ports below 1024 need root)")
	upstream := flag.String("upstream", "", "comma-separated recursive resolvers to forward to (e.g. 8.8.8.8,1.1.1.1) instead of starting at the root servers")
	timeout := flag.Duration("timeout", 10*time.Second, "time limit for resolving one question")
	verbose := flag.Bool("v", false, "log every upstream query")
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	forwarders, err := parseAddrs(*upstream)
	if err != nil {
		return fmt.Errorf("-upstream: %w", err)
	}

	res := resolver.New(resolver.Config{Forwarders: forwarders, Logger: logger})
	srv, err := server.New(res, server.Config{Addr: *addr, QueryTimeout: *timeout, Logger: logger})
	if err != nil {
		return err
	}

	// Ctrl+C (or `kill`) stops the server cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mode := "iterative (starting at the root servers)"
	if len(forwarders) > 0 {
		mode = "forwarding to " + *upstream
	}
	logger.Info("dns-resolver started", "listen", srv.Addr().String(), "mode", mode)

	if err := srv.Serve(ctx); err != nil {
		return err
	}
	logger.Info("dns-resolver stopped")
	return nil
}

// parseAddrs turns "8.8.8.8, 1.1.1.1" into a list of IP addresses.
func parseAddrs(list string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}
