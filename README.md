# dns-resolver
 
A small recursive DNS resolver in Go. It listens on a local UDP port and answers queries by walking the DNS tree itself: *root server → TLD server (`.com`) → the domain's own name server*.
 
I built it while learning DNS on Linux, after setting up Apache for a domain I own. Reading about delegation only made sense once I could watch it happen in code.

📝 [Project Documentation](https://github.com/Manish-Royan/devops-learning-lab/tree/main/projects/go-infra-projects/go-dns-resolver) 

## Demo

<img width="1920" height="1080" alt="Screenshot From 2026-11-28 13-46-24" src="https://github.com/user-attachments/assets/683d1b57-ec04-4b7c-8035-3945e4a56e1d" />

```
$ dig @127.0.0.1 -p 1053 www.amazon.com
 
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 35823
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 1
;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
 
;; ANSWER SECTION:
www.amazon.com.                   1800 IN CNAME tp.47cf2c8c9-frontier.amazon.com.
tp.47cf2c8c9-frontier.amazon.com. 60   IN CNAME cf.47cf2c8c9-frontier.amazon.com.
cf.47cf2c8c9-frontier.amazon.com. 60   IN A     13.227.243.170
 
;; Query time: 3538 msec
```
 
This was a cold lookup with no cache, so the resolver started from the roots.
 
## How it works
 
```mermaid
flowchart LR
    client["dig or any DNS client"] -->|"UDP query"| server["internal/server<br/>validate and build reply"]
    server --> resolver["internal/resolver<br/>iterative walk"]
    resolver -->|"UDP, TCP if truncated"| upstream["root, TLD and zone servers"]
    resolver -.->|"-upstream flag"| forwarder["public resolver<br/>1.1.1.1 or 8.8.8.8"]
    server -->|"UDP reply"| client
```
 
The server reads one question per packet and passes it to the resolver. The resolver asks one server at a time. Each reply is an answer, a referral to more specific servers, or an error. It keeps following referrals until it has an answer or gives up.
 
### How a lookup works
 
1. Ask a root server for `www.example.com A`. It answers with a *referral*: "ask the `.com` servers", usually with their IP addresses (glue).
2. Ask a `.com` server. It refers us to the name servers of `example.com`.
3. Ask those. They answer authoritatively.
Two cases make this harder than it looks, and both are handled:
 
- **No glue.** A referral can name the servers without giving their IPs (for example, `amazon.com` is served by `pdns1.ultradns.net`). The resolver then looks up that name server's address from the roots and continues with it.
- **CNAME.** If the answer is only "`www.shop.com` is an alias of `edge.cdn.net`", the resolver resolves the target as well and returns both records.
## Safety measures
 
- It listens on `127.0.0.1` by default. Binding to `0.0.0.0` would make it an open resolver that strangers can use for DNS amplification attacks.
- Upstream replies must match our transaction ID (random, from `crypto/rand`) and our question. Anything else is ignored.
- Referrals are followed only if they cover the name asked and lead deeper into the tree. Glue is used only for the referral's own name servers, and only if the server that sent it is allowed to speak for that name.
- In iterative mode, only the CNAME chain and the requested record type are returned. Records for other names are dropped. Forwarding mode passes the upstream's answer through unchanged.
- Limits: 40 upstream queries per question, 5 levels of nested lookups, 2 s per server attempt, 10 s per question, 100 questions in flight.
- A server that fails or times out is skipped, and the next one is tried.
- A panic while handling one packet is recovered and logged. The server keeps running.
- Ctrl+C (or SIGTERM) finishes the queries in progress, then exits.
## Getting started
 
You need Go 1.22 or newer, and `dig` (on Fedora: `sudo dnf install bind-utils`).
 
```bash
go run ./cmd/dns-resolver
```
 
It listens on `127.0.0.1:1053`. Port 1053 is above 1024, so it doesn't need `sudo`. On Fedora, `systemd-resolved` already listens on port 53 at `127.0.0.53` and `127.0.0.54`, which is another reason to use 1053.
 
In a second terminal:
 
```bash
dig @127.0.0.1 -p 1053 www.amazon.com
dig @127.0.0.1 -p 1053 google.com MX
dig @127.0.0.1 -p 1053 www.amazon.com +short
dig @127.0.0.1 -p 1053 this-name-does-not-exist.example.com   # status: NXDOMAIN
```
 
To see every step of the walk, which server was asked and which referral came back:
 
```bash
go run ./cmd/dns-resolver -v
```
 
To check whether your network can reach a root server at all:
 
```bash
dig @198.41.0.4 com. NS +norecurse +time=3 +tries=1
```
 
If that times out, use forwarding mode. The server still runs, but a public resolver does the walking:
 
```bash
go run ./cmd/dns-resolver -upstream 1.1.1.1,8.8.8.8
```
 
### Flags
 
| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:1053` | UDP address to listen on |
| `-upstream` | empty | Comma-separated resolvers to forward to, instead of starting at the roots |
| `-timeout` | `10s` | Time limit for resolving one question |
| `-v` | off | Log every query sent upstream |
 
Binding to `0.0.0.0` lets other machines use your resolver. Only do that on a network you control.
 
## Tests
 
```bash
go test ./...
go test -race ./...
```
 
The tests never touch the Internet. Each one starts a fake root, TLD, and zone server on localhost and checks how the resolver handles it. They cover referrals, missing glue, CNAME chains and loops, NXDOMAIN, forged replies, TCP fallback, failover to a second server, and the server's error replies (FORMERR, REFUSED, NOTIMP, SERVFAIL).
 
## Project structure
 
```
dns-resolver/
├── cmd/
│   └── dns-resolver/
│       └── main.go            flags, logging, shutdown on Ctrl+C
├── internal/
│   ├── resolver/
│   │   ├── resolver.go        the walk: referrals, CNAMEs, limits
│   │   ├── exchange.go        one query to one server (UDP, TCP fallback)
│   │   ├── roots.go           root server addresses
│   │   └── resolver_test.go
│   └── server/
│       ├── server.go          UDP listener, reply building
│       └── server_test.go
├── go.mod
└── go.sum
```
 
`internal/` keeps these packages private to the module, so nothing outside the project can import them by accident.
 
## Limitations
 
Some of these are deliberate scope choices for a learning project. Others are features I haven't built yet, and I've listed them as gaps rather than design decisions.
 
- **No cache.** Every question starts at the roots again, and TTL values are read by nothing. A cache that respects TTLs is the biggest next step.
- **No TCP listener.** Large answers set the truncated flag, and a client that retries over TCP gets no answer. Retries from this resolver to upstream servers over TCP do work.
- **IPv4 only.** Root hints and glue are IPv4 addresses.
 
> **This is for learning, not a replacement for `systemd-resolved`**.
 
## What I learned
 
- A referral is just data: NS records, plus glue when the name servers sit inside the zone they serve. Once I saw it that way, the loop in `resolver.go` became easy to follow.
- Glue exists to break a circular dependency. The name server for `example.com` lives inside `example.com`, so without glue you would need the answer to find the answer.
- A DNS reply is data from a server that may be wrong or hostile. The resolver has to check the transaction ID, the question, and whether a referral really covers the name before following it.
## Resources
 
### Videos I learned DNS from:
- **Priyanka Vergadia** (aka - **The Cloud Gilr**): DNS Server Breakdown: Resolver, Root, Domain & Authoritative <https://youtu.be/g6R9gRWIIK8?si=hCyxxsvuVPuu_Qea>
- **ByteByteGo**: Everything You Need to Know About DNS <https://youtu.be/27r4Bzuj5NQ?si=c4lfLHfYfi8cK5OW>
- DNS Records Explained <https://www.youtube.com/watch?v=HnUDtycXSNE>
- **Chis Greer**: DNS Lookup: <https://youtu.be/fRRR0sU0BnY?si=vBPpP09Hr1lnTya7>
- **Chis Greer**: How DNS Works Under the Hood (Packet by Packet) <https://youtu.be/3FPaTvCJojQ?si=h-p_KSRk58RJ67Sp>
- **Arpit Bhayani**: How DNS really works and how it scales infinitely? <https://youtu.be/g_gKI2HCElk?si=z_HyxFWz1CNO68S7>


### Specifications: 
- [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034): DNS concepts
- [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035): DNS implementation and message format
- [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891): EDNS(0)
- [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766): DNS over TCP
Deep-dive notes for this project are in my [devops-learning-lab](https://github.com/Manish-Royan/devops-learning-lab/tree/main/projects) repository.
 
---
