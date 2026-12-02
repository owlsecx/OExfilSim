package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  CHANNEL SIMULATOR — offline model, no traffic is generated.
//  Estimates what an exfil of N bytes over a channel looks like on the
//  wire and which of THIS tool's detections would fire, and when.
// ====================================================================

type simParams struct {
	Channel  string        // dns | icmp | https | cloud | ssh
	Size     int64         // bytes to move
	Chunk    int           // raw bytes per request / packet
	Interval time.Duration // gap between requests
}

type simRule struct {
	Rule, Verdict, Why string
	Fires              bool
	After              time.Duration // time until the rule would trigger
}

type simResult struct {
	Requests int64
	Wire     int64
	Duration time.Duration
	Rules    []simRule
}

func simulate(p simParams) (simResult, error) {
	if p.Size <= 0 || p.Chunk <= 0 {
		return simResult{}, errors.New("size and chunk must be > 0")
	}
	r := simResult{Requests: (p.Size + int64(p.Chunk) - 1) / int64(p.Chunk)}
	r.Duration = time.Duration(r.Requests-1) * p.Interval
	at := func(n int64) time.Duration { // time when the n-th request is sent
		if n < 1 {
			n = 1
		}
		return time.Duration(n-1) * p.Interval
	}
	reqFor := func(bytes int64) int64 { return (bytes + int64(p.Chunk) - 1) / int64(p.Chunk) }
	switch p.Channel {
	case "dns":
		enc := int(math.Ceil(float64(p.Chunk) * 8 / 5)) // base32
		if enc > 250 {
			return r, errors.New("DNS names are limited to 253 chars — use a chunk ≤ 150 bytes")
		}
		r.Wire = r.Requests * int64(28+12+enc+enc/63+20+4)
		// EXF-DNS: ≥20 unique subdomains, mean ≥18 chars, entropy ≥3.5 (base32 ≈ 4.9)
		fires := enc >= 18 && r.Requests >= 20
		sr := simRule{Rule: "EXF-DNS", Fires: fires, After: at(20)}
		if fires {
			sev := "medium"
			when := at(20)
			if hi := minI64(reqFor(10<<10), 300); r.Requests >= hi {
				sev, when = "high", at(hi)
			}
			sr.Verdict, sr.After = sev, when
			sr.Why = fmt.Sprintf("%d-char base32 labels; unique-subdomain threshold reached after 20 queries", enc)
		} else {
			sr.Why = fmt.Sprintf("labels of %d chars / %d queries stay under the 18-char · 20-query profile", enc, r.Requests)
		}
		r.Rules = append(r.Rules, sr)
	case "icmp":
		r.Wire = r.Requests * int64(p.Chunk+28)
		fires := p.Size >= 4<<10 && p.Chunk > 16
		sr := simRule{Rule: "EXF-ICMP", Fires: fires}
		if fires {
			sr.Verdict, sr.After = "medium", at(reqFor(4<<10))
			if p.Size >= 1<<20 {
				sr.Verdict, sr.After = "high", at(reqFor(1<<20))
			}
			sr.Why = "distinct non-ping payloads; 4 KB total triggers"
		} else {
			sr.Why = "payload too small to differ from stock ping"
		}
		r.Rules = append(r.Rules, sr)
	case "https", "cloud", "ssh":
		per := int64(p.Chunk) + int64(p.Chunk)/50 + 700 // TLS/HTTP framing
		r.Wire = r.Requests * per
		vol := simRule{Rule: "EXF-VOLUME"}
		name := "EXF-VOLUME"
		if p.Channel == "cloud" {
			name = "EXF-CLOUD"
		} else if p.Channel == "ssh" {
			name = "EXF-ALTPROTO"
		}
		vol.Rule = name
		thr := volMed
		if p.Channel != "https" {
			thr = 1 << 20
		}
		if r.Wire >= thr {
			vol.Fires = true
			vol.Verdict = sevFor(r.Wire)
			if vol.Verdict == "low" {
				vol.Verdict = "medium"
			}
			vol.After = at(reqFor(thr))
			vol.Why = fmt.Sprintf("cumulative egress to one destination crosses %s", humanBytes(thr))
		} else {
			vol.Why = fmt.Sprintf("total %s stays under the %s per-destination threshold", humanBytes(r.Wire), humanBytes(thr))
		}
		r.Rules = append(r.Rules, vol)
		ch := simRule{Rule: "EXF-CHUNKED"}
		if r.Requests >= 8 && p.Interval > 0 && p.Chunk >= 4096 && r.Wire >= 256<<10 {
			ch.Fires, ch.Verdict, ch.After = true, "medium", at(maxI64(8, reqFor(256<<10)))
			ch.Why = "fixed-size requests at a fixed cadence (interval/size CV ≈ 0)"
		} else {
			ch.Why = "needs ≥ 8 requests of ≥ 4 KB at a regular interval and ≥ 256 KB total"
		}
		r.Rules = append(r.Rules, ch)
	default:
		return r, fmt.Errorf("unknown channel %q (dns|icmp|https|cloud|ssh)", p.Channel)
	}
	return r, nil
}

func minI64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func maxI64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// parseSize reads "500MB", "2GB", "64k", "1048576".
func parseSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"GB", 1 << 30}, {"G", 1 << 30}, {"MB", 1 << 20}, {"M", 1 << 20}, {"KB", 1 << 10}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			s, mult = strings.TrimSpace(strings.TrimSuffix(s, u.suf)), u.m
			break
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return int64(f * float64(mult)), nil
}

// ====================================================================
//  SYNTHETIC DEMO CAPTURE (in memory only — documentation addresses)
// ====================================================================

type pcapWriter struct {
	buf bytes.Buffer
	t   time.Time
}

func newPcapWriter(t time.Time) *pcapWriter {
	w := &pcapWriter{t: t}
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr, 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 262144)
	binary.LittleEndian.PutUint32(hdr[20:], 101) // raw IP
	w.buf.Write(hdr)
	return w
}

// ip4 writes one IPv4 packet; claimLen lets the IP header declare a longer
// packet than is stored (like a snaplen-truncated capture).
func (w *pcapWriter) ip4(dt time.Duration, src, dst string, proto byte, l4 []byte, claimL4 int) {
	w.t = w.t.Add(dt)
	if claimL4 < len(l4) {
		claimL4 = len(l4)
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(min(20+claimL4, 65535)))
	ip[8], ip[9] = 64, proto
	copy(ip[12:], net.ParseIP(src).To4())
	copy(ip[16:], net.ParseIP(dst).To4())
	pkt := append(ip, l4...)
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec, uint32(w.t.Unix()))
	binary.LittleEndian.PutUint32(rec[4:], uint32(w.t.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(pkt)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(20+claimL4))
	w.buf.Write(rec)
	w.buf.Write(pkt)
}

func tcpSeg(sp, dp int, flags byte, payload []byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, uint16(sp))
	binary.BigEndian.PutUint16(h[2:], uint16(dp))
	h[12], h[13] = 5<<4, flags
	return append(h, payload...)
}

func clientHello(sni string) []byte {
	ext := []byte{0, 0}
	sn := []byte{0, byte(len(sni) + 3), 0, 0, byte(len(sni))}
	sn = append(sn, sni...)
	binary.BigEndian.PutUint16(sn, uint16(len(sni)+3))
	ext = append(ext, byte(len(sn)>>8), byte(len(sn)))
	ext = append(ext, sn...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// tcpSession writes a handshake, an optional first client payload and
// `chunks` client data segments each declaring `chunkLen` bytes.
func (w *pcapWriter) tcpSession(dt time.Duration, c, s string, cp, sp int, first []byte, chunks, chunkLen int, respLen int) {
	w.ip4(dt, c, s, 6, tcpSeg(cp, sp, 0x02, nil), 0)
	w.ip4(time.Millisecond, s, c, 6, tcpSeg(sp, cp, 0x12, nil), 0)
	w.ip4(time.Millisecond, c, s, 6, tcpSeg(cp, sp, 0x10, nil), 0)
	if first != nil {
		w.ip4(time.Millisecond, c, s, 6, tcpSeg(cp, sp, 0x18, first), 0)
	}
	for i := 0; i < chunks; i++ {
		w.ip4(time.Millisecond, c, s, 6, tcpSeg(cp, sp, 0x18, nil), 20+chunkLen)
	}
	if respLen > 0 {
		w.ip4(time.Millisecond, s, c, 6, tcpSeg(sp, cp, 0x18, nil), 20+respLen)
	}
}

func dnsQuery(id uint16, name string, qtype uint16) []byte {
	m := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return m
}

func udpDgram(sp, dp int, payload []byte) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h, uint16(sp))
	binary.BigEndian.PutUint16(h[2:], uint16(dp))
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(payload)))
	return append(h, payload...)
}

// demoCapture builds a synthetic capture: normal browsing plus DNS, ICMP,
// file-drop and SSH exfiltration (RFC 5737 / example addresses only).
func demoCapture() []byte {
	w := newPcapWriter(time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC))
	rnd := uint32(2463534242)
	next := func() byte { rnd ^= rnd << 13; rnd ^= rnd >> 17; rnd ^= rnd << 5; return byte(rnd) }
	// normal: browsing (download-heavy) + regular DNS
	for i := 0; i < 12; i++ {
		w.tcpSession(20*time.Second, "10.0.0.5", "93.184.216.34", 50000+i, 443, clientHello("www.example.com"), 1, 600, 900000)
		w.ip4(time.Second, "10.0.0.5", "10.0.0.1", 17, udpDgram(40000+i, 53, dnsQuery(uint16(i), "www.example.com", 1)), 0)
	}
	// DNS exfil: base32 chunks under one domain (TXT)
	b32 := "abcdefghijklmnopqrstuvwxyz234567"
	for i := 0; i < 400; i++ {
		var lab []byte
		for j := 0; j < 52; j++ {
			lab = append(lab, b32[next()%32])
		}
		name := fmt.Sprintf("%s.%d.cdn-sync.example.net", lab, i)
		w.ip4(2*time.Second, "10.0.0.7", "10.0.0.1", 17, udpDgram(41000+i, 53, dnsQuery(uint16(1000+i), name, 16)), 0)
	}
	// ICMP exfil: random 512-byte payloads + one host doing a normal ping
	for i := 0; i < 60; i++ {
		pl := make([]byte, 512)
		for j := range pl {
			pl[j] = next()
		}
		w.ip4(time.Second, "10.0.0.9", "198.51.100.20", 1, append([]byte{8, 0, 0, 0, 0, 1, 0, byte(i)}, pl...), 0)
		ping := make([]byte, 56)
		for j := 8; j < 56; j++ {
			ping[j] = byte(j)
		}
		w.ip4(10*time.Millisecond, "10.0.0.5", "192.0.2.1", 1, append([]byte{8, 0, 0, 0, 0, 2, 0, byte(i)}, ping...), 0)
	}
	// file-drop: 20 uploads of ~2 MB every 30 s to transfer.sh
	for i := 0; i < 20; i++ {
		w.tcpSession(30*time.Second, "10.0.0.12", "203.0.113.50", 52000+i, 443, clientHello("transfer.sh"), 32, 65000, 400)
	}
	// SSH bulk copy to an external host (~60 MB)
	w.tcpSession(5*time.Second, "10.0.0.15", "192.0.2.80", 53000, 22, []byte("SSH-2.0-OpenSSH_9.6\r\n"), 940, 65000, 50000)
	// browser DoH lookups (benign-looking) and a DoH tunnel pushing ~6 MB up
	for i := 0; i < 3; i++ {
		w.tcpSession(2*time.Second, "10.0.0.5", "1.1.1.1", 54000+i, 443, clientHello("cloudflare-dns.com"), 2, 300, 2000)
		w.tcpSession(2*time.Second, "10.0.0.22", "8.8.8.8", 54100+i, 443, clientHello("dns.google"), 32, 65000, 30000)
	}
	// C2 beacon: no SNI, ~60 s ± 3 s, tiny check-ins
	for i := 0; i < 30; i++ {
		jit := time.Duration(int(next()%7)-3) * time.Second
		w.tcpSession(60*time.Second+jit, "10.0.0.20", "203.0.113.77", 55000+i, 8443, nil, 1, 380, 210)
	}
	return w.buf.Bytes()
}
