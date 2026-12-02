package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  TRAFFIC ENGINE — offline exfiltration detection
//  Inputs: pcap / pcapng, Zeek conn/dns/ssl/http logs (TSV or JSON),
//  generic flow CSV. Captures are only read — nothing is sent.
// ====================================================================

// tunables (CLI: --vol-high / --vol-med in MB)
var (
	volHigh int64 = 50 << 20 // one external destination receiving this much → HIGH
	volMed  int64 = 10 << 20 // … this much → MEDIUM
)

type session struct {
	ts, end      time.Time
	client       string
	server       string
	dport        int
	proto        string // tcp | udp
	out, in      int64  // payload bytes client→server / server→client
	name, method string // TLS SNI / HTTP Host / Zeek server_name, HTTP method
	uid          string // Zeek uid (joins ssl/http logs)
}

type dnsQ struct {
	ts     time.Time
	client string
	qname  string
	qtype  int
}

type icmpStat struct {
	src, dst     string
	count        int
	bytes        int64
	nonStd       int
	maxLen       int
	distinct     map[string]bool
	sample       []byte
	first, last  time.Time
	payloadKnown bool
}

type trafficData struct {
	sessions []session
	dns      []dnsQ
	icmp     map[string]*icmpStat
	sources  []string
	packets  int
	first    time.Time
	last     time.Time
	// Zeek joins
	zeekName   map[string]string
	zeekMethod map[string]string
}

func newTraffic() *trafficData {
	return &trafficData{icmp: map[string]*icmpStat{}, zeekName: map[string]string{}, zeekMethod: map[string]string{}}
}

func (td *trafficData) seen(t time.Time) {
	if t.IsZero() {
		return
	}
	if td.first.IsZero() || t.Before(td.first) {
		td.first = t
	}
	if t.After(td.last) {
		td.last = t
	}
}

// ---- address classes ----

var internalNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
		"100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func isInternal(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range internalNets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// ---- capture reading ----

type capPkt struct {
	ts   time.Time
	link int
	data []byte
}

// readCapture parses classic pcap (both byte orders, µs/ns) and pcapng.
func readCapture(b []byte) ([]capPkt, error) {
	if len(b) < 24 {
		return nil, errors.New("file too small for a capture")
	}
	switch binary.LittleEndian.Uint32(b) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		var bo binary.ByteOrder = binary.LittleEndian
		m := binary.LittleEndian.Uint32(b)
		if m == 0xd4c3b2a1 || m == 0x4d3cb2a1 {
			bo = binary.BigEndian
		}
		nano := m == 0xa1b23c4d || m == 0x4d3cb2a1
		link := int(bo.Uint32(b[20:]))
		var out []capPkt
		for off := 24; off+16 <= len(b); {
			sec, frac := bo.Uint32(b[off:]), bo.Uint32(b[off+4:])
			n := int(bo.Uint32(b[off+8:]))
			off += 16
			if n < 0 || off+n > len(b) {
				break
			}
			ns := int64(frac) * 1000
			if nano {
				ns = int64(frac)
			}
			out = append(out, capPkt{time.Unix(int64(sec), ns), link, b[off : off+n]})
			off += n
		}
		return out, nil
	case 0x0a0d0d0a:
		var out []capPkt
		var bo binary.ByteOrder = binary.LittleEndian
		var links []int
		var tsres []float64
		for off := 0; off+12 <= len(b); {
			if binary.LittleEndian.Uint32(b[off:]) == 0x0a0d0d0a {
				if binary.LittleEndian.Uint32(b[off+8:]) == 0x1a2b3c4d {
					bo = binary.LittleEndian
				} else {
					bo = binary.BigEndian
				}
				links, tsres = nil, nil
			}
			typ, blen := bo.Uint32(b[off:]), int(bo.Uint32(b[off+4:]))
			if blen < 12 || off+blen > len(b) {
				break
			}
			body := b[off+8 : off+blen-4]
			switch typ {
			case 1: // IDB
				if len(body) >= 8 {
					links = append(links, int(bo.Uint16(body)))
					res := 1e-6
					for o := 8; o+4 <= len(body); {
						code, l := bo.Uint16(body[o:]), int(bo.Uint16(body[o+2:]))
						if code == 0 || o+4+l > len(body) {
							break
						}
						if code == 9 && l >= 1 {
							v := body[o+4]
							if v&0x80 != 0 {
								res = math.Pow(2, -float64(v&0x7f))
							} else {
								res = math.Pow(10, -float64(v))
							}
						}
						o += 4 + (l+3)&^3
					}
					tsres = append(tsres, res)
				}
			case 6: // EPB
				if len(body) >= 20 {
					iface := int(bo.Uint32(body))
					ts := uint64(bo.Uint32(body[4:]))<<32 | uint64(bo.Uint32(body[8:]))
					cl := int(bo.Uint32(body[12:]))
					if iface < len(links) && 20+cl <= len(body) {
						secs := float64(ts) * tsres[iface]
						out = append(out, capPkt{time.Unix(0, int64(secs*1e9)), links[iface], body[20 : 20+cl]})
					}
				}
			case 3: // SPB
				if len(body) >= 4 && len(links) > 0 {
					out = append(out, capPkt{time.Time{}, links[0], body[4:]})
				}
			}
			off += blen
		}
		return out, nil
	}
	return nil, errors.New("not a pcap/pcapng file")
}

func isCapture(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(b) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a:
		return true
	}
	return false
}

// ipPacket strips the link layer. l4len is the transport length declared by
// the IP header, so byte accounting stays right on snaplen-truncated captures
// and TSO/GRO super-frames.
func ipPacket(link int, d []byte) (src, dst string, proto int, l4 []byte, l4len int, ok bool) {
	switch link {
	case 1: // Ethernet (+ VLAN tags)
		if len(d) < 14 {
			return
		}
		et, off := binary.BigEndian.Uint16(d[12:]), 14
		for (et == 0x8100 || et == 0x88a8) && len(d) >= off+4 {
			et, off = binary.BigEndian.Uint16(d[off+2:]), off+4
		}
		if et != 0x0800 && et != 0x86dd {
			return
		}
		d = d[off:]
	case 113: // Linux SLL
		if len(d) < 16 {
			return
		}
		d = d[16:]
	case 276: // Linux SLL2
		if len(d) < 20 {
			return
		}
		d = d[20:]
	case 0, 108: // BSD loopback / NULL
		if len(d) < 4 {
			return
		}
		d = d[4:]
	case 101, 12, 14, 228, 229: // raw IP
	default:
		return
	}
	if len(d) < 1 {
		return
	}
	switch d[0] >> 4 {
	case 4:
		ihl := int(d[0]&0x0f) * 4
		if len(d) < 20 || ihl < 20 || len(d) < ihl {
			return
		}
		if binary.BigEndian.Uint16(d[6:])&0x1fff != 0 {
			return // non-first fragment
		}
		tl := int(binary.BigEndian.Uint16(d[2:]))
		if tl == 0 { // TSO frames may carry 0
			tl = len(d)
		}
		if tl < ihl {
			return
		}
		end := tl
		if end > len(d) {
			end = len(d)
		}
		return net.IP(d[12:16]).String(), net.IP(d[16:20]).String(), int(d[9]), d[ihl:end], tl - ihl, true
	case 6:
		if len(d) < 40 {
			return
		}
		plen := int(binary.BigEndian.Uint16(d[4:]))
		nh, off := int(d[6]), 40
		for (nh == 0 || nh == 43 || nh == 60) && len(d) >= off+8 {
			nh, off = int(d[off]), off+8+int(d[off+1])*8
		}
		if off > len(d) {
			return
		}
		l := plen - (off - 40)
		if plen == 0 || l < 0 {
			l = len(d) - off
		}
		return net.IP(d[8:24]).String(), net.IP(d[24:40]).String(), nh, d[off:], l, true
	}
	return
}

// ---- protocol parsers ----

// parseClientHello returns the SNI. done=false means the hello is still
// incomplete and more client bytes are needed.
func parseClientHello(b []byte) (sni string, done bool) {
	var hs []byte
	for len(b) >= 5 && b[0] == 0x16 {
		l := int(binary.BigEndian.Uint16(b[3:]))
		if 5+l > len(b) {
			hs = append(hs, b[5:]...)
			break
		}
		hs = append(hs, b[5:5+l]...)
		b = b[5+l:]
	}
	if len(hs) < 4 || hs[0] != 1 {
		return "", true // not a ClientHello
	}
	hl := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs)-4 < hl {
		return "", false
	}
	body := hs[4 : 4+hl]
	p := 34
	if p+1 > len(body) {
		return "", true
	}
	p += 1 + int(body[p])
	if p+2 > len(body) {
		return "", true
	}
	p += 2 + int(binary.BigEndian.Uint16(body[p:]))
	if p+1 > len(body) {
		return "", true
	}
	p += 1 + int(body[p])
	if p+2 > len(body) {
		return "", true
	}
	end := p + 2 + int(binary.BigEndian.Uint16(body[p:]))
	p += 2
	if end > len(body) {
		end = len(body)
	}
	for p+4 <= end {
		typ, l := binary.BigEndian.Uint16(body[p:]), int(binary.BigEndian.Uint16(body[p+2:]))
		p += 4
		if p+l > end {
			break
		}
		if typ == 0 && l >= 5 {
			ext := body[p : p+l]
			if ext[2] == 0 {
				nl := int(binary.BigEndian.Uint16(ext[3:]))
				if 5+nl <= len(ext) {
					return strings.ToLower(string(ext[5 : 5+nl])), true
				}
			}
		}
		p += l
	}
	return "", true
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "CONNECT "}

// parseHTTPRequest returns method and Host of a plaintext request head.
func parseHTTPRequest(b []byte) (method, host string, done bool) {
	s := string(b)
	for _, m := range httpMethods {
		if strings.HasPrefix(s, m) {
			method = strings.TrimSpace(m)
			break
		}
	}
	if method == "" {
		return "", "", true
	}
	head := s
	if i := strings.Index(s, "\r\n\r\n"); i >= 0 {
		head = s[:i]
	} else if len(b) < 4096 {
		return method, "", false
	}
	for _, ln := range strings.Split(head, "\r\n") {
		if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "host") {
			host = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return method, host, true
}

func readDNSName(b []byte, off int) (string, int, error) {
	var labels []string
	end, hops := -1, 0
	for {
		if off >= len(b) {
			return "", 0, errors.New("truncated name")
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) || hops > 30 {
				return "", 0, errors.New("bad compression pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			hops++
		default:
			if off+1+l > len(b) {
				return "", 0, errors.New("label overflow")
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

// parseDNSQuery returns the question of a standard DNS query (not responses).
func parseDNSQuery(b []byte) (string, int, bool) {
	if len(b) < 12 || b[2]&0x80 != 0 || (b[2]>>3)&0x0f != 0 || binary.BigEndian.Uint16(b[4:]) < 1 {
		return "", 0, false
	}
	name, off, err := readDNSName(b, 12)
	if err != nil || off+4 > len(b) {
		return "", 0, false
	}
	return strings.ToLower(strings.TrimSuffix(name, ".")), int(binary.BigEndian.Uint16(b[off:])), true
}

// standardPing reports payloads produced by stock ping tools: Linux/BSD
// (timestamp + 0x10,0x11,… pattern), Windows ("abcdefghijklmnopqrstuvwabcdefghi"),
// or all-zero / repeated-byte fill.
func standardPing(p []byte) bool {
	if len(p) <= 16 {
		return true
	}
	win := "abcdefghijklmnopqrstuvw"
	isWin := true
	for i, c := range p {
		if c != win[i%len(win)] {
			isWin = false
			break
		}
	}
	if isWin {
		return true
	}
	for _, start := range []int{8, 16} {
		if len(p) > start {
			inc := true
			for i := start; i < len(p); i++ {
				if p[i] != byte(i) {
					inc = false
					break
				}
			}
			if inc {
				return true
			}
		}
	}
	same := true
	for _, c := range p[8:] {
		if c != p[8] {
			same = false
			break
		}
	}
	return same
}

var wellKnownPorts = map[int]bool{20: true, 21: true, 22: true, 23: true, 25: true, 53: true, 69: true, 80: true,
	110: true, 123: true, 143: true, 389: true, 443: true, 445: true, 465: true, 587: true, 636: true, 873: true,
	993: true, 995: true, 1194: true, 1433: true, 3306: true, 3389: true, 5432: true, 5900: true, 6379: true,
	8080: true, 8443: true, 9000: true, 27017: true}

// serverSide guesses which endpoint is the server when the handshake was not captured.
func serverSide(sp, dp int) bool { // true → dst is server
	if wellKnownPorts[dp] && !wellKnownPorts[sp] {
		return true
	}
	if wellKnownPorts[sp] && !wellKnownPorts[dp] {
		return false
	}
	return dp < sp
}

type tcpState struct {
	s      *session
	cport  int
	buf    []byte
	parsed bool
}

// ParseCapture loads packets into sessions, DNS queries and ICMP stats.
func (td *trafficData) ParseCapture(name string, b []byte) error {
	pkts, err := readCapture(b)
	if err != nil {
		return err
	}
	td.sources = append(td.sources, name)
	tcp := map[string]*tcpState{}
	udp := map[string]*session{}
	var order []*session
	for _, p := range pkts {
		src, dst, proto, l4, l4len, ok := ipPacket(p.link, p.data)
		if !ok {
			continue
		}
		td.packets++
		td.seen(p.ts)
		switch proto {
		case 6:
			if len(l4) < 20 {
				continue
			}
			sp, dp := int(binary.BigEndian.Uint16(l4)), int(binary.BigEndian.Uint16(l4[2:]))
			doff := int(l4[12]>>4) * 4
			flags := l4[13]
			plen := l4len - doff
			if plen < 0 {
				plen = 0
			}
			var data []byte
			if doff <= len(l4) {
				data = l4[doff:]
			}
			a, bb := src+":"+strconv.Itoa(sp), dst+":"+strconv.Itoa(dp)
			key := a + "|" + bb
			if bb < a {
				key = bb + "|" + a
			}
			st := tcp[key]
			syn, ack := flags&0x02 != 0, flags&0x10 != 0
			if st == nil {
				s := &session{ts: p.ts, proto: "tcp"}
				toDst := serverSide(sp, dp)
				if syn {
					toDst = !ack
				}
				if toDst {
					s.client, s.server, s.dport = src, dst, dp
					st = &tcpState{s: s, cport: sp}
				} else {
					s.client, s.server, s.dport = dst, src, sp
					st = &tcpState{s: s, cport: dp}
				}
				tcp[key] = st
				order = append(order, s)
			}
			s := st.s
			if p.ts.After(s.end) {
				s.end = p.ts
			}
			if src == s.client && sp == st.cport {
				s.out += int64(plen)
				if !st.parsed && len(data) > 0 && len(st.buf) < 16384 {
					st.buf = append(st.buf, data...)
					st.parse()
				}
			} else {
				s.in += int64(plen)
			}
		case 17:
			if len(l4) < 8 {
				continue
			}
			sp, dp := int(binary.BigEndian.Uint16(l4)), int(binary.BigEndian.Uint16(l4[2:]))
			plen := l4len - 8
			if dp == 53 || dp == 5353 {
				if q, t, ok := parseDNSQuery(l4[8:]); ok {
					td.dns = append(td.dns, dnsQ{p.ts, src, q, t})
				}
				continue
			}
			if sp == 53 || sp == 5353 {
				continue
			}
			a, bb := src+":"+strconv.Itoa(sp), dst+":"+strconv.Itoa(dp)
			key := a + "|" + bb
			if bb < a {
				key = bb + "|" + a
			}
			s := udp[key]
			if s == nil {
				s = &session{ts: p.ts, proto: "udp"}
				if serverSide(sp, dp) {
					s.client, s.server, s.dport = src, dst, dp
				} else {
					s.client, s.server, s.dport = dst, src, sp
				}
				udp[key] = s
				order = append(order, s)
			}
			if p.ts.After(s.end) {
				s.end = p.ts
			}
			if src == s.client {
				s.out += int64(plen)
			} else {
				s.in += int64(plen)
			}
		case 1, 58:
			if len(l4) < 8 {
				continue
			}
			if !(proto == 1 && l4[0] == 8 || proto == 58 && l4[0] == 128) {
				continue // echo requests only
			}
			td.addICMP(src, dst, p.ts, l4[8:], l4len-8)
		}
	}
	for _, s := range order {
		td.sessions = append(td.sessions, *s)
	}
	return nil
}

func (st *tcpState) parse() {
	b := st.buf
	switch {
	case len(b) >= 1 && b[0] == 0x16:
		if sni, done := parseClientHello(b); done {
			st.s.name, st.parsed = sni, true
		}
	case len(b) >= 4:
		m, h, done := parseHTTPRequest(b)
		if done {
			st.s.method, st.s.name, st.parsed = m, h, true
		}
	}
	if st.parsed || len(st.buf) >= 16384 {
		st.parsed, st.buf = true, nil
	}
}

func (td *trafficData) addICMP(src, dst string, ts time.Time, payload []byte, plen int) {
	k := src + ">" + dst
	st := td.icmp[k]
	if st == nil {
		st = &icmpStat{src: src, dst: dst, distinct: map[string]bool{}, first: ts, payloadKnown: true}
		td.icmp[k] = st
	}
	st.count++
	st.bytes += int64(plen)
	st.last = ts
	if plen > st.maxLen {
		st.maxLen = plen
	}
	if !standardPing(payload) {
		st.nonStd++
	}
	if len(st.distinct) < 4096 {
		h := sha256.Sum256(payload)
		st.distinct[string(h[:8])] = true
	}
	if len(st.sample) < 65536 {
		st.sample = append(st.sample, payload...)
	}
}

// ---- Zeek logs + flow CSV ----

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 1e8 {
		sec := math.Floor(f)
		if f > 1e12 { // milliseconds
			return time.UnixMilli(int64(f))
		}
		return time.Unix(int64(sec), int64((f-sec)*1e9))
	}
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04:05.000000Z"} {
		if t, err := time.Parse(l, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func atoi64(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if v < 0 {
		return 0
	}
	return v
}
