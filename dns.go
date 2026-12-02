package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

var secondLevels = map[string]bool{"co": true, "com": true, "net": true, "org": true, "gov": true, "ac": true,
	"edu": true, "or": true, "ne": true, "go": true, "mil": true, "nom": true, "ltd": true, "plc": true, "sch": true}

func baseDomain(name string) (string, string) {
	l := strings.Split(name, ".")
	n := 2
	if len(l) >= 3 && len(l[len(l)-1]) == 2 && secondLevels[l[len(l)-2]] {
		n = 3
	}
	if len(l) <= n {
		return name, ""
	}
	return strings.Join(l[len(l)-n:], "."), strings.Join(l[:len(l)-n], ".")
}

var benignEncoded = []string{"in-addr.arpa", "ip6.arpa", "arpa", "spamhaus.org", "spamcop.net", "surbl.org", "uribl.com",
	"sorbs.net", "barracudacentral.org", "dnswl.org", "mailspike.net", "sophosxl.net", "mcafee.com", "trendmicro.com",
	"senderbase.org", "cymru.com", "akamaiedge.net", "akamai.net", "cloudfront.net", "amazonaws.com",
	"googlevideo.com", "1e100.net", "gvt1.com", "msedge.net", "trafficmanager.net", "azureedge.net", "fastly.net",
	"edgekey.net", "apple-dns.net", "icloud.com", "local", "lan"}

func isBenignEncoded(base string) bool {
	for _, b := range benignEncoded {
		if base == b || strings.HasSuffix(base, "."+b) {
			return true
		}
	}
	return false
}

// decodeRatio estimates raw bytes per encoded character from the alphabet.
func decodeRatio(s string) float64 {
	hex, b32 := true, true
	for _, c := range strings.ToLower(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			hex = false
		}
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			b32 = false
		}
	}
	switch {
	case hex:
		return 0.5
	case b32:
		return 0.625
	}
	return 0.75
}

type dnsProfile struct {
	client, base string
	queries      int
	uniq         map[string]bool
	subChars     int
	txt          int
	concat       strings.Builder
	first, last  time.Time
}

// dnsFindings looks for data encoded into query names (T1048.003).
func dnsFindings(qs []dnsQ, src string) []Finding {
	profs := map[string]*dnsProfile{}
	var keys []string
	for _, q := range qs {
		base, sub := baseDomain(q.qname)
		if sub == "" {
			continue
		}
		k := q.client + "|" + base
		p := profs[k]
		if p == nil {
			p = &dnsProfile{client: q.client, base: base, uniq: map[string]bool{}, first: q.ts}
			profs[k] = p
			keys = append(keys, k)
		}
		p.queries++
		p.last = q.ts
		if q.qtype == 16 || q.qtype == 10 {
			p.txt++
		}
		if !p.uniq[sub] {
			p.uniq[sub] = true
			flat := strings.ReplaceAll(sub, ".", "")
			p.subChars += len(flat)
			if p.concat.Len() < 1<<16 {
				p.concat.WriteString(flat)
			}
		}
	}
	sort.Strings(keys)
	var fs []Finding
	for _, k := range keys {
		p := profs[k]
		u := len(p.uniq)
		if u < 20 {
			continue
		}
		mean := float64(p.subChars) / float64(u)
		ent := shannonEntropy([]byte(p.concat.String()))
		if mean < 18 || ent < 3.5 {
			continue
		}
		est := int64(float64(p.subChars) * decodeRatio(p.concat.String()))
		sev := "medium"
		if est >= 10<<10 || u >= 300 {
			sev = "high"
		}
		if est >= volMed {
			sev = "critical"
		}
		title := "Data encoded in DNS query names"
		if isBenignEncoded(p.base) {
			sev, title = "info", title+" (known benign lookup service)"
		}
		rate := ""
		if d := p.last.Sub(p.first); d > 0 {
			rate = fmt.Sprintf(" over %s (%.1f q/min)", d.Round(time.Second), float64(p.queries)/d.Minutes())
		}
		fs = append(fs, exFinding("EXF-DNS", title, sev, "T1048.003", src,
			fmt.Sprintf("%s → *.%s", p.client, p.base),
			fmt.Sprintf("%d queries, %d unique subdomains, mean %.0f chars, entropy %.2f, TXT/NULL %d%s; ≈%s encoded.",
				p.queries, u, mean, ent, p.txt, rate, humanBytes(est)),
			"Alert on many unique long high-entropy subdomains under one domain; sinkhole the domain."))
	}
	return fs
}

// icmpFindings flags echo requests that carry data instead of ping filler.
func icmpFindings(m map[string]*icmpStat, src string, egress func(a, b string) bool) []Finding {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var fs []Finding
	for _, k := range keys {
		st := m[k]
		if !egress(st.src, st.dst) {
			continue
		}
		who := fmt.Sprintf("%s → %s (ICMP echo)", st.src, st.dst)
		if !st.payloadKnown { // flow logs: volume only
			if st.bytes >= 64<<10 {
				sev := sevFor(st.bytes)
				if sev == "low" {
					sev = "medium"
				}
				fs = append(fs, exFinding("EXF-ICMP", "High-volume ICMP echo traffic", sev, "T1048", src, who,
					fmt.Sprintf("%d echo requests carrying %s (avg %d B).", st.count, humanBytes(st.bytes), int(st.bytes)/max(st.count, 1)),
					"Normal ping moves a few KB; cap ICMP payload size at the egress firewall."))
			}
			continue
		}
		nonStd := float64(st.nonStd) / float64(st.count)
		distinct := float64(len(st.distinct)) / float64(st.count)
		ent := shannonEntropy(st.sample)
		if st.bytes < 4<<10 || nonStd < 0.5 || (distinct < 0.5 && ent < 6) {
			continue
		}
		sev := "medium"
		if st.bytes >= 1<<20 {
			sev = "high"
		}
		fs = append(fs, exFinding("EXF-ICMP", "Data carried in ICMP echo payloads", sev, "T1048", src, who,
			fmt.Sprintf("%d echo requests, %s payload, max %d B, %.0f%% non-standard, %.0f%% distinct, entropy %.2f.",
				st.count, humanBytes(st.bytes), st.maxLen, nonStd*100, distinct*100, ent),
			"Stock ping payloads are fixed patterns; distinct high-entropy payloads indicate a covert channel."))
	}
	return fs
}
