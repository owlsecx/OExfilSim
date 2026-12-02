package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ====================================================================
//  BEACONING + ENCRYPTED DNS (DoH / DoT / DoQ)
// ====================================================================

// beaconBenign: vendor update / telemetry hosts that poll on a fixed timer.
// A beacon to them is reported LOW, not ignored — attackers front C2 too.
var beaconBenign = []string{"windowsupdate.com", "microsoft.com", "msftconnecttest.com", "office.com", "live.com",
	"apple.com", "icloud.com", "googleapis.com", "gstatic.com", "google.com", "mozilla.org", "mozilla.net",
	"ubuntu.com", "canonical.com", "debian.org", "github.com", "slack.com", "zoom.us", "dropbox.com", "spotify.com"}

func hasSuffixIn(name string, list []string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, s := range list {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

// beaconStats measures how regular the session starts are. frac is the share
// of intervals within ±20% of the median (robust to the odd missed / extra
// check-in, unlike a plain coefficient of variation).
func beaconStats(ss []session) (n int, median, jitter, frac float64) {
	var ts []time.Time
	for _, s := range ss {
		if !s.ts.IsZero() {
			ts = append(ts, s.ts)
		}
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	var iv []float64
	for i := 1; i < len(ts); i++ {
		iv = append(iv, ts[i].Sub(ts[i-1]).Seconds())
	}
	if len(iv) < 2 {
		return len(ts), 0, 0, 0
	}
	sorted := append([]float64(nil), iv...)
	sort.Float64s(sorted)
	median = sorted[len(sorted)/2]
	if median <= 0 {
		return len(ts), 0, 0, 0
	}
	in := 0
	var dev []float64
	for _, x := range iv {
		d := math.Abs(x - median)
		dev = append(dev, d)
		if d <= 0.2*median {
			in++
		}
	}
	sort.Float64s(dev)
	return len(ts), median, dev[len(dev)/2] / median, float64(in) / float64(len(iv))
}

func humanDur(sec float64) string {
	d := time.Duration(sec * float64(time.Second))
	if sec < 10 {
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

// beaconFinding: many small sessions on a steady cadence (C2 check-ins,
// scheduled trickle exfil). Bulk transfers are left to the volume rules.
func beaconFinding(c *channel, src, who string) (Finding, bool) {
	if c.dport == 123 || c.dport == 53 || len(c.sessions) < 10 {
		return Finding{}, false
	}
	n, med, jit, frac := beaconStats(c.sessions)
	if n < 10 || med < 1 || med > 86400 || frac < 0.7 {
		return Finding{}, false
	}
	avgOut, avgIn := c.out/int64(len(c.sessions)), c.in/int64(len(c.sessions))
	if avgOut > 16<<10 || avgIn > 32<<10 { // check-ins are small; bulk moves are other rules' job
		return Finding{}, false
	}
	sev, note := "medium", ""
	tiny := false
	for nm := range c.names {
		if label, _, t, ok := matchService(nm); ok && (t || anonDrop[label]) {
			tiny = true
		}
	}
	switch {
	case len(c.names) > 0 && func() bool {
		for nm := range c.names {
			if !hasSuffixIn(nm, beaconBenign) {
				return false
			}
		}
		return true
	}():
		sev, note = "low", " Destination is a known vendor update / telemetry host."
	case frac >= 0.85 && n >= 20 && (len(c.names) == 0 || !webPorts[c.dport] || tiny):
		sev = "high"
	}
	return exFinding("EXF-BEACON", "Periodic beaconing", sev, "T1029", src, who,
		fmt.Sprintf("%d connections every ~%s (jitter ±%.0f%%, %.0f%% on cadence); avg %s out / %s in per session over %s.%s",
			n, humanDur(med), jit*100, frac*100, humanBytes(avgOut), humanBytes(avgIn),
			humanDur(c.sessions[len(c.sessions)-1].ts.Sub(c.sessions[0].ts).Seconds()), note),
		"Score connection regularity per host pair over hours (RITA-style); check the owning process of steady low-volume check-ins."), true
}

// dohNames: public DNS-over-HTTPS / TLS resolver endpoints (suffix match).
var dohNames = []string{"dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net",
	"dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com", "doh.familyshield.opendns.com",
	"nextdns.io", "doh.cleanbrowsing.org", "dns.adguard.com", "dns.adguard-dns.com", "doh.mullvad.net", "dns.mullvad.net",
	"dns.alidns.com", "doh.pub", "doh.dns.sb", "dns0.eu", "controld.com", "doh.libredns.gr", "dns.switch.ch",
	"doh.applied-privacy.net", "ordns.he.net", "doh.xfinity.com", "dns.twnic.tw", "doh.360.cn"}

// dohIPs: anycast resolver addresses, used when no SNI was seen.
var dohIPs = map[string]bool{"8.8.8.8": true, "8.8.4.4": true, "1.1.1.1": true, "1.0.0.1": true, "9.9.9.9": true,
	"149.112.112.112": true, "208.67.222.222": true, "208.67.220.220": true, "94.140.14.14": true, "94.140.15.15": true,
	"185.228.168.168": true, "185.228.169.168": true, "76.76.2.0": true, "45.90.28.0": true, "45.90.30.0": true,
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true, "2001:4860:4860::8888": true,
	"2001:4860:4860::8844": true, "2620:fe::fe": true, "2620:fe::9": true}

// dohFinding: encrypted DNS sidesteps the resolver logs every DNS-tunnel
// detector relies on. Browsers do it legitimately (LOW); upstream volume
// that DNS lookups never need points at tunnelling (godoh, dnscat2 over DoH).
func dohFinding(c *channel, src, who, stats string) (Finding, bool) {
	kind := ""
	switch {
	case c.dport == 853 && c.proto == "tcp":
		kind = "DNS-over-TLS"
	case c.dport == 853 && c.proto == "udp":
		kind = "DNS-over-QUIC"
	case c.dport == 443 || c.dport == 8443:
		for nm := range c.names {
			if hasSuffixIn(nm, dohNames) {
				kind = "DNS-over-HTTPS (" + nm + ")"
			}
		}
		if kind == "" && len(c.names) == 0 && dohIPs[c.server] {
			kind = "DNS-over-HTTPS (resolver IP " + c.server + ", no SNI)"
		}
	}
	if kind == "" {
		return Finding{}, false
	}
	sev := "low"
	switch {
	case c.out >= 1<<20 && c.out >= c.in:
		sev = "high"
	case c.out >= 256<<10:
		sev = "medium"
	}
	return exFinding("EXF-DOH", "Encrypted DNS: "+kind, sev, "T1572", src, who,
		stats+". Encrypted DNS bypasses the internal resolver, so DNS logging and tunnel detection never see these lookups"+
			map[bool]string{true: "; upstream volume this large is far beyond normal lookups.", false: "."}[sev == "high"],
		"Force DNS through the internal resolver: block 853/tcp+udp and known DoH endpoints, or use the canary domain use-application-dns.net."), true
}
